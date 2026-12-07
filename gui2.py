"""AuditONE / Code Analyzer.

Streamlit application for Solidity and Python source-code analysis.
Solidity compiler 0.8.0 is downloaded as a fixed Linux binary and passed
explicitly to Slither. Slither reports are saved in session state so the
report selector works across Streamlit reruns.
"""

import ast
import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

import graphviz
import openai
import streamlit as st
import streamlit_authenticator as stauth
import yaml
from dotenv import load_dotenv
from yaml.loader import SafeLoader

load_dotenv()

APP_VERSION = "0.4.0"
SOLC_VERSION = "0.8.0"
SOLC_DOWNLOAD_URL = (
    "https://github.com/ethereum/solidity/releases/download/"
    "v0.8.0/solc-static-linux"
)
SOLC_BINARY_PATH = Path(tempfile.gettempdir()) / "auditone-solc-0.8.0"
REPORT_NAMES = ("cfg", "call-graph", "inheritance-graph")
REPORT_LABELS = {
    "cfg": "Control Flow Graph (CFG)",
    "call-graph": "Call Graph",
    "inheritance-graph": "Inheritance Graph",
}

# ---------------------------------------------------------------------
# Page setup
# ---------------------------------------------------------------------

st.set_page_config(
    page_title="AuditONE | Code Analyzer",
    page_icon="🔎",
    layout="wide",
)

st.markdown(
    """
    <style>
    #MainMenu, footer, .stDeployButton { visibility: hidden; }
    </style>
    """,
    unsafe_allow_html=True,
)

# ---------------------------------------------------------------------
# Solidity compiler setup
# ---------------------------------------------------------------------

@st.cache_resource(show_spinner="Preparing Solidity compiler...")
def setup_solidity_compiler():
    """Download, make executable, and verify the official solc 0.8.0 binary."""
    try:
        if not SOLC_BINARY_PATH.is_file():
            request = urllib.request.Request(
                SOLC_DOWNLOAD_URL,
                headers={"User-Agent": "AuditONE-Code-Analyzer/0.4.0"},
            )
            try:
                with urllib.request.urlopen(request, timeout=180) as response:
                    binary_data = response.read()
            except urllib.error.HTTPError as exc:
                return False, (
                    f"GitHub returned HTTP {exc.code} while downloading solc "
                    f"{SOLC_VERSION}: {exc.reason}"
                )
            except urllib.error.URLError as exc:
                return False, f"Could not download solc from GitHub: {exc.reason}"

            if not binary_data:
                return False, "The Solidity compiler download was empty."

            SOLC_BINARY_PATH.write_bytes(binary_data)

        # Ensure the compiler can be executed by the Streamlit process.
        SOLC_BINARY_PATH.chmod(
            SOLC_BINARY_PATH.stat().st_mode
            | stat.S_IXUSR
            | stat.S_IXGRP
            | stat.S_IXOTH
        )

        check = subprocess.run(
            [str(SOLC_BINARY_PATH), "--version"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if check.returncode != 0:
            detail = check.stderr.strip() or check.stdout.strip()
            return False, f"The downloaded compiler could not run: {detail}"

        version_text = check.stdout.strip()
        if SOLC_VERSION not in version_text:
            return False, (
                f"Expected Solidity {SOLC_VERSION}, but received:\n{version_text}"
            )

        return True, version_text

    except subprocess.TimeoutExpired:
        return False, "The Solidity compiler version check timed out."
    except PermissionError as exc:
        return False, f"Permission error preparing the Solidity compiler: {exc}"
    except Exception as exc:
        return False, f"Unexpected Solidity compiler setup error: {exc}"


compiler_ready, compiler_message = setup_solidity_compiler()

# ---------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------

def load_authenticator():
    config_path = Path("config.yaml")
    if not config_path.exists():
        st.error(
            "config.yaml was not found. Add your authentication configuration "
            "to the root of your GitHub repository."
        )
        st.stop()

    with config_path.open("r", encoding="utf-8") as file:
        config_data = yaml.load(file, Loader=SafeLoader)

    if (
        not isinstance(config_data, dict)
        or "credentials" not in config_data
        or "cookie" not in config_data
    ):
        st.error("config.yaml must contain credentials and cookie settings.")
        st.stop()

    auth = stauth.Authenticate(
        config_data["credentials"],
        config_data["cookie"]["name"],
        config_data["cookie"]["key"],
        config_data["cookie"]["expiry_days"],
        config_data.get("preauthorized", {}),
    )
    return config_data, auth


config, authenticator = load_authenticator()

# ---------------------------------------------------------------------
# Session state
# ---------------------------------------------------------------------

DEFAULT_STATE = {
    "authentication_status": None,
    "user_api_key": None,
    "api_calls_used": 0,
    "slither_reports": {},
    "slither_errors": [],
    "slither_source_hash": None,
}
for state_name, default_value in DEFAULT_STATE.items():
    if state_name not in st.session_state:
        st.session_state[state_name] = default_value

if "openai_key_input" not in st.session_state:
    st.session_state["openai_key_input"] = ""

# ---------------------------------------------------------------------
# General UI and API-key controls
# ---------------------------------------------------------------------

def show_about():
    st.title("Welcome to Code Analyzer")
    st.caption(f"Version {APP_VERSION}")
    st.write(
        "AuditONE is a proof-of-concept code analysis application for "
        "Solidity smart contracts and Python source files."
    )
    st.write("Built with Slither, Graphviz, Python AST and OpenAI.")
    st.markdown(
        "Source code: [GitHub](https://github.com/etexaco123/codeanalyzer)"
    )


def remove_api_key():
    """Clear both the active key and the Streamlit password widget."""
    st.session_state["user_api_key"] = None
    st.session_state["openai_key_input"] = ""
    os.environ.pop("USER_OPEN_API_KEY", None)


def show_api_key_settings():
    st.subheader("1. OpenAI API key")
    st.caption(
        "Enter your OpenAI API key to request an AI explanation. The key is "
        "kept in this Streamlit session and is not saved to a file."
    )

    st.text_input(
        "OpenAI API key",
        type="password",
        key="openai_key_input",
        placeholder="sk-...",
    )

    if st.button("Activate API key", key="activate_api_key"):
        entered_key = st.session_state.get("openai_key_input", "").strip()
        if entered_key:
            st.session_state["user_api_key"] = entered_key
            st.success("API key activated for this session.")
        else:
            st.warning("Please enter an API key first.")

    if st.session_state.get("user_api_key"):
        st.success("An API key is active for this session.")
        st.button(
            "Remove API key",
            key="remove_api_key",
            on_click=remove_api_key,
        )

# ---------------------------------------------------------------------
# Python AST visualization
# ---------------------------------------------------------------------

def python_ast_graph(source_code):
    tree = ast.parse(source_code)
    dot = graphviz.Digraph("Python_AST")
    dot.attr(rankdir="TB")
    dot.attr("node", shape="box", style="rounded,filled", fillcolor="lightblue")
    counter = 0

    def add_node(node, parent_id=None):
        nonlocal counter
        node_id = str(counter)
        counter += 1

        details = ""
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            details = f"\\n{node.name}"
        elif isinstance(node, ast.Name):
            details = f"\\n{node.id}"
        elif isinstance(node, ast.Constant):
            details = f"\\n{str(node.value)[:60]}"

        dot.node(node_id, f"{node.__class__.__name__}{details}")
        if parent_id is not None:
            dot.edge(parent_id, node_id)
        for child in ast.iter_child_nodes(node):
            add_node(child, node_id)

    add_node(tree)
    return ast.dump(tree, indent=2), dot

# ---------------------------------------------------------------------
# Solidity AST visualization
# ---------------------------------------------------------------------

def solidity_ast_graph(source_code):
    """Parse Solidity source and construct a Graphviz representation."""
    from solidity_parser import parser

    parsed = parser.parse(source_code)
    dot = graphviz.Digraph("Solidity_AST")
    dot.attr(rankdir="TB")
    dot.attr("node", shape="box", style="rounded,filled", fillcolor="lightyellow")
    counter = 0

    def add_value(value, parent_id=None, label="root", depth=0):
        nonlocal counter
        if depth > 30:
            return

        node_id = str(counter)
        counter += 1
        if isinstance(value, dict):
            node_label = str(value.get("type", label))
        elif isinstance(value, list):
            node_label = label
        else:
            node_label = f"{label}: {str(value)[:70]}"

        dot.node(node_id, node_label)
        if parent_id is not None:
            dot.edge(parent_id, node_id)

        if isinstance(value, dict):
            for key, child in value.items():
                if isinstance(child, (dict, list)):
                    add_value(child, node_id, str(key), depth + 1)
                elif child is not None and key not in {"loc", "range"}:
                    add_value(child, node_id, str(key), depth + 1)
        elif isinstance(value, list):
            for index, child in enumerate(value):
                add_value(child, node_id, f"[{index}]", depth + 1)

    add_value(parsed)
    return parsed, dot

# ---------------------------------------------------------------------
# Slither analysis and report rendering
# ---------------------------------------------------------------------

def run_slither_report(file_path, printer_name):
    """Run one Slither printer with the explicitly selected solc binary."""
    if not compiler_ready or not SOLC_BINARY_PATH.is_file():
        raise RuntimeError("The Solidity compiler binary is not available.")

    command = [
        "slither",
        file_path,
        "--solc",
        str(SOLC_BINARY_PATH),
        "--print",
        printer_name,
        "--json",
        "-",
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=240,
        check=False,
    )

    if not result.stdout.strip():
        detail = result.stderr.strip() or "Slither returned no output."
        raise RuntimeError(
            f"Slither could not generate the {printer_name} report.\n{detail}"
        )

    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"Slither returned invalid JSON for {printer_name}. "
            f"stderr: {result.stderr[:2500]}"
        ) from exc

    # Keep a valid report even if Slither emitted a non-fatal warning/exit code.
    return report


def analyze_solidity(file_path):
    reports = {}
    errors = []
    for report_name in REPORT_NAMES:
        try:
            reports[report_name] = run_slither_report(file_path, report_name)
        except Exception as exc:
            errors.append(f"{report_name}: {exc}")
    return reports, errors


def extract_graphviz_from_report(report):
    """Find a DOT graph string in Slither's JSON output."""
    dot_pattern = re.compile(r"(?is)^\s*(?:strict\s+)?(?:di)?graph\b.*\{.*\}\s*$")
    candidates = []

    def walk(value, parent_key=""):
        if isinstance(value, dict):
            # Slither printer output commonly stores DOT under name.content.
            for key in ("content", "name"):
                if key in value:
                    walk(value[key], key)
            for key, child in value.items():
                if key not in {"content", "name"}:
                    walk(child, key)
        elif isinstance(value, list):
            for child in value:
                walk(child, parent_key)
        elif isinstance(value, str):
            candidate = value.strip()
            if dot_pattern.match(candidate):
                # Prefer explicit content fields if multiple strings look like DOT.
                candidates.append((parent_key == "content", candidate))

    walk(report)
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[0][1]


def display_slither_reports(source_hash):
    """Render the saved reports; this function runs on every Streamlit rerun."""
    if st.session_state.get("slither_source_hash") != source_hash:
        return

    reports = st.session_state.get("slither_reports", {})
    errors = st.session_state.get("slither_errors", [])

    if reports:
        st.divider()
        st.subheader("Slither Reports")
        st.caption(
            "Choose a report below. Switching reports uses the saved analysis "
            "and does not run Slither again."
        )

        report_options = list(reports.keys())
        selector_key = f"slither_report_selector_{source_hash[:16]}"
        selected = st.selectbox(
            "Select a report",
            options=report_options,
            format_func=lambda value: REPORT_LABELS.get(value, value),
            key=selector_key,
        )

        st.subheader(REPORT_LABELS.get(selected, selected))
        selected_report = reports[selected]
        dot_source = extract_graphviz_from_report(selected_report)

        if dot_source:
            try:
                st.graphviz_chart(dot_source, use_container_width=True)
            except Exception as exc:
                st.error(f"Graphviz could not render this report: {exc}")
                st.json(selected_report)
        else:
            st.warning(
                "No Graphviz DOT string was found in this report. "
                "The raw Slither JSON is shown below for debugging."
            )
            st.json(selected_report)

    if errors:
        with st.expander("Slither report warnings and errors"):
            for error in errors:
                st.error(error)

# ---------------------------------------------------------------------
# OpenAI interpretation
# ---------------------------------------------------------------------

def interpret_code_with_llm(source_code):
    api_key = st.session_state.get("user_api_key")
    if not api_key:
        raise RuntimeError("Enter and activate your OpenAI API key first.")

    # This call format is compatible with openai==0.28.1.
    response = openai.ChatCompletion.create(
        api_key=api_key,
        model="gpt-4o-mini",
        messages=[
            {
                "role": "system",
                "content": (
                    "You are a careful code reviewer. Explain what the code does. "
                    "For Solidity contracts, identify potential security "
                    "vulnerabilities, explain their impact, and classify each "
                    "as High, Medium, or Low risk. Do not claim code is secure "
                    "merely because no issue is found. Distinguish confirmed "
                    "issues from items requiring manual review."
                ),
            },
            {
                "role": "user",
                "content": (
                    "Review this source code. Include a functionality summary, "
                    "important components, potential bugs or vulnerabilities, "
                    "and practical recommendations.\n\n"
                    f"```text\n{source_code[:18000]}\n```"
                ),
            },
        ],
        temperature=0.1,
        max_tokens=1800,
    )
    st.session_state["api_calls_used"] += 1
    return response["choices"][0]["message"]["content"].strip()

# ---------------------------------------------------------------------
# Sidebar navigation
# ---------------------------------------------------------------------

with st.sidebar:
    st.title("AuditONE")
    page = st.radio("Main Menu", ["Home", "Login", "SignUp"], index=0)

if page == "Home":
    show_about()

elif page == "Login":
    st.subheader("Login")
    authenticator.login("Login", "main")
    if st.session_state.get("authentication_status") is True:
        authenticator.logout("Logout", "main", key="logout_login_page")
        st.success(f"Welcome {st.session_state.get('name', '')}")
    elif st.session_state.get("authentication_status") is False:
        st.error("Username or password is incorrect.")
    else:
        st.info("Enter your username and password.")

elif page == "SignUp":
    st.subheader("Register")
    try:
        registration_result = authenticator.register_user(
            "Register user",
            preauthorization=False,
        )
        if registration_result:
            with open("config.yaml", "w", encoding="utf-8") as file:
                yaml.dump(config, file, default_flow_style=False)
            st.success("User registered successfully.")
            st.warning(
                "Streamlit Community Cloud may not preserve changes to "
                "config.yaml across redeployments."
            )
    except Exception as exc:
        st.error(f"Registration error: {exc}")

# ---------------------------------------------------------------------
# Main analyzer
# ---------------------------------------------------------------------

if st.session_state.get("authentication_status") is True:
    st.title("AuditONE — Code Analyzer")
    st.info("Upload a .sol Solidity file or a .py Python file.")

    if compiler_ready:
        st.success(f"Solidity compiler ready: {compiler_message}")
    else:
        st.warning(
            "Solidity compiler setup did not complete. Python analysis remains "
            "available, but Solidity analysis is disabled until the compiler "
            "can be downloaded and executed."
        )
        with st.expander("Solidity compiler details"):
            st.code(compiler_message or "No additional details.")

    show_api_key_settings()
    st.subheader("2. Upload source code")
    uploaded_file = st.file_uploader(
        "Choose a Solidity or Python file",
        type=["sol", "py"],
        accept_multiple_files=False,
    )

    if uploaded_file is not None:
        source_code = uploaded_file.getvalue().decode("utf-8", errors="replace")
        suffix = Path(uploaded_file.name).suffix.lower()
        source_hash = hashlib.sha256(
            (uploaded_file.name + "\0" + source_code).encode("utf-8")
        ).hexdigest()

        # Discard stale reports when a different source file is uploaded.
        if st.session_state.get("slither_source_hash") != source_hash:
            st.session_state["slither_reports"] = {}
            st.session_state["slither_errors"] = []

        st.success(f"Uploaded: {uploaded_file.name}")
        with st.expander("View uploaded source code"):
            st.code(
                source_code,
                language="solidity" if suffix == ".sol" else "python",
            )

        col1, col2 = st.columns(2)
        with col1:
            analyze_clicked = st.button(
                "Analyze and Visualize",
                type="primary",
                use_container_width=True,
            )
        with col2:
            interpret_clicked = st.button(
                "Interpret with AI",
                use_container_width=True,
            )

        if analyze_clicked:
            if not source_code.strip():
                st.error("The uploaded file is empty.")
            elif suffix == ".py":
                try:
                    with st.spinner("Generating Python AST..."):
                        ast_text, ast_graph = python_ast_graph(source_code)
                    st.success("Python AST generated.")
                    st.subheader("Python Abstract Syntax Tree")
                    st.code(ast_text, language="python")
                    st.subheader("Python AST Graph")
                    st.graphviz_chart(ast_graph, use_container_width=True)
                except Exception as exc:
                    st.error(f"Python analysis failed: {exc}")

            elif suffix == ".sol":
                if not compiler_ready:
                    st.error(
                        "The Solidity compiler is not ready. See the compiler "
                        "details above."
                    )
                else:
                    solidity_path = None
                    try:
                        with tempfile.NamedTemporaryFile(
                            mode="w",
                            suffix=".sol",
                            encoding="utf-8",
                            delete=False,
                        ) as temp_file:
                            temp_file.write(source_code)
                            solidity_path = temp_file.name

                        with st.spinner(
                            "Running Slither analysis. This may take a little while..."
                        ):
                            reports, report_errors = analyze_solidity(solidity_path)

                        # Save results before rendering; they survive widget reruns.
                        st.session_state["slither_reports"] = reports
                        st.session_state["slither_errors"] = report_errors
                        st.session_state["slither_source_hash"] = source_hash

                        if reports:
                            st.success(
                                f"Generated {len(reports)} Slither report(s)."
                            )
                        else:
                            st.error(
                                "Slither did not generate any reports. "
                                "Expand the error details below."
                            )

                    except subprocess.TimeoutExpired:
                        st.error(
                            "Slither analysis timed out. The contract may be "
                            "large or complex."
                        )
                    except Exception as exc:
                        st.error(f"Solidity analysis failed: {exc}")
                    finally:
                        if solidity_path and os.path.exists(solidity_path):
                            try:
                                os.remove(solidity_path)
                            except OSError:
                                pass

            else:
                st.error("Unsupported file type. Upload a .sol or .py file.")

        # IMPORTANT: report selector is outside the analyze button block.
        # Streamlit reruns the script when selectbox changes; session state
        # preserves the generated reports so switching does not rerun Slither.
        if suffix == ".sol":
            display_slither_reports(source_hash)

        if interpret_clicked:
            with st.spinner("Generating AI interpretation..."):
                try:
                    interpretation = interpret_code_with_llm(source_code)
                    st.subheader("AI code review")
                    st.markdown(interpretation)
                except Exception as exc:
                    st.error(f"AI interpretation failed: {exc}")

else:
    if page != "Login":
        st.info("Please log in from the sidebar to access the analyzer.")
