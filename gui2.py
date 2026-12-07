
"""
AuditONE / Code Analyzer
Streamlit Community Cloud-compatible version.

Solidity compiler:
- Downloads the official Solidity 0.8.0 Linux binary from GitHub.
- Does not use solc-select or py-solc-x.
- Passes the compiler executable directly to Slither.
"""

import ast
import json
import os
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

APP_VERSION = "0.3.0"
SOLC_VERSION = "0.8.0"
SOLC_DOWNLOAD_URL = (
    "https://github.com/ethereum/solidity/releases/download/"
    "v0.8.0/solc-static-linux"
)
SOLC_BINARY_PATH = Path(tempfile.gettempdir()) / "solc-0.8.0"

MAX_TRIAL_API_CALLS = 4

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
    #MainMenu, footer, .stDeployButton {
        visibility: hidden;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


# ---------------------------------------------------------------------
# Solidity compiler setup
# ---------------------------------------------------------------------

@st.cache_resource(show_spinner="Preparing Solidity compiler...")
def setup_solidity_compiler():
    """
    Download and prepare the official Solidity compiler binary.

    This avoids solc-select's remote version-list lookup and
    py-solc-x's old compiler download endpoint.
    """

    try:
        # Reuse the binary if it has already been installed.
        if not SOLC_BINARY_PATH.exists():
            st_status = None

            request = urllib.request.Request(
                SOLC_DOWNLOAD_URL,
                headers={
                    "User-Agent": "AuditONE-Code-Analyzer/0.3.0"
                },
            )

            try:
                with urllib.request.urlopen(
                    request,
                    timeout=180,
                ) as response:
                    binary_data = response.read()

            except urllib.error.HTTPError as exc:
                return (
                    False,
                    f"GitHub returned HTTP {exc.code} while downloading "
                    f"Solidity {SOLC_VERSION}. Details: {exc.reason}",
                )

            except urllib.error.URLError as exc:
                return (
                    False,
                    "Could not connect to GitHub to download the Solidity "
                    f"compiler. Details: {exc.reason}",
                )

            if not binary_data:
                return False, "The downloaded Solidity compiler file is empty."

            SOLC_BINARY_PATH.write_bytes(binary_data)

        # Make the downloaded binary executable.
        current_permissions = SOLC_BINARY_PATH.stat().st_mode

        SOLC_BINARY_PATH.chmod(
            current_permissions
            | stat.S_IXUSR
            | stat.S_IXGRP
            | stat.S_IXOTH
        )

        # Verify that the compiler can run.
        version_check = subprocess.run(
            [str(SOLC_BINARY_PATH), "--version"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

        if version_check.returncode != 0:
            details = (
                version_check.stderr.strip()
                or version_check.stdout.strip()
                or "Unknown compiler execution error."
            )

            return (
                False,
                f"Solidity compiler could not execute: {details}",
            )

        version_output = version_check.stdout.strip()

        if "0.8.0" not in version_output:
            return (
                False,
                "The downloaded compiler is not Solidity 0.8.0.\n"
                + version_output,
            )

        return True, version_output

    except PermissionError as exc:
        return (
            False,
            f"Permission error while preparing Solidity compiler: {exc}",
        )

    except subprocess.TimeoutExpired:
        return (
            False,
            "Solidity compiler version check timed out.",
        )

    except Exception as exc:
        return (
            False,
            f"Unexpected Solidity compiler setup error: {exc}",
        )


compiler_ready, compiler_message = setup_solidity_compiler()


# ---------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------

def load_authenticator():

    config_path = Path("config.yaml")

    if not config_path.exists():
        st.error(
            "The file config.yaml was not found. "
            "Add your authentication YAML configuration "
            "to the root of your GitHub repository."
        )
        st.stop()

    with config_path.open("r", encoding="utf-8") as file:
        config = yaml.load(file, Loader=SafeLoader)

    if (
        not isinstance(config, dict)
        or "credentials" not in config
        or "cookie" not in config
    ):
        st.error(
            "config.yaml is missing the required credentials "
            "or cookie settings."
        )
        st.stop()

    authenticator = stauth.Authenticate(
        config["credentials"],
        config["cookie"]["name"],
        config["cookie"]["key"],
        config["cookie"]["expiry_days"],
        config.get("preauthorized", {}),
    )

    return config, authenticator


config, authenticator = load_authenticator()


# ---------------------------------------------------------------------
# Session state
# ---------------------------------------------------------------------

if "authentication_status" not in st.session_state:
    st.session_state["authentication_status"] = None

if "user_api_key" not in st.session_state:
    st.session_state["user_api_key"] = None

if "api_calls_used" not in st.session_state:
    st.session_state["api_calls_used"] = 0


# ---------------------------------------------------------------------
# General UI
# ---------------------------------------------------------------------

def show_about():

    st.title("Welcome to Code Analyzer")

    st.caption(f"Version {APP_VERSION}")

    st.write(
        "AuditONE is a code analysis application for "
        "Solidity smart contracts and Python source files."
    )

    st.write(
        "Built with Slither, Graphviz, Python AST and OpenAI."
    )

    st.markdown(
        "Source code: "
        "[GitHub](https://github.com/etexaco123/codeanalyzer)"
    )

def remove_api_key():
    # Clear the active API key from session state
    st.session_state["user_api_key"] = None

    # Clear the actual password input field
    st.session_state["openai_key_input"] = ""

    # Remove any environment variable holding the key
    os.environ.pop("USER_OPEN_API_KEY", None)

    # Remove the old API key file if it exists
    old_key_file = Path(".env2")
    if old_key_file.exists():
        old_key_file.unlink()
      
def show_api_key_settings():

    st.subheader("1. OpenAI API key")

    st.caption(
        "Enter your OpenAI API key to request an AI explanation."
    )

    key_value = st.text_input(
        "OpenAI API key",
        type="password",
        key="openai_key_input",
        placeholder="sk-...",
    )

    if st.button(
        "Activate API key",
        key="activate_api_key",
    ):

        if key_value.strip():

            st.session_state["user_api_key"] = key_value.strip()

            st.success("API key activated for this session.")

        else:

            st.warning("Please enter a valid API key.")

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

    dot.attr(
        "node",
        shape="box",
        style="rounded,filled",
        fillcolor="lightblue",
    )

    counter = 0

    def add_node(node, parent_id=None):

        nonlocal counter

        node_id = str(counter)
        counter += 1

        details = ""

        if isinstance(
            node,
            (
                ast.FunctionDef,
                ast.AsyncFunctionDef,
                ast.ClassDef,
            ),
        ):
            details = f"\\n{node.name}"

        elif isinstance(node, ast.Name):
            details = f"\\n{node.id}"

        elif isinstance(node, ast.Constant):
            details = f"\\n{str(node.value)[:60]}"

        label = f"{node.__class__.__name__}{details}"

        dot.node(node_id, label)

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

    """
    Build a basic Solidity AST using solidity-parser,
    then turn the nested structure into a Graphviz graph.
    """

    from solidity_parser import parser

    parsed = parser.parse(source_code)

    dot = graphviz.Digraph("Solidity_AST")

    dot.attr(rankdir="TB")

    dot.attr(
        "node",
        shape="box",
        style="rounded,filled",
        fillcolor="lightyellow",
    )

    counter = 0

    def add_value(
        value,
        parent_id=None,
        label="root",
        depth=0,
    ):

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
                    add_value(
                        child,
                        node_id,
                        str(key),
                        depth + 1,
                    )

                elif (
                    child is not None
                    and key not in {"loc", "range"}
                ):
                    add_value(
                        child,
                        node_id,
                        str(key),
                        depth + 1,
                    )

        elif isinstance(value, list):

            for index, child in enumerate(value):

                add_value(
                    child,
                    node_id,
                    f"[{index}]",
                    depth + 1,
                )

    add_value(parsed)

    return parsed, dot


# ---------------------------------------------------------------------
# Slither analysis
# ---------------------------------------------------------------------

def run_slither_report(file_path, printer_name):

    """
    Run Slither using the explicitly downloaded Solidity compiler.

    Important:
    We use --solc with the absolute compiler path.
    We do not use --solc-solcs-select.
    """

    if not compiler_ready:
        raise RuntimeError(
            "Solidity compiler is not available. "
            "Check the compiler setup message."
        )

    if not SOLC_BINARY_PATH.exists():
        raise RuntimeError(
            f"Solidity compiler binary not found at {SOLC_BINARY_PATH}"
        )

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

        raise RuntimeError(
            f"Slither could not generate the {printer_name} report.\n"
            f"{result.stderr.strip() or 'No output was returned.'}"
        )

    try:
        report = json.loads(result.stdout)

    except json.JSONDecodeError:

        raise RuntimeError(
            f"Slither returned output that was not valid JSON "
            f"for {printer_name}.\n"
            f"Details: {result.stderr[:3000]}"
        )

    if result.returncode != 0 and not report:
        raise RuntimeError(
            f"Slither exited with code {result.returncode}.\n"
            f"{result.stderr[:3000]}"
        )

    return report


def analyze_solidity(file_path):

    reports = {}

    errors = []

    for report_name in (
        "cfg",
        "call-graph",
        "inheritance-graph",
    ):

        try:
            reports[report_name] = run_slither_report(
                file_path,
                report_name,
            )

        except Exception as exc:
            errors.append(f"{report_name}: {exc}")

    return reports, errors


def extract_graphviz_from_report(report):

    """
    Extract DOT graph content from Slither's JSON output.
    """

    def search(value):

        if isinstance(value, dict):

            name = value.get("name")

            if (
                isinstance(name, dict)
                and isinstance(name.get("content"), str)
            ):

                content = name["content"]

                if (
                    "digraph" in content
                    or "graph" in content
                ):
                    return content

            for child in value.values():

                found = search(child)

                if found:
                    return found

        elif isinstance(value, list):

            for child in value:

                found = search(child)

                if found:
                    return found

        return None

    return search(report)


# ---------------------------------------------------------------------
# OpenAI interpretation
# ---------------------------------------------------------------------

def interpret_code_with_llm(source_code):

    api_key = st.session_state.get("user_api_key")

    if not api_key:
        raise RuntimeError(
            "Enter and activate your OpenAI API key first."
        )

    response = openai.ChatCompletion.create(
        api_key=api_key,
        model="gpt-4o-mini",
        messages=[
            {
                "role": "system",
                "content": (
                    "You are a careful code reviewer. Explain what "
                    "the code does. For Solidity contracts, identify "
                    "potential security vulnerabilities, explain "
                    "their impact, and classify each as High, Medium, "
                    "or Low risk. Do not claim that code is secure "
                    "merely because no issue is found. Distinguish "
                    "confirmed issues from items requiring manual review."
                ),
            },
            {
                "role": "user",
                "content": (
                    "Review the following source code. Include a "
                    "concise functionality summary, important "
                    "components, potential bugs or vulnerabilities, "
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

    page = st.radio(
        "Main Menu",
        ["Home", "Login", "SignUp"],
        index=0,
    )


if page == "Home":

    show_about()


elif page == "Login":

    st.subheader("Login")

    authenticator.login("Login", "main")

    if st.session_state.get("authentication_status") is True:

        authenticator.logout(
            "Logout",
            "main",
            key="logout_login_page",
        )

        st.success(
            f"Welcome {st.session_state.get('name', '')}"
        )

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

            with open(
                "config.yaml",
                "w",
                encoding="utf-8",
            ) as file:

                yaml.dump(
                    config,
                    file,
                    default_flow_style=False,
                )

            st.success("User registered successfully.")

            st.warning(
                "If this app is deployed on Streamlit Community "
                "Cloud, changes to config.yaml may not persist "
                "across redeployments. Manage registered users "
                "in your repository configuration."
            )

    except Exception as exc:

        st.error(f"Registration error: {exc}")


# ---------------------------------------------------------------------
# Main analyzer
# ---------------------------------------------------------------------

if st.session_state.get("authentication_status") is True:

    st.title("AuditONE — Code Analyzer")

    st.info(
        "Upload a .sol Solidity file or a .py Python file."
    )

    # Display Solidity compiler status.
    if compiler_ready:

        st.success(
            f"Solidity compiler ready: {compiler_message}"
        )

    else:

        st.warning(
            "Solidity compiler setup did not complete. "
            "Python analysis can still be used, but Solidity "
            "analysis will not work until the compiler is available."
        )

        with st.expander("Solidity compiler details"):

            st.code(
                compiler_message or "No additional details."
            )

    show_api_key_settings()

    st.subheader("2. Upload source code")

    uploaded_file = st.file_uploader(
        "Choose a Solidity or Python file",
        type=["sol", "py"],
        accept_multiple_files=False,
    )

    if uploaded_file is not None:

        source_code = uploaded_file.getvalue().decode(
            "utf-8",
            errors="replace",
        )

        suffix = Path(uploaded_file.name).suffix.lower()

        st.success(f"Uploaded: {uploaded_file.name}")

        with st.expander("View uploaded source code"):

            st.code(
                source_code,
                language=(
                    "solidity"
                    if suffix == ".sol"
                    else "python"
                ),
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

        # -------------------------------------------------------------
        # Analyze and visualize
        # -------------------------------------------------------------

        if analyze_clicked:

            if not source_code.strip():

                st.error("The uploaded file is empty.")

            else:

                with st.spinner("Analyzing source code..."):

                    try:

                        # Python analysis.
                        if suffix == ".py":

                            ast_text, ast_graph = python_ast_graph(
                                source_code
                            )

                            st.success("Python AST generated.")

                            st.subheader(
                                "Python Abstract Syntax Tree"
                            )

                            st.code(
                                ast_text,
                                language="python",
                            )

                            st.subheader("Python AST Graph")

                            st.graphviz_chart(ast_graph)

                        # Solidity analysis.
                        elif suffix == ".sol":

                            if not compiler_ready:

                                st.error(
                                    "Solidity compiler is not ready. "
                                    "Check the compiler details above."
                                )

                            else:

                                with tempfile.NamedTemporaryFile(
                                    mode="w",
                                    suffix=".sol",
                                    encoding="utf-8",
                                    delete=False,
                                ) as temp_file:

                                    temp_file.write(source_code)

                                    solidity_path = temp_file.name

                                try:

                                    reports, report_errors = (
                                        analyze_solidity(solidity_path)
                                    )

                                    st.subheader("Slither reports")

                                    if reports:

                                        report_choice = st.selectbox(
                                            "Select a report",
                                            list(reports.keys()),
                                        )

                                        selected_report = reports[
                                            report_choice
                                        ]

                                        dot_source = (
                                            extract_graphviz_from_report(
                                                selected_report
                                            )
                                        )

                                        if dot_source:

                                            st.graphviz_chart(
                                                dot_source
                                            )

                                        else:

                                            st.json(selected_report)

                                    else:

                                        st.warning(
                                            "Slither did not generate "
                                            "any reports."
                                        )

                                    if report_errors:

                                        st.warning(
                                            "Some Slither reports "
                                            "could not be generated:"
                                        )

                                        for error in report_errors:

                                            st.code(error)

                                    # Solidity AST visualization.
                                    try:

                                        (
                                            solidity_ast,
                                            solidity_graph,
                                        ) = solidity_ast_graph(
                                            source_code
                                        )

                                        st.subheader("Solidity AST")

                                        st.json(solidity_ast)

                                        st.subheader(
                                            "Solidity AST Graph"
                                        )

                                        st.graphviz_chart(
                                            solidity_graph
                                        )

                                    except Exception as ast_exc:

                                        st.warning(
                                            "Could not generate the "
                                            f"Solidity AST: {ast_exc}"
                                        )

                                finally:

                                    try:
                                        os.remove(solidity_path)

                                    except OSError:
                                        pass

                    except subprocess.TimeoutExpired:

                        st.error(
                            "Analysis timed out. The uploaded "
                            "contract may be too complex."
                        )

                    except Exception as exc:

                        st.error(
                            f"Analysis failed: {exc}"
                        )

        # -------------------------------------------------------------
        # AI interpretation
        # -------------------------------------------------------------

        if interpret_clicked:

            with st.spinner("Generating AI interpretation..."):

                try:

                    interpretation = interpret_code_with_llm(
                        source_code
                    )

                    st.subheader("AI code review")

                    st.markdown(interpretation)

                except Exception as exc:

                    st.error(
                        f"AI interpretation failed: {exc}"
                    )

else:

    if page != "Login":

        st.info(
            "Please log in from the sidebar to access the analyzer."
        )
