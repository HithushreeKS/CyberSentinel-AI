import sys
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from modules.page_context import initialize_page_context, render_shared_upload_widget


def render():
    initialize_page_context()
    render_shared_upload_widget()
    st.title("About CyberSentinel AI")
    st.markdown(
        """
        **CyberSentinel AI** is a local cybersecurity monitoring prototype for detecting compromised
        credentials and suspicious post-login behavior.

        The system correlates login evidence with session activity, applies weighted explainable rules,
        generates template or API-backed investigations, and provides a fully simulated incident response
        workflow. It does not connect to real accounts or block real users.

        ### Detection workflow
        1. Import login and post-login logs.
        2. Compare login patterns with per-user baselines.
        3. Correlate session activity and calculate a 0-100 risk score.
        4. Generate explanations and recommended simulated actions.
        5. Approve, reject, investigate, or resolve incidents.

        ### Local LLM configuration
        Set `CYBERSENTINEL_LLM_API_KEY` for an external API. `OPENAI_API_KEY` is also supported.
        Without a key, the application uses a structured evidence-based template.
        """
    )


if __name__ == "__main__":
    st.set_page_config(page_title="CyberSentinel AI", page_icon="CS", layout="wide")
    render()
