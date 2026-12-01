import sys
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from modules.incident_response import get_incidents
from modules.page_context import initialize_page_context, render_shared_upload_widget


def render():
    initialize_page_context()
    render_shared_upload_widget()
    st.title("AI Investigation")
    incidents = get_incidents()
    if incidents.empty:
        st.info("No suspicious incidents are available for investigation.")
        return

    selected = st.selectbox("Incident", incidents["incident_id"].tolist())
    row = incidents[incidents["incident_id"] == selected].iloc[0]
    c1, c2, c3 = st.columns(3)
    c1.metric("Username", row["username"])
    c2.metric("Risk Score", f"{row['risk_score']}/100")
    c3.metric("Risk Level", row["severity"])

    st.markdown("### Session Evidence")
    st.write(row["evidence"])
    st.markdown("### AI-Generated Explanation")
    st.write(row["investigation_explanation"] or "Run threat analysis to generate an investigation.")
    st.markdown("### Recommended Action")
    st.write(row["recommended_action"] or "No action recommended.")


if __name__ == "__main__":
    st.set_page_config(page_title="CyberSentinel AI", page_icon="CS", layout="wide")
    render()
