import sys
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from modules.incident_response import get_incidents
from modules.page_context import initialize_page_context, record_analyst_response, render_shared_upload_widget


def render():
    initialize_page_context()
    render_shared_upload_widget()
    st.title("Incident Response")
    st.caption("All actions are simulated. Sensitive actions require administrator approval.")
    incidents = get_incidents()
    if incidents.empty:
        st.info("No incidents require response.")
        return

    selected = st.selectbox("Select incident", incidents["incident_id"].tolist())
    row = incidents[incidents["incident_id"] == selected].iloc[0]
    st.markdown(f"**User:** {row['username']}  |  **Session:** {row['session_id']}  |  **Severity:** {row['severity']}")
    st.write(row["recommended_action"])

    c1, c2, c3, c4 = st.columns(4)
    if c1.button("Approve Action", use_container_width=True):
        record_analyst_response(selected, "Approve Action", "Approved", "Contained")
        st.success("Sensitive action approved and marked Contained.")
        st.rerun()
    if c2.button("Reject Action", use_container_width=True):
        record_analyst_response(selected, "Reject Action", "Rejected", "Closed")
        st.warning("Recommended action rejected.")
        st.rerun()
    if c3.button("Mark Investigating", use_container_width=True):
        record_analyst_response(selected, "Mark Investigating", "Pending", "Investigating")
        st.info("Incident marked as investigating.")
        st.rerun()
    if c4.button("Mark Resolved", use_container_width=True):
        record_analyst_response(
            selected,
            "Mark Resolved",
            row["administrator_decision"],
            "Resolved",
        )
        st.success("Incident marked resolved.")
        st.rerun()

    st.subheader("Simulated Response Actions")
    st.caption("These controls only record a simulated analyst decision; they do not affect real accounts or sessions.")
    a1, a2, a3 = st.columns(3)
    if a1.button("Trigger MFA", use_container_width=True):
        record_analyst_response(selected, "Trigger MFA", "Approved", "Investigating")
        st.success("MFA challenge recorded as a simulated action.")
        st.rerun()
    if a2.button("Restrict Session", use_container_width=True):
        record_analyst_response(selected, "Restrict Session", "Approved", "Contained")
        st.success("Session restriction recorded as a simulated action.")
        st.rerun()
    if a3.button("Block Account", use_container_width=True):
        record_analyst_response(selected, "Block Account", "Approved", "Contained")
        st.success("Account block recorded as a simulated action.")
        st.rerun()


if __name__ == "__main__":
    st.set_page_config(page_title="CyberSentinel AI", page_icon="CS", layout="wide")
    render()
