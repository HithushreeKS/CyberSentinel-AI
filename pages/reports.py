import sys
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from modules.incident_response import get_incidents
from modules.page_context import initialize_page_context, render_shared_upload_widget
from modules.report_generator import (
    build_html_report,
    build_incident_narratives,
    build_markdown_report,
    report_generated_at,
)


def _download_csv(frame: pd.DataFrame, filename: str, label: str) -> None:
    st.download_button(
        label,
        frame.to_csv(index=False).encode("utf-8"),
        file_name=filename,
        mime="text/csv",
    )


def render() -> None:
    initialize_page_context()
    render_shared_upload_widget()
    st.title("Security Incident Report")
    st.caption("Executive-ready summary grounded in the uploaded login, activity, and audit records.")

    logins = st.session_state["logins"]
    activities = st.session_state["activities"]
    uploaded_logs = st.session_state["uploaded_logs"]
    incidents = get_incidents()
    audit_logs = st.session_state["audit_logs"]

    narratives = build_incident_narratives(
        incidents,
        logins,
        activities,
        audit_logs,
        uploaded_logs,
    )
    total_sessions = int(logins["session_id"].nunique()) if "session_id" in logins else 0
    critical_incidents = int((incidents["severity"] == "Critical").sum()) if not incidents.empty else 0
    contained_threats = int((incidents["status"] == "Contained").sum()) if not incidents.empty else 0
    generated_at = report_generated_at()

    st.header("Executive Summary")
    kpi1, kpi2, kpi3 = st.columns(3)
    kpi1.metric("Total Sessions", total_sessions)
    kpi2.metric("Critical Incidents", critical_incidents)
    kpi3.metric("Contained Threats", contained_threats)

    st.subheader("Incident Narratives")
    if not narratives:
        st.info("No flagged incidents are available. Upload security logs or run threat analysis.")
    for narrative in narratives:
        st.markdown(
            f"#### {narrative['username']} — {narrative['severity']} "
            f"({narrative['risk_score']}/100)"
        )
        st.write(narrative["narrative"])
        st.caption(
            f"Incident {narrative['incident_id']} · Session {narrative['session_id']} · "
            f"{narrative['timestamp']} · Status: {narrative['status']}"
        )
        st.divider()

    st.subheader("Incident Summary")
    summary_columns = [
        "incident_id",
        "username",
        "session_id",
        "detection_timestamp",
        "severity",
        "risk_score",
        "status",
    ]
    if incidents.empty:
        summary_table = pd.DataFrame(columns=summary_columns)
        st.info("No incident records are available.")
    else:
        summary_table = incidents[summary_columns].copy()
        st.dataframe(summary_table, use_container_width=True, hide_index=True)

    html_report = build_html_report(
        generated_at,
        total_sessions,
        critical_incidents,
        contained_threats,
        narratives,
    )
    text_report = build_markdown_report(
        generated_at,
        total_sessions,
        critical_incidents,
        contained_threats,
        narratives,
    )
    st.subheader("Download Reports")
    download_html, download_text = st.columns(2)
    download_html.download_button(
        "Download Human-Readable Report (.html)",
        html_report.encode("utf-8"),
        file_name="security_incident_report.html",
        mime="text/html",
        use_container_width=True,
    )
    download_text.download_button(
        "Download Executive Summary (.md)",
        text_report.encode("utf-8"),
        file_name="security_executive_summary.md",
        mime="text/markdown",
        use_container_width=True,
    )

    with st.expander("Raw CSV exports"):
        suspicious = (
            incidents[incidents["severity"].isin(["Medium", "High", "Critical"])]
            if not incidents.empty
            else incidents
        )
        _download_csv(logins, "login_activity.csv", "Download Login Activity CSV")
        _download_csv(activities, "post_login_activity.csv", "Download Post-Login Activity CSV")
        _download_csv(suspicious, "suspicious_sessions.csv", "Download Suspicious Sessions CSV")
        _download_csv(incidents, "incident_records.csv", "Download Incident Records CSV")
        _download_csv(
            pd.DataFrame(audit_logs),
            "audit_logs.csv",
            "Download Audit Log CSV",
        )


if __name__ == "__main__":
    st.set_page_config(page_title="CyberSentinel AI", page_icon="CS", layout="wide")
    render()
