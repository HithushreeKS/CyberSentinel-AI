import sys
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pandas as pd

from modules.audit_logger import AUDIT_FIELDS
from modules.incident_response import get_incidents
from modules.page_context import initialize_page_context, render_shared_upload_widget


def render():
    initialize_page_context()
    render_shared_upload_widget()
    st.title("Incident History")

    st.subheader("Audit Log")
    audit_logs = pd.DataFrame(st.session_state["audit_logs"], columns=AUDIT_FIELDS)
    if audit_logs.empty:
        st.info("No upload, detection, or analyst-response events have been recorded.")
    else:
        st.dataframe(audit_logs.sort_values("timestamp", ascending=False), use_container_width=True, hide_index=True)
        st.download_button(
            "Download Audit Log CSV",
            audit_logs.to_csv(index=False).encode("utf-8"),
            "audit_logs.csv",
            "text/csv",
        )

    st.divider()
    st.subheader("Incident History")
    incidents = get_incidents()
    if incidents.empty:
        st.info("No persisted incident records.")
        return

    c1, c2, c3 = st.columns(3)
    search = c1.text_input("Search")
    risk_filter = c2.multiselect("Risk level", ["Low", "Medium", "High", "Critical"])
    date_filter = c3.date_input("On or after")

    filtered = incidents.copy()
    if search:
        mask = filtered.astype(str).apply(lambda column: column.str.contains(search, case=False, na=False)).any(axis=1)
        filtered = filtered[mask]
    if risk_filter:
        filtered = filtered[filtered["severity"].isin(risk_filter)]
    if date_filter:
        filtered = filtered[pd_timestamp(filtered["detection_timestamp"]) >= str(date_filter)]

    st.dataframe(filtered, use_container_width=True, hide_index=True)
    if not filtered.empty:
        selected = st.selectbox("View report", filtered["incident_id"].tolist())
        row = filtered[filtered["incident_id"] == selected].iloc[0]
        st.markdown("### Complete Incident Report")
        st.json(row.to_dict())


def pd_timestamp(series):
    return pd.to_datetime(series, errors="coerce").dt.strftime("%Y-%m-%d")


if __name__ == "__main__":
    st.set_page_config(page_title="CyberSentinel AI", page_icon="CS", layout="wide")
    render()
