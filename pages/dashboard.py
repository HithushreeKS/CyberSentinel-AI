import sys
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from modules.incident_response import get_incidents
from modules.page_context import initialize_page_context, render_shared_upload_widget


def render():
    initialize_page_context()
    render_shared_upload_widget()
    st.title("Security Operations Dashboard")
    logins = st.session_state.logins
    incidents = get_incidents()

    successful = logins["login_status"].astype(str).str.contains("success", case=False, na=False).sum() if not logins.empty else 0
    failed = logins["login_status"].astype(str).str.contains("failed", case=False, na=False).sum() if not logins.empty else 0
    suspended = incidents[incidents["status"] == "Contained"].shape[0] if not incidents.empty else 0
    high = incidents[incidents["severity"].isin(["High", "Critical"])].shape[0] if not incidents.empty else 0
    critical = incidents[incidents["severity"] == "Critical"].shape[0] if not incidents.empty else 0
    suspicious = incidents.shape[0] if not incidents.empty else 0

    metrics = [
        ("Total Login Attempts", len(logins), None),
        ("Successful Logins", int(successful), None),
        ("Failed Logins", int(failed), None),
        ("Suspicious Sessions", suspicious, None),
        ("High-Risk Incidents", high, None),
        ("Critical Incidents", critical, None),
        ("Contained Incidents", suspended, None),
    ]
    columns = st.columns(len(metrics))
    for column, (label, value, _) in zip(columns, metrics):
        column.metric(label, value)

    st.divider()
    left, right = st.columns(2)
    if not logins.empty:
        trend = logins.dropna(subset=["timestamp"]).copy()
        trend["hour"] = trend["timestamp"].dt.floor("h").dt.strftime("%Y-%m-%d %H:%M")
        activity = trend.groupby(["hour", "login_status"]).size().reset_index(name="attempts")
        left.plotly_chart(
            px.line(activity, x="hour", y="attempts", color="login_status", title="Login Activity Over Time"),
            use_container_width=True,
        )
    if not incidents.empty:
        right.plotly_chart(
            px.pie(incidents, names="severity", title="Risk Distribution", hole=0.45,
                   color="severity",
                   color_discrete_map={"Low": "#34d399", "Medium": "#f59e0b", "High": "#f97316", "Critical": "#ef4444"}),
            use_container_width=True,
        )
    else:
        right.info("Run threat analysis to generate risk distribution.")

    left, right = st.columns(2)
    if not logins.empty:
        normal_count = successful
        suspicious_sessions = incidents["session_id"].nunique() if not incidents.empty else 0
        session_mix = pd.DataFrame({"Type": ["Normal", "Suspicious"], "Sessions": [max(0, normal_count - suspicious_sessions), suspicious_sessions]})
        left.plotly_chart(px.bar(session_mix, x="Type", y="Sessions", title="Normal vs Suspicious Sessions",
                                 color="Type", color_discrete_map={"Normal": "#34d399", "Suspicious": "#ef4444"}),
                          use_container_width=True)
    if not incidents.empty:
        incident_trend = incidents.copy()
        incident_trend["date"] = pd.to_datetime(incident_trend["detection_timestamp"], errors="coerce").dt.date.astype(str)
        trend = incident_trend.groupby("date").size().reset_index(name="alerts")
        right.plotly_chart(px.area(trend, x="date", y="alerts", title="Suspicious Activity Trends"),
                           use_container_width=True)
    else:
        right.info("No recent suspicious activity.")

    st.subheader("Recent Alerts")
    if incidents.empty:
        st.info("No alerts are available. Load demo data and run threat analysis.")
    else:
        st.dataframe(
            incidents[["incident_id", "username", "detection_timestamp", "severity", "risk_score", "status"]].head(10),
            use_container_width=True,
            hide_index=True,
        )


if __name__ == "__main__":
    st.set_page_config(page_title="CyberSentinel AI", page_icon="CS", layout="wide")
    render()
