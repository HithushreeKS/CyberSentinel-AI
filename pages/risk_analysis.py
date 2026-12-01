import sys
from pathlib import Path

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
    st.title("Risk Analysis")
    incidents = get_incidents()
    if incidents.empty:
        st.info("No risk analysis is available. Run threat analysis first.")
        return

    left, right = st.columns([2, 1])
    left.plotly_chart(
        px.scatter(
            incidents,
            x="detection_timestamp",
            y="risk_score",
            color="severity",
            hover_data=["incident_id", "username", "indicators"],
            title="Session Risk Scores",
            range_y=[0, 100],
            color_discrete_map={"Low": "#34d399", "Medium": "#f59e0b", "High": "#f97316", "Critical": "#ef4444"},
        ),
        use_container_width=True,
    )
    right.dataframe(
        incidents[["incident_id", "username", "risk_score", "severity", "risk_reasons"]],
        use_container_width=True,
        hide_index=True,
    )
    st.subheader("Reason Breakdown")
    selected = st.selectbox("Incident", incidents["incident_id"].tolist())
    row = incidents[incidents["incident_id"] == selected].iloc[0]
    st.write(row["risk_reasons"] or "No risk reasons recorded.")


if __name__ == "__main__":
    st.set_page_config(page_title="CyberSentinel AI", page_icon="CS", layout="wide")
    render()
