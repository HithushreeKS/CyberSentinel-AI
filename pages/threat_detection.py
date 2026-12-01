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
    st.title("Threat Detection")
    st.caption("Evidence-based rules correlated against per-user historical baselines")

    rules = [
        ("Unfamiliar Device", "20", "New device outside a user's known devices"),
        ("Unfamiliar Location", "20", "Login location outside the historical baseline"),
        ("Unusual Login Time", "10", "Login outside the user's normal 2-hour pattern"),
        ("Multiple Failed Attempts", "10", "Three or more failures before success"),
        ("Unusual File Access", "15", "High frequency, repeated attempts, or unusual file activity"),
        ("Bulk Downloads", "25", "100 or more downloaded files in a session"),
        ("Restricted Resource Access", "20", "At least one restricted-resource access"),
    ]
    for name, weight, description in rules:
        c1, c2, c3 = st.columns([2, 1, 5])
        c1.markdown(f"**{name}**")
        c2.markdown(f"`+{weight}`")
        c3.write(description)

    st.divider()
    alerts = st.session_state.alerts
    if alerts is None:
        incidents = st.session_state.incidents
        if incidents is not None and not incidents.empty:
            st.dataframe(incidents, use_container_width=True, hide_index=True)
        else:
            st.info("Run THREAT ANALYSIS from the sidebar.")
    elif alerts.empty:
        st.success("No suspicious sessions detected in the current data.")
    else:
        st.dataframe(alerts, use_container_width=True, hide_index=True)


if __name__ == "__main__":
    st.set_page_config(page_title="CyberSentinel AI", page_icon="CS", layout="wide")
    render()
