import sys
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from config import APP_SUBTITLE, APP_TITLE, ACTIVITY_LOG_PATH, LOGIN_LOG_PATH
from modules.log_processor import load_csv, normalize_activity_frame, normalize_login_frame
from modules.page_context import analyze_current_logs, initialize_page_context
from modules.live_monitor import get_live_activities
st.set_page_config(page_title=APP_TITLE, page_icon="CS", layout="wide")

initialize_page_context()


def load_demo():
    st.session_state.logins = normalize_login_frame(load_csv(LOGIN_LOG_PATH))
    st.session_state.activities = normalize_activity_frame(load_csv(ACTIVITY_LOG_PATH))
    st.session_state.uploaded_logs = None
    st.session_state.alerts = None
    st.session_state.incidents = None


def run_analysis():
    analyze_current_logs()


st.markdown(
    """
    <style>
    .stApp { background: #07111f; }
    [data-testid="stSidebar"] { background: #0b1729; border-right: 1px solid #18304f; }
    .block-container { padding-top: 1.5rem; }
    h1,h2,h3,p,label,span { color: #eaf2ff; }
    [data-testid="stMetric"] {
        background: linear-gradient(145deg,#10233d,#0b1a2e);
        border: 1px solid #1a3a60;
        border-radius: 12px;
        padding: 14px;
    }
    .stButton>button { border-radius: 8px; border: 1px solid #2d66a8; }
    </style>
    """,
    unsafe_allow_html=True,
)

with st.sidebar:
    st.markdown("### CYBERSENTINEL AI")
    st.caption(APP_SUBTITLE)
    st.divider()
    page = st.radio(
        "Navigation",
        [
            "Dashboard",
            "Live Activity Monitor",
            "Login Monitoring",
            "Post-Login Activity",
            "Threat Detection",
            "AI Investigation",
            "Risk Analysis",
            "Incident Response",
            "Incident History",
            "Reports",
            "About CyberSentinel AI",
        ],
        label_visibility="collapsed",
    )
    st.divider()
    c1, c2 = st.columns(2)
    c1.button("LOAD DEMO DATA", use_container_width=True, on_click=load_demo)
    c2.button("RUN THREAT ANALYSIS", use_container_width=True, on_click=run_analysis)
    st.caption("Prototype mode - simulated actions only")

if page == "Live Activity Monitor":

    st.title("Live Activity Monitor")
    st.caption("Monitoring simulated activity received from Laptop 2")

    if st.button("REFRESH LIVE ACTIVITIES"):
        st.rerun()

    df, message = get_live_activities()

    st.info(message)

    if not df.empty:

        col1, col2, col3 = st.columns(3)

        col1.metric("Total Activity Events", len(df))

        col2.metric(
            "Active Sessions",
            df["session_id"].nunique()
        )

        col3.metric(
            "Restricted Attempts",
            int(df["restricted_attempts"].sum())
        )

        st.subheader("Received Activity Records")
        st.dataframe(df, use_container_width=True)

    else:
        st.warning("No live activities found yet.")

elif page == "Dashboard":
    from pages.dashboard import render
elif page == "Login Monitoring":
    from pages.login_monitoring import render
elif page == "Post-Login Activity":
    from pages.post_login_activity import render
elif page == "Threat Detection":
    from pages.threat_detection import render
elif page == "AI Investigation":
    from pages.ai_investigation import render
elif page == "Risk Analysis":
    from pages.risk_analysis import render
elif page == "Incident Response":
    from pages.incident_response import render
elif page == "Incident History":
    from pages.incident_history import render
elif page == "Reports":
    from pages.reports import render
else:
    from pages.about import render

if page != "Live Activity Monitor":
    render()
