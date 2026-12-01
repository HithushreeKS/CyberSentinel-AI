import hashlib
import json

import streamlit as st

from config import ACTIVITY_LOG_PATH, LOGIN_LOG_PATH
from modules.ai_investigator import generate_investigation, recommended_action
from modules.audit_logger import append_audit_event, initialize_audit_logs
from modules.detection_engine import run_threat_analysis
from modules.incident_response import get_incidents, init_db, save_incidents, update_incident
from modules.log_processor import (
    empty_activity_frame,
    empty_login_frame,
    load_csv,
    load_uploaded,
    normalize_activity_frame,
    normalize_login_frame,
    split_log_frame,
)


def initialize_page_context() -> None:
    """Provide shared log and audit state for app navigation and direct pages."""
    init_db()
    if "logins" not in st.session_state:
        st.session_state.logins = normalize_login_frame(load_csv(LOGIN_LOG_PATH))
    if "activities" not in st.session_state:
        st.session_state.activities = normalize_activity_frame(load_csv(ACTIVITY_LOG_PATH))
    if "alerts" not in st.session_state:
        st.session_state.alerts = None
    if "incidents" not in st.session_state:
        persisted = get_incidents()
        st.session_state.incidents = persisted if not persisted.empty else None
    st.session_state.setdefault("uploaded_logs", None)
    st.session_state.setdefault("uploaded_log_signature", "")
    initialize_audit_logs()


def analyze_current_logs() -> tuple:
    """Run detection once on the current shared login and activity frames."""
    alerts, incidents = run_threat_analysis(
        st.session_state["logins"],
        st.session_state["activities"],
    )
    if not incidents.empty:
        for index, incident in incidents.iterrows():
            session_id = str(incident["session_id"])
            login_rows = st.session_state["logins"][
                st.session_state["logins"]["session_id"].astype(str) == session_id
            ]
            activity_rows = st.session_state["activities"][
                st.session_state["activities"]["session_id"].astype(str) == session_id
            ]
            explanation = generate_investigation(
                incident.to_dict(),
                login_rows.iloc[0] if not login_rows.empty else None,
                activity_rows,
            )
            incidents.at[index, "investigation_explanation"] = explanation
            incidents.at[index, "recommended_action"] = recommended_action(
                int(incident["risk_score"]),
                str(incident["severity"]),
            )

        save_incidents(incidents)
        for _, incident in incidents.iterrows():
            append_audit_event(
                "incident_detected",
                str(incident["evidence"]),
                incident_id=str(incident["incident_id"]),
                username=str(incident["username"]),
                risk_score=int(incident["risk_score"]),
                severity=str(incident["severity"]),
            )

    st.session_state["alerts"] = alerts
    st.session_state["incidents"] = get_incidents() if not incidents.empty else incidents
    return alerts, incidents


def process_uploaded_logs(uploaded_file) -> tuple[int, int]:
    raw_logs = load_uploaded(uploaded_file)
    logins, activities = split_log_frame(raw_logs)
    if logins is None and activities is None:
        raise ValueError("The uploaded file contains no recognized login or post-login activity records.")

    st.session_state["uploaded_logs"] = raw_logs
    st.session_state["logins"] = logins if logins is not None else empty_login_frame()
    st.session_state["activities"] = activities if activities is not None else empty_activity_frame()
    st.session_state["uploaded_log_signature"] = hashlib.sha256(uploaded_file.getvalue()).hexdigest()

    login_count = len(st.session_state["logins"])
    activity_count = len(st.session_state["activities"])
    append_audit_event(
        "file_upload",
        f"Loaded {login_count} login and {activity_count} post-login activity record(s).",
        actor="analyst",
        file_name=str(getattr(uploaded_file, "name", "uploaded log")),
    )
    analyze_current_logs()
    return login_count, activity_count


def render_shared_upload_widget() -> None:
    initialize_page_context()
    uploaded_file = st.sidebar.file_uploader(
        "Upload security logs",
        type=["csv", "json"],
        key="shared_security_log_uploader",
        help="Upload combined login/activity records or either supported log format. Results are shared across pages.",
    )
    if uploaded_file is None:
        return

    signature = hashlib.sha256(uploaded_file.getvalue()).hexdigest()
    if signature == st.session_state["uploaded_log_signature"]:
        return

    try:
        login_count, activity_count = process_uploaded_logs(uploaded_file)
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError):
        st.sidebar.error("Could not read the uploaded file. Check its JSON/CSV syntax and required columns.")
        return

    st.sidebar.success(f"Loaded {login_count} logins and {activity_count} activities; analysis is complete.")


def record_analyst_response(
    incident_id: str,
    action: str,
    decision: str,
    status: str,
) -> None:
    incidents = get_incidents()
    matching = incidents[incidents["incident_id"] == incident_id]
    username = str(matching.iloc[0]["username"]) if not matching.empty else ""
    update_incident(incident_id, decision, status)
    append_audit_event(
        "analyst_response",
        f"{action}: {decision}; incident status set to {status}. Simulated action only.",
        actor="analyst",
        incident_id=incident_id,
        username=username,
    )
    st.session_state["incidents"] = get_incidents()
