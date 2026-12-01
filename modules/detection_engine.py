from typing import Any

import pandas as pd

from modules.log_processor import get_login_activity_baseline
from modules.risk_scoring import calculate_risk


def _hour_is_usual(hour: int, usual_hours: set[int]) -> bool:
    if not usual_hours:
        return True
    return any(min(abs(hour - h), 24 - abs(hour - h)) <= 2 for h in usual_hours)


def run_threat_analysis(logins: pd.DataFrame, activities: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    if logins is None or logins.empty:
        return pd.DataFrame(), pd.DataFrame()

    baseline = get_login_activity_baseline(logins)
    failed_by_user_session: dict[tuple[str, str], int] = {}
    for _, row in logins.iterrows():
        key = (str(row.get("username", "")), str(row.get("session_id", "")))
        status = str(row.get("login_status", "")).lower()
        if "failed" in status:
            failed_by_user_session[key] = failed_by_user_session.get(key, 0) + int(row.get("failed_attempts", 0) or 1)

    activity_by_session = activities.groupby("session_id", dropna=False) if activities is not None and not activities.empty else None
    incidents: list[dict[str, Any]] = []
    alerts: list[dict[str, Any]] = []

    successful = logins[logins["login_status"].astype(str).str.contains("success", case=False, na=False)]
    for _, login in successful.iterrows():
        username = str(login.get("username", "unknown"))
        session_id = str(login.get("session_id", ""))
        timestamp = login.get("timestamp")
        device = str(login.get("device", ""))
        location = str(login.get("location", ""))
        hour = timestamp.hour if pd.notna(timestamp) else 12
        indicators: list[str] = []
        evidence: list[str] = []

        user_baseline = baseline.get(username, {})
        known_devices = user_baseline.get("devices", set())
        known_locations = user_baseline.get("locations", set())
        known_hours = user_baseline.get("hours", set())

        if known_devices and device not in known_devices:
            indicators.append("unfamiliar_device")
            evidence.append(f"Device '{device}' is not in the user's historical baseline.")
        if known_locations and location not in known_locations:
            indicators.append("unfamiliar_location")
            evidence.append(f"Login location '{location}' differs from known locations.")
        if known_hours and not _hour_is_usual(hour, known_hours):
            indicators.append("unusual_login_time")
            evidence.append(f"Login occurred at {hour:02d}:00 outside the user's normal hours.")

        failed_count = failed_by_user_session.get((username, session_id), 0)
        if failed_count >= 3:
            indicators.append("multiple_failed_attempts")
            evidence.append(f"{failed_count} failed attempt(s) preceded this successful session.")

        session_activity = pd.DataFrame()
        if activity_by_session is not None:
            try:
                session_activity = activity_by_session.get_group(session_id)
            except KeyError:
                session_activity = pd.DataFrame()
        if not session_activity.empty:
            files_accessed = int(session_activity["files_accessed"].sum())
            bulk_downloads = int(session_activity["bulk_downloads"].sum())
            restricted = int(session_activity["restricted_resource_access"].sum())
            frequency = int(session_activity["access_frequency"].max())
            repeated = int(session_activity["repeated_attempts"].sum())
            unusual_file = int(session_activity["unusual_file_activity"].sum())

            if frequency >= 200 or repeated >= 20 or unusual_file >= 1:
                indicators.append("unusual_file_access")
                evidence.append(
                    f"Post-login activity: {files_accessed} files accessed, frequency {frequency}, "
                    f"{repeated} repeated attempts."
                )
            if bulk_downloads >= 100:
                indicators.append("bulk_download")
                evidence.append(f"{bulk_downloads} bulk file downloads detected.")
            if restricted >= 1:
                indicators.append("restricted_resource_access")
                evidence.append(f"{restricted} restricted-resource access attempt(s) detected.")

            if (
                "unfamiliar_device" in indicators
                and ("bulk_download" in indicators or "restricted_resource_access" in indicators)
            ):
                evidence.append("Correlation detected: a new device was followed by high-risk file activity.")

        score, level, reasons = calculate_risk(indicators)
        if indicators:
            incident_id = f"CS-{pd.Timestamp(timestamp).strftime('%Y%m%d')}-{session_id[-6:] or '000000'}"
            incidents.append({
                "incident_id": incident_id,
                "username": username,
                "session_id": session_id,
                "detection_timestamp": timestamp,
                "risk_score": score,
                "severity": level,
                "evidence": " | ".join(evidence),
                "indicators": ", ".join(indicators),
                "risk_reasons": " | ".join(reasons),
                "status": "Open",
                "administrator_decision": "Pending",
                "investigation_explanation": "",
                "recommended_action": "",
            })
            alerts.append({
                "timestamp": timestamp,
                "username": username,
                "session_id": session_id,
                "detection_type": ", ".join(indicators),
                "evidence": " | ".join(evidence),
                "severity": level,
                "risk_score": score,
                "risk_contribution": " | ".join(reasons),
            })

    return pd.DataFrame(alerts), pd.DataFrame(incidents)
