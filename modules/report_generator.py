from datetime import datetime
from html import escape
from typing import Any

import pandas as pd


INDICATOR_LABELS = {
    "unfamiliar_device": "a device outside the user's historical baseline",
    "unfamiliar_location": "a location outside the user's historical baseline",
    "unusual_login_time": "a login outside the user's usual time pattern",
    "multiple_failed_attempts": "multiple failed sign-in attempts before success",
    "unusual_file_access": "unusually frequent or repeated file access",
    "bulk_download": "bulk file downloads",
    "restricted_resource_access": "restricted-resource access",
}


def _display(value: Any) -> str:
    if value is None or pd.isna(value) or str(value).strip() in {"", "nan", "NaT"}:
        return "not recorded"
    return str(value)


def _session_rows(frame: pd.DataFrame, session_id: str) -> pd.DataFrame:
    if frame is None or frame.empty or "session_id" not in frame.columns:
        return pd.DataFrame()
    return frame[frame["session_id"].astype(str) == session_id]


def _response_actions(audit_logs: list[dict[str, Any]], incident_id: str) -> list[str]:
    actions = []
    for event in audit_logs:
        if (
            event.get("event_type") == "analyst_response"
            and str(event.get("incident_id", "")) == incident_id
        ):
            details = str(event.get("details", "")).strip()
            action = details.split(":", 1)[0].strip()
            if action and action not in actions:
                actions.append(action)
    return actions


def _activity_summary(
    activity_rows: pd.DataFrame,
    uploaded_logs: pd.DataFrame,
    session_id: str,
) -> str:
    if activity_rows.empty:
        activity_text = "No correlated post-login activity is available in the current log set."
    else:
        descriptions = []
        if "files_accessed" in activity_rows:
            files = int(pd.to_numeric(activity_rows["files_accessed"], errors="coerce").fillna(0).sum())
            if files:
                descriptions.append(f"accessed {files} file(s)")
        if "bulk_downloads" in activity_rows:
            downloads = int(pd.to_numeric(activity_rows["bulk_downloads"], errors="coerce").fillna(0).sum())
            if downloads:
                descriptions.append(f"bulk-downloaded {downloads} file(s)")
        if "restricted_resource_access" in activity_rows:
            restricted = int(
                pd.to_numeric(activity_rows["restricted_resource_access"], errors="coerce").fillna(0).sum()
            )
            if restricted:
                descriptions.append(f"attempted {restricted} restricted-resource access(es)")
        if "access_frequency" in activity_rows:
            frequency = int(pd.to_numeric(activity_rows["access_frequency"], errors="coerce").fillna(0).max())
            if frequency >= 200:
                descriptions.append(f"reached an access frequency of {frequency}")
        if "repeated_attempts" in activity_rows:
            repeated = int(pd.to_numeric(activity_rows["repeated_attempts"], errors="coerce").fillna(0).sum())
            if repeated:
                descriptions.append(f"made {repeated} repeated access attempt(s)")
        if "unusual_file_activity" in activity_rows:
            unusual = int(pd.to_numeric(activity_rows["unusual_file_activity"], errors="coerce").fillna(0).sum())
            if unusual:
                descriptions.append("triggered an unusual-file-activity indicator")
        activity_text = (
            "; ".join(descriptions) + "."
            if descriptions
            else "The correlated session had no unusual file actions recorded."
        )

    raw_rows = _session_rows(uploaded_logs, session_id)
    if not raw_rows.empty:
        actions = []
        resources = []
        for column, collection in (("post_login_action", actions), ("resource_name", resources)):
            if column not in raw_rows.columns:
                continue
            for value in raw_rows[column].dropna().astype(str):
                clean_value = value.strip()
                if clean_value and clean_value.lower() not in {"nan", "none"} and clean_value not in collection:
                    collection.append(clean_value)
        if actions:
            activity_text += " Recorded action(s): " + ", ".join(
                action.replace("_", " ") for action in actions
            ) + "."
        if resources:
            activity_text += " Recorded resource(s): " + ", ".join(resources) + "."
    return activity_text


def build_incident_narratives(
    incidents: pd.DataFrame,
    logins: pd.DataFrame,
    activities: pd.DataFrame,
    audit_logs: list[dict[str, Any]],
    uploaded_logs: pd.DataFrame | None = None,
) -> list[dict[str, Any]]:
    narratives = []
    if incidents is None or incidents.empty:
        return narratives

    for _, incident in incidents.iterrows():
        incident_id = str(incident.get("incident_id", ""))
        username = _display(incident.get("username"))
        session_id = str(incident.get("session_id", ""))
        login_rows = _session_rows(logins, session_id)
        activity_rows = _session_rows(activities, session_id)
        raw_logs = uploaded_logs if uploaded_logs is not None else pd.DataFrame()
        login = login_rows.iloc[0] if not login_rows.empty else None
        risk_score = int(incident.get("risk_score", 0))
        severity = _display(incident.get("severity"))

        if login is None:
            sign_in = (
                f"Incident {incident_id} is associated with {username}, session {session_id}; "
                "the matching login details are not present in the current log set."
            )
        else:
            status = str(login.get("login_status", "")).replace("_", " ")
            time_value = pd.to_datetime(login.get("timestamp"), errors="coerce")
            login_time = time_value.strftime("%Y-%m-%d %H:%M") if pd.notna(time_value) else "an unrecorded time"
            sign_in = (
                f"{username} logged in with status '{status}' at {login_time} from "
                f"{_display(login.get('location'))}, using {_display(login.get('device'))} "
                f"(IP {_display(login.get('ip_address'))}); session {session_id}."
            )

        activity_text = _activity_summary(activity_rows, raw_logs, session_id)
        indicators = [
            item.strip()
            for item in str(incident.get("indicators", "")).split(",")
            if item.strip()
        ]
        reasons = [
            INDICATOR_LABELS.get(indicator, indicator.replace("_", " "))
            for indicator in indicators
        ]
        if reasons:
            risk_reason = "The score reflects " + ", ".join(reasons) + "."
        else:
            risk_reason = "The detection record did not include a specific indicator explanation."
        if incident.get("risk_reasons"):
            risk_reason += f" Recorded contributions: {incident['risk_reasons']}."
        if severity.lower() == "critical":
            risk_reason += (
                f" A score of {risk_score}/100 is Critical because it is within the "
                "80–100 critical-risk band."
            )
        else:
            risk_reason += f" The calculated risk score is {risk_score}/100 ({severity})."

        actions = _response_actions(audit_logs, incident_id)
        status = _display(incident.get("status"))
        if actions:
            response = f"Recorded simulated analyst response: {', '.join(actions)}. Incident status: {status}."
        elif status == "Contained":
            response = (
                "The incident is marked Contained, but the audit log does not identify a specific action."
            )
        else:
            response = f"No containment action is recorded. Current incident status: {status}."

        narratives.append(
            {
                "incident_id": incident_id,
                "username": username,
                "session_id": session_id,
                "timestamp": _display(incident.get("detection_timestamp")),
                "risk_score": risk_score,
                "severity": severity,
                "status": status,
                "activity": activity_text,
                "risk_reason": risk_reason,
                "response": response,
                "narrative": f"{sign_in} {activity_text} {risk_reason} {response}",
            }
        )
    return narratives


def build_html_report(
    generated_at: str,
    total_sessions: int,
    critical_incidents: int,
    contained_threats: int,
    narratives: list[dict[str, Any]],
) -> str:
    cards = (
        ("Total Sessions", total_sessions),
        ("Critical Incidents", critical_incidents),
        ("Contained Threats", contained_threats),
    )
    metric_html = "".join(
        f'<div class="metric"><span>{escape(str(label))}</span><strong>{int(value)}</strong></div>'
        for label, value in cards
    )
    if narratives:
        rows = "".join(
            "<tr>"
            f"<td>{escape(item['incident_id'])}</td>"
            f"<td>{escape(item['username'])}</td>"
            f"<td>{escape(item['severity'])}</td>"
            f"<td>{int(item['risk_score'])}/100</td>"
            f"<td>{escape(item['status'])}</td>"
            "</tr>"
            for item in narratives
        )
        narrative_html = "".join(
            '<article class="incident">'
            f"<h3>{escape(item['username'])} · {escape(item['severity'])} "
            f"({int(item['risk_score'])}/100)</h3>"
            f"<p>{escape(item['narrative'])}</p>"
            f"<p class=\"muted\">Incident {escape(item['incident_id'])} · "
            f"Session {escape(item['session_id'])} · {escape(item['timestamp'])}</p>"
            "</article>"
            for item in narratives
        )
        summary_table = (
            "<table><thead><tr><th>Incident</th><th>User</th><th>Severity</th>"
            "<th>Risk</th><th>Status</th></tr></thead>"
            f"<tbody>{rows}</tbody></table>"
        )
    else:
        narrative_html = "<p>No incidents have been recorded for the current report.</p>"
        summary_table = "<p>No incident rows are available.</p>"

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CyberSentinel AI — Security Incident Report</title>
<style>
:root {{ color-scheme: light; --navy:#10233d; --blue:#1769aa; --ink:#1d2939; --muted:#667085; --line:#d8e1eb; --red:#b42318; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:#f3f6fa; color:var(--ink); font:16px/1.6 "Segoe UI",Arial,sans-serif; }}
main {{ max-width:1040px; margin:36px auto; padding:40px; background:#fff; border:1px solid var(--line); border-radius:14px; box-shadow:0 12px 32px #10233d12; }}
header {{ border-bottom:3px solid var(--blue); padding-bottom:22px; margin-bottom:26px; }}
h1 {{ color:var(--navy); margin:0 0 4px; font-size:30px; }}
h2 {{ color:var(--navy); margin-top:32px; font-size:21px; }}
h3 {{ margin:0 0 8px; color:var(--navy); font-size:18px; }}
.subtitle,.muted {{ color:var(--muted); font-size:13px; }}
.metrics {{ display:grid; grid-template-columns:repeat(3,1fr); gap:14px; margin:24px 0; }}
.metric {{ padding:18px; border:1px solid var(--line); border-radius:10px; background:#f8fafc; }}
.metric span {{ display:block; color:var(--muted); font-size:13px; }}
.metric strong {{ display:block; margin-top:6px; color:var(--navy); font-size:28px; }}
.incident {{ border:1px solid var(--line); border-left:4px solid var(--red); border-radius:8px; padding:18px; margin:14px 0; break-inside:avoid; }}
table {{ width:100%; border-collapse:collapse; font-size:14px; }}
th,td {{ text-align:left; border-bottom:1px solid var(--line); padding:11px 9px; }}
th {{ color:var(--navy); background:#f4f7fb; }}
.print {{ background:var(--blue); color:white; border:0; border-radius:7px; padding:11px 16px; font-weight:600; cursor:pointer; }}
@media(max-width:700px) {{ main {{ margin:0; padding:22px; border-radius:0; }} .metrics {{ grid-template-columns:1fr; }} }}
@media print {{ body {{ background:#fff; }} main {{ max-width:none; margin:0; padding:0; border:0; box-shadow:none; }} .print {{ display:none; }} }}
</style>
</head>
<body><main>
<header>
<button class="print" onclick="window.print()">Print / Save as PDF</button>
<p class="subtitle">CYBERSENTINEL AI · EXECUTIVE SECURITY BRIEF · Generated {escape(generated_at)}</p>
<h1>Security Incident Report</h1>
<p class="subtitle">Evidence-based summary of login risk, post-login activity, and recorded simulated response.</p>
</header>
<h2>Executive Summary</h2>
<div class="metrics">{metric_html}</div>
<h2>Incident Narratives</h2>
{narrative_html}
<h2>Incident Summary</h2>
{summary_table}
<p class="subtitle">This report reflects the logs and audit records currently available to CyberSentinel AI. Response actions are simulated.</p>
</main></body></html>"""


def build_markdown_report(
    generated_at: str,
    total_sessions: int,
    critical_incidents: int,
    contained_threats: int,
    narratives: list[dict[str, Any]],
) -> str:
    lines = [
        "# CyberSentinel AI — Security Incident Report",
        "",
        f"Generated: {generated_at}",
        "",
        "## Executive Summary",
        "",
        f"The report covers **{total_sessions} total sessions**, **{critical_incidents} critical incidents**, "
        f"and **{contained_threats} contained threats**.",
        "",
        "## Incident Narratives",
        "",
    ]
    if not narratives:
        lines.append("No incidents have been recorded for the current report.")
    for item in narratives:
        lines.extend(
            [
                f"### {item['username']} — {item['severity']} risk ({item['risk_score']}/100)",
                "",
                item["narrative"],
                "",
                f"Incident: {item['incident_id']} · Session: {item['session_id']} · "
                f"Detected: {item['timestamp']}",
                "",
            ]
        )
    lines.extend(
        [
            "## Incident Summary",
            "",
            "This report uses observed login records, correlated post-login activity, risk indicators, "
            "and administrator decisions from the local audit trail. Response actions are simulated.",
            "",
        ]
    )
    return "\n".join(lines)


def report_generated_at() -> str:
    return datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %Z")
