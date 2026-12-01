import pandas as pd

from modules.report_generator import (
    build_html_report,
    build_incident_narratives,
    build_markdown_report,
)


def test_executive_report_uses_session_evidence_and_recorded_response():
    incidents = pd.DataFrame(
        [
            {
                "incident_id": "CS-TEST-1",
                "username": "janani",
                "session_id": "JAN-ATTACK",
                "detection_timestamp": "2026-11-30 09:42:00",
                "risk_score": 100,
                "severity": "Critical",
                "status": "Contained",
                "indicators": "unfamiliar_device, bulk_download, restricted_resource_access",
                "risk_reasons": "Unfamiliar Device (+20) | Bulk Download (+25)",
            }
        ]
    )
    logins = pd.DataFrame(
        [
            {
                "username": "janani",
                "session_id": "JAN-ATTACK",
                "timestamp": "2026-11-30 09:42:00",
                "ip_address": "198.51.100.91",
                "device": "Unrecognized-Android",
                "location": "Frankfurt-DE",
                "login_status": "success",
            }
        ]
    )
    activities = pd.DataFrame(
        [
            {
                "session_id": "JAN-ATTACK",
                "files_accessed": 685,
                "bulk_downloads": 430,
                "restricted_resource_access": 2,
                "access_frequency": 520,
                "repeated_attempts": 36,
                "unusual_file_activity": 1,
            }
        ]
    )
    raw_logs = pd.DataFrame(
        [
            {
                "session_id": "JAN-ATTACK",
                "post_login_action": "bulk_download",
                "resource_name": "Confidential-Finance-Vault",
            }
        ]
    )
    audit = [
        {
            "event_type": "analyst_response",
            "incident_id": "CS-TEST-1",
            "details": "Restrict Session: Approved; incident status set to Contained.",
        }
    ]

    narratives = build_incident_narratives(incidents, logins, activities, audit, raw_logs)
    narrative = narratives[0]["narrative"]
    assert "janani logged in" in narrative
    assert "bulk-downloaded 430 file(s)" in narrative
    assert "Confidential-Finance-Vault" in narrative
    assert "100/100" in narrative
    assert "Restrict Session" in narrative

    html_report = build_html_report("2026-12-01 10:00", 1, 1, 1, narratives)
    assert "Print / Save as PDF" in html_report
    assert "Total Sessions" in html_report
    assert "Confidential-Finance-Vault" in html_report

    text_report = build_markdown_report("2026-12-01 10:00", 1, 1, 1, narratives)
    assert "The report covers **1 total sessions**, **1 critical incidents**, and **1 contained threats**." in text_report
    assert "Restrict Session" in text_report
