from modules.log_processor import normalize_login_frame, normalize_activity_frame
from modules.detection_engine import run_threat_analysis
from modules.risk_scoring import calculate_risk


def test_compromised_session_is_critical():
    logins = normalize_login_frame(__import__("pandas").read_csv("data/sample_logins.csv"))
    activities = normalize_activity_frame(__import__("pandas").read_csv("data/sample_activities.csv"))
    alerts, incidents = run_threat_analysis(logins, activities)
    row = incidents[incidents["session_id"] == "C3002"].iloc[0]
    assert row["risk_score"] >= 80
    assert row["severity"] == "Critical"


def test_normal_session_has_no_alert():
    logins = normalize_login_frame(__import__("pandas").read_csv("data/sample_logins.csv"))
    activities = normalize_activity_frame(__import__("pandas").read_csv("data/sample_activities.csv"))
    _, incidents = run_threat_analysis(logins, activities)
    assert "A1001" not in incidents["session_id"].tolist()


def test_failed_attempts_add_indicator():
    logins = normalize_login_frame(__import__("pandas").read_csv("data/sample_logins.csv"))
    activities = normalize_activity_frame(__import__("pandas").read_csv("data/sample_activities.csv"))
    _, incidents = run_threat_analysis(logins, activities)
    row = incidents[incidents["session_id"] == "D4001"].iloc[0]
    assert "multiple_failed_attempts" in row["indicators"]
