from pathlib import Path

from modules.detection_engine import run_threat_analysis
from modules.log_processor import split_uploaded_logs


def test_combined_sample_upload_detects_attack_and_other_rules():
    sample_path = Path(__file__).resolve().parents[1] / "sample_logs.csv"
    with sample_path.open("r", encoding="utf-8", newline="") as sample_file:
        logins, activities = split_uploaded_logs(sample_file)

    assert logins is not None
    assert activities is not None
    assert len(logins) == 11
    assert len(activities) == 4
    assert set(logins["login_status"]) == {"success", "failed"}

    alerts, incidents = run_threat_analysis(logins, activities)
    attack = incidents[incidents["session_id"] == "SAM-ATTACK-77"].iloc[0]
    assert attack["risk_score"] == 100
    assert attack["severity"] == "Critical"
    assert "unfamiliar_device" in attack["indicators"]
    assert "unfamiliar_location" in attack["indicators"]
    assert "bulk_download" in attack["indicators"]
    assert "restricted_resource_access" in attack["indicators"]
    assert "Correlation detected" in attack["evidence"]
    assert "DEVON-4001" in incidents["session_id"].tolist()
    assert "MIRA-5002" in incidents["session_id"].tolist()
