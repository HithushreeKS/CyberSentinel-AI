from modules.risk_scoring import calculate_risk, classify_risk


def test_low_risk():
    score, level, reasons = calculate_risk([])
    assert score == 0
    assert level == "Low"
    assert reasons == []


def test_duplicate_indicator_not_double_counted():
    score, level, _ = calculate_risk(["bulk_download", "bulk_download"])
    assert score == 25
    assert level == "Low"


def test_score_is_capped_and_classified():
    score, level, reasons = calculate_risk([
        "unfamiliar_device",
        "unfamiliar_location",
        "unusual_login_time",
        "multiple_failed_attempts",
        "unusual_file_access",
        "bulk_download",
        "restricted_resource_access",
    ])
    assert score == 100
    assert level == "Critical"
    assert len(reasons) == 7


def test_risk_boundaries():
    assert classify_risk(29) == "Low"
    assert classify_risk(30) == "Medium"
    assert classify_risk(59) == "Medium"
    assert classify_risk(60) == "High"
    assert classify_risk(79) == "High"
    assert classify_risk(80) == "Critical"
