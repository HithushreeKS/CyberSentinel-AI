from config import RISK_WEIGHTS


def classify_risk(score: int) -> str:
    if score >= 80:
        return "Critical"
    if score >= 60:
        return "High"
    if score >= 30:
        return "Medium"
    return "Low"


def calculate_risk(indicators: list[str]) -> tuple[int, str, list[str]]:
    unique_indicators = list(dict.fromkeys(indicators))
    score = min(100, sum(RISK_WEIGHTS.get(indicator, 0) for indicator in unique_indicators))
    reasons = [
        f"{indicator.replace('_', ' ').title()} (+{RISK_WEIGHTS.get(indicator, 0)})"
        for indicator in unique_indicators
    ]
    return score, classify_risk(score), reasons
