import json
import os
import urllib.request
from typing import Iterable

import pandas as pd


def recommended_action(risk_score: int, severity: str) -> str:
    if severity == "Critical":
        return "Require MFA immediately, restrict the simulated session, notify the security administrator, and review access."
    if severity == "High":
        return "Request MFA, restrict the simulated session, and perform an access review."
    if severity == "Medium":
        return "Request additional authentication and notify the security administrator."
    return "Continue monitoring; no sensitive action is required unless additional indicators appear."


def template_investigation(incident: dict, login: pd.Series | None = None, activities: pd.DataFrame | None = None) -> str:
    indicators = [item.strip().replace("_", " ") for item in str(incident.get("indicators", "")).split(",") if item.strip()]
    evidence = str(incident.get("evidence", "No supporting evidence recorded."))
    names = ", ".join(indicators) if indicators else "risk indicators"
    explanation = (
        f"The session for {incident.get('username', 'the user')} showed {names}. "
        f"The observed evidence is: {evidence} "
        f"These findings produced a risk score of {incident.get('risk_score', 0)}/100 "
        f"and a {incident.get('severity', 'Low')} severity classification."
    )
    if activities is not None and not activities.empty:
        explanation += " The post-login activity was correlated to this session before the conclusion was produced."
    return explanation


def generate_investigation(
    incident: dict,
    login: pd.Series | None = None,
    activities: pd.DataFrame | None = None,
) -> str:
    api_key = os.getenv("CYBERSENTINEL_LLM_API_KEY") or os.getenv("OPENAI_API_KEY")
    fallback = template_investigation(incident, login, activities)
    if not api_key:
        return fallback

    evidence = {
        "incident": incident,
        "login": login.to_dict() if login is not None else None,
        "post_login_activity": activities.to_dict("records") if activities is not None and not activities.empty else [],
    }
    prompt = (
        "You are a cybersecurity investigation assistant. Use only the supplied evidence. "
        "Do not invent events. Explain the session risk in 3-5 clear sentences and recommend a simulated action.\n"
        + json.dumps(evidence, default=str)
    )
    endpoint = os.getenv("CYBERSENTINEL_LLM_URL", "https://api.openai.com/v1/chat/completions")
    payload = {
        "model": os.getenv("CYBERSENTINEL_LLM_MODEL", "gpt-4o-mini"),
        "messages": [
            {"role": "system", "content": "Return a factual, concise incident investigation."},
            {"role": "user", "content": prompt},
        ],
        "temperature": 0.2,
    }
    request = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=12) as response:
            result = json.loads(response.read().decode("utf-8"))
        return result["choices"][0]["message"]["content"].strip()
    except Exception:
        return fallback
