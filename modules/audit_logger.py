import json
import sqlite3
from datetime import datetime
from typing import Any

import pandas as pd
import streamlit as st

from config import AUDIT_LOG_CSV_PATH, AUDIT_LOG_JSON_PATH, DATABASE_PATH


AUDIT_FIELDS = [
    "timestamp",
    "event_type",
    "actor",
    "incident_id",
    "username",
    "risk_score",
    "severity",
    "file_name",
    "details",
]


def initialize_audit_logs() -> list[dict[str, Any]]:
    if "audit_logs" not in st.session_state:
        if AUDIT_LOG_JSON_PATH.exists():
            records = json.loads(AUDIT_LOG_JSON_PATH.read_text(encoding="utf-8"))
            if not isinstance(records, list):
                raise ValueError(f"{AUDIT_LOG_JSON_PATH} must contain a JSON array.")
            st.session_state["audit_logs"] = records
        else:
            st.session_state["audit_logs"] = []
    return st.session_state["audit_logs"]


def append_audit_event(
    event_type: str,
    details: str,
    *,
    actor: str = "system",
    incident_id: str = "",
    username: str = "",
    risk_score: int | None = None,
    severity: str = "",
    file_name: str = "",
) -> dict[str, Any]:
    records = initialize_audit_logs()
    entry = {
        "timestamp": datetime.now().astimezone().isoformat(timespec="seconds"),
        "event_type": event_type,
        "actor": actor,
        "incident_id": incident_id,
        "username": username,
        "risk_score": risk_score,
        "severity": severity,
        "file_name": file_name,
        "details": details,
    }
    records.append(entry)
    AUDIT_LOG_JSON_PATH.parent.mkdir(parents=True, exist_ok=True)
    AUDIT_LOG_JSON_PATH.write_text(json.dumps(records, indent=2), encoding="utf-8")
    pd.DataFrame(records, columns=AUDIT_FIELDS).to_csv(AUDIT_LOG_CSV_PATH, index=False)
    return entry


def log_audit(action: str, incident_id: str, username: str, decision: str, details: str = "") -> int:
    with sqlite3.connect(DATABASE_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                action TEXT,
                incident_id TEXT,
                username TEXT,
                decision TEXT,
                details TEXT
            )
            """
        )
        cursor = conn.execute(
            "INSERT INTO audit_log (timestamp, action, incident_id, username, decision, details) VALUES (?, ?, ?, ?, ?, ?)",
            (datetime.now().isoformat(timespec="seconds"), action, incident_id, username, decision, details),
        )
        return cursor.lastrowid


def get_audit_log(limit: int = 500):
    with sqlite3.connect(DATABASE_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                action TEXT,
                incident_id TEXT,
                username TEXT,
                decision TEXT,
                details TEXT
            )
            """
        )
        rows = conn.execute(
            "SELECT timestamp, action, incident_id, username, decision, details FROM audit_log ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return rows
