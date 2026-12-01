import sqlite3
from typing import Any

import pandas as pd

from config import DATABASE_PATH
from modules.audit_logger import log_audit


SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    username TEXT,
    session_id TEXT,
    detection_timestamp TEXT,
    risk_score INTEGER,
    severity TEXT,
    evidence TEXT,
    indicators TEXT,
    risk_reasons TEXT,
    investigation_explanation TEXT,
    recommended_action TEXT,
    administrator_decision TEXT,
    status TEXT
)
"""


def init_db() -> None:
    with sqlite3.connect(DATABASE_PATH) as conn:
        conn.execute(SCHEMA)


def save_incidents(frame: pd.DataFrame) -> None:
    if frame is None or frame.empty:
        return
    init_db()
    with sqlite3.connect(DATABASE_PATH) as conn:
        for _, row in frame.iterrows():
            conn.execute(
                """
                INSERT INTO incidents (
                    incident_id, username, session_id, detection_timestamp, risk_score, severity,
                    evidence, indicators, risk_reasons, investigation_explanation,
                    recommended_action, administrator_decision, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(incident_id) DO UPDATE SET
                    risk_score=excluded.risk_score,
                    severity=excluded.severity,
                    evidence=excluded.evidence,
                    indicators=excluded.indicators,
                    risk_reasons=excluded.risk_reasons
                """,
                (
                    row["incident_id"], row["username"], row["session_id"],
                    str(row["detection_timestamp"]),
                    int(row["risk_score"]), row["severity"], row["evidence"],
                    row["indicators"], row["risk_reasons"],
                    row.get("investigation_explanation", ""),
                    row.get("recommended_action", ""),
                    row.get("administrator_decision", "Pending"),
                    row.get("status", "Open"),
                ),
            )


def get_incidents() -> pd.DataFrame:
    init_db()
    with sqlite3.connect(DATABASE_PATH) as conn:
        return pd.read_sql_query("SELECT * FROM incidents ORDER BY detection_timestamp DESC", conn)


def update_incident(
    incident_id: str,
    decision: str,
    status: str,
    explanation: str = "",
    recommended_action: str = "",
) -> None:
    init_db()
    username = ""
    with sqlite3.connect(DATABASE_PATH) as conn:
        row = conn.execute("SELECT username FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone()
        username = row[0] if row else ""
        conn.execute(
            """
            UPDATE incidents
            SET administrator_decision = ?, status = ?, investigation_explanation = COALESCE(NULLIF(?, ''), investigation_explanation),
                recommended_action = COALESCE(NULLIF(?, ''), recommended_action)
            WHERE incident_id = ?
            """,
            (decision, status, explanation, recommended_action, incident_id),
        )
    log_audit("incident_decision", incident_id, username, decision, f"Status changed to {status}")
