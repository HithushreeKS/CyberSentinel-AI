import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

app = FastAPI(title="CyberSentinel AI API")

# Demo-only authentication tokens.
# Use only on your trusted private Wi-Fi network.
EVENT_TOKEN = "demo-event-2026-change-this"
ADMIN_TOKEN = "demo-admin-2026-change-this"

DB_PATH = Path(__file__).parent / "data" / "demo_sessions.db"
DB_PATH.parent.mkdir(exist_ok=True)


def connect_db():
    return sqlite3.connect(DB_PATH, timeout=10)


def initialize_db():
    with connect_db() as con:
        con.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                username TEXT,
                device TEXT,
                status TEXT DEFAULT 'ACTIVE',
                risk_score INTEGER DEFAULT 0,
                created_at TEXT
            )
        """)

        con.execute("""
            CREATE TABLE IF NOT EXISTS activities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT,
                username TEXT,
                file_count INTEGER,
                restricted_attempts INTEGER,
                timestamp TEXT
            )
        """)

        con.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT,
                message TEXT,
                severity TEXT,
                timestamp TEXT
            )
        """)


initialize_db()


class Activity(BaseModel):
    username: str = Field(min_length=1, max_length=50)
    session_id: str = Field(min_length=1, max_length=80)
    device: str = Field(default="Laptop 2", max_length=100)
    file_count: int = Field(default=1, ge=1, le=1000)
    restricted_attempts: int = Field(default=0, ge=0, le=100)


def check_token(provided, expected):
    if provided != expected:
        raise HTTPException(status_code=401, detail="Unauthorized")


@app.get("/health")
def health():
    return {"status": "CyberSentinel API running"}


@app.post("/activity")
def receive_activity(
    activity: Activity,
    x_demo_token: str = Header()
):
    check_token(x_demo_token, EVENT_TOKEN)

    now = datetime.now(timezone.utc)
    timestamp = now.isoformat()

    with connect_db() as con:
        session = con.execute(
            "SELECT status FROM sessions WHERE session_id = ?",
            (activity.session_id,)
        ).fetchone()

        # Reject further simulated requests from restricted sessions.
        if session and session[0] == "RESTRICTED":
            raise HTTPException(
                status_code=403,
                detail="ACCESS DENIED: Session restricted by administrator."
            )

        if not session:
            con.execute("""
                INSERT INTO sessions
                (session_id, username, device, status, created_at)
                VALUES (?, ?, ?, 'ACTIVE', ?)
            """, (
                activity.session_id,
                activity.username,
                activity.device,
                timestamp
            ))

        con.execute("""
            INSERT INTO activities
            (session_id, username, file_count,
             restricted_attempts, timestamp)
            VALUES (?, ?, ?, ?, ?)
        """, (
            activity.session_id,
            activity.username,
            activity.file_count,
            activity.restricted_attempts,
            timestamp
        ))

        # Calculate activity within the last 60 seconds.
        cutoff = (now - timedelta(seconds=60)).isoformat()

        total = con.execute("""
            SELECT COALESCE(SUM(file_count), 0),
                   COALESCE(SUM(restricted_attempts), 0)
            FROM activities
            WHERE session_id = ? AND timestamp >= ?
        """, (activity.session_id, cutoff)).fetchone()

        files, restricted = total

        risk = min(
            100,
            (25 if files >= 50 else 15 if files >= 20 else 0)
            + (30 if restricted > 0 else 0)
        )

        con.execute("""
            UPDATE sessions SET risk_score = ? WHERE session_id = ?
        """, (risk, activity.session_id))

        if files >= 50 or restricted > 0:
            severity = "CRITICAL" if risk >= 50 else "HIGH"

            message = (
                f"Bulk activity: {files} files in 60 seconds; "
                f"restricted attempts: {restricted}"
            )

            con.execute("""
                INSERT INTO alerts
                (session_id, message, severity, timestamp)
                VALUES (?, ?, ?, ?)
            """, (
                activity.session_id,
                message,
                severity,
                timestamp
            ))

            con.execute("""
                UPDATE sessions
                SET status = 'UNDER INVESTIGATION'
                WHERE session_id = ?
                AND status = 'ACTIVE'
            """, (activity.session_id,))

    return {
        "accepted": True,
        "message": "Activity recorded successfully",
        "files_in_last_60_seconds": files,
        "risk_score": risk,
        "session_status": "UNDER INVESTIGATION"
        if files >= 50 or restricted > 0 else "ACTIVE"
    }


@app.get("/sessions")
def get_sessions(x_demo_token: str = Header()):
    check_token(x_demo_token, ADMIN_TOKEN)

    with connect_db() as con:
        rows = con.execute("""
            SELECT session_id, username, device,
                   status, risk_score, created_at
            FROM sessions
        """).fetchall()

    return {"sessions": rows}


@app.get("/alerts")
def get_alerts(x_demo_token: str = Header()):
    check_token(x_demo_token, ADMIN_TOKEN)

    with connect_db() as con:
        rows = con.execute("""
            SELECT session_id, message, severity, timestamp
            FROM alerts ORDER BY id DESC
        """).fetchall()

    return {"alerts": rows}
@app.get("/activities")
def get_activities(x_demo_token: str = Header()):

    check_token(x_demo_token, ADMIN_TOKEN)

    with connect_db() as con:

        rows = con.execute("""
            SELECT
                session_id,
                username,
                file_count,
                restricted_attempts,
                timestamp
            FROM activities
            ORDER BY id DESC
        """).fetchall()

    return {
        "activities": [
            {
                "session_id": row[0],
                "username": row[1],
                "file_count": row[2],
                "restricted_attempts": row[3],
                "timestamp": row[4]
            }
            for row in rows
        ]
    }

@app.post("/admin/restrict/{session_id}")
def restrict_session(
    session_id: str,
    x_demo_token: str = Header()
):
    check_token(x_demo_token, ADMIN_TOKEN)

    with connect_db() as con:
        result = con.execute("""
            UPDATE sessions
            SET status = 'RESTRICTED'
            WHERE session_id = ?
        """, (session_id,))

        if result.rowcount == 0:
            raise HTTPException(status_code=404, detail="Session not found")

    return {
        "success": True,
        "session_id": session_id,
        "status": "RESTRICTED",
        "message": "Administrator-approved simulated restriction applied"
    }