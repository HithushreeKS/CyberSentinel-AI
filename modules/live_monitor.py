import sqlite3
import pandas as pd
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "data" / "demo_sessions.db"


def get_live_activities():

    try:
        with sqlite3.connect(DB_PATH, timeout=10) as con:

            df = pd.read_sql_query("""
                SELECT
                    session_id,
                    username,
                    file_count,
                    restricted_attempts,
                    timestamp
                FROM activities
                ORDER BY id DESC
            """, con)

        return df, "Live activities loaded successfully"

    except Exception as error:
        return pd.DataFrame(), f"Database error: {error}"