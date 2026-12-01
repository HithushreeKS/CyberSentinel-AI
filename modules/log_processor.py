import json
from pathlib import Path
from typing import Tuple

import pandas as pd


LOGIN_COLUMNS = [
    "username", "timestamp", "ip_address", "device", "location",
    "login_status", "session_id", "failed_attempts",
]
ACTIVITY_COLUMNS = [
    "username", "session_id", "timestamp", "files_accessed",
    "bulk_downloads", "restricted_resource_access",
    "access_frequency", "repeated_attempts", "unusual_file_activity",
]
LOGIN_EVENT_TYPES = {"login", "authentication", "auth"}
ACTIVITY_EVENT_TYPES = {"activity", "post_login", "post-login", "file_access"}


def empty_login_frame() -> pd.DataFrame:
    return pd.DataFrame(columns=LOGIN_COLUMNS)


def empty_activity_frame() -> pd.DataFrame:
    return pd.DataFrame(columns=ACTIVITY_COLUMNS)


def normalize_login_frame(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    aliases = {
    "files": "files_accessed",
    "file_count": "files_accessed",
    "download_count": "bulk_downloads",
    "frequency": "access_frequency",
    "restricted_attempts": "restricted_resource_access",
}
    df.rename(columns=aliases, inplace=True)
    for column in LOGIN_COLUMNS:
        if column not in df.columns:
            df[column] = 0 if column == "failed_attempts" else ""
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    df["failed_attempts"] = pd.to_numeric(df["failed_attempts"], errors="coerce").fillna(0).astype(int)
    df["login_status"] = df["login_status"].astype(str).str.lower().str.replace(" ", "_")
    return df[LOGIN_COLUMNS]


def normalize_activity_frame(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    aliases = {
        "files": "files_accessed", "download_count": "bulk_downloads",
        "frequency": "access_frequency",
    }
    df.rename(columns=aliases, inplace=True)
    for column in ACTIVITY_COLUMNS:
        if column not in df.columns:
            df[column] = 0
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    numeric = [
        "files_accessed", "bulk_downloads", "restricted_resource_access",
        "access_frequency", "repeated_attempts", "unusual_file_activity",
    ]
    for column in numeric:
        df[column] = pd.to_numeric(df[column], errors="coerce").fillna(0)
    return df[ACTIVITY_COLUMNS]


def load_uploaded(file) -> pd.DataFrame:
    name = getattr(file, "name", "").lower()
    if name.endswith(".json"):
        data = json.load(file)
        if isinstance(data, dict):
            grouped = []
            for key, event_type in (("logins", "login"), ("activities", "activity")):
                records = data.get(key)
                if records is not None:
                    records = records if isinstance(records, list) else [records]
                    grouped_frame = pd.DataFrame(records)
                    if "event_type" not in grouped_frame.columns:
                        grouped_frame["event_type"] = event_type
                    grouped.append(grouped_frame)
            if grouped:
                return pd.concat(grouped, ignore_index=True, sort=False)
            data = data.get("logs", data)
            if not isinstance(data, list):
                data = [data]
        return pd.DataFrame(data)
    return pd.read_csv(file)


def split_log_frame(frame: pd.DataFrame) -> tuple[pd.DataFrame | None, pd.DataFrame | None]:
    """Split a combined security frame into login and activity records."""
    if frame.empty:
        return None, None

    frame = frame.rename(
        columns={
            "ip": "ip_address",
            "IP": "ip_address",
            "status": "login_status",
            "time": "timestamp",
            "login_time": "timestamp",
            "files": "files_accessed",
            "download_count": "bulk_downloads",
            "frequency": "access_frequency",
        }
    )
    event_types = (
        frame["event_type"].astype("string").fillna("").str.strip().str.lower()
        if "event_type" in frame.columns
        else pd.Series("", index=frame.index, dtype="string")
    )
    typed_logins = event_types.isin(LOGIN_EVENT_TYPES)
    typed_activities = event_types.isin(ACTIVITY_EVENT_TYPES)

    if typed_logins.any() or typed_activities.any():
        login_mask = typed_logins
        activity_mask = typed_activities
    else:
        status = (
            frame["login_status"].astype("string").fillna("").str.strip()
            if "login_status" in frame.columns
            else pd.Series("", index=frame.index, dtype="string")
        )
        login_mask = status.ne("")
        activity_fields = [
            "files_accessed",
            "bulk_downloads",
            "restricted_resource_access",
            "access_frequency",
            "repeated_attempts",
            "unusual_file_activity",
        ]
        present_fields = [column for column in activity_fields if column in frame.columns]
        if present_fields:
            activity_mask = (
                frame[present_fields]
                .apply(pd.to_numeric, errors="coerce")
                .fillna(0)
                .gt(0)
                .any(axis=1)
            )
        else:
            activity_mask = pd.Series(False, index=frame.index)

    login_frame = normalize_login_frame(frame.loc[login_mask]) if login_mask.any() else None
    activity_frame = normalize_activity_frame(frame.loc[activity_mask]) if activity_mask.any() else None
    return login_frame, activity_frame


def split_uploaded_logs(file) -> tuple[pd.DataFrame | None, pd.DataFrame | None]:
    """Split a combined security CSV/JSON upload into login and activity records."""
    return split_log_frame(load_uploaded(file))


def load_csv(path: Path) -> pd.DataFrame:
    if path.exists():
        return pd.read_csv(path)
    return pd.DataFrame()


def get_login_activity_baseline(logins: pd.DataFrame) -> dict:
    if logins.empty:
        return {}
    baseline = {}
    for username, group in logins.groupby("username"):
        successful = group[group["login_status"].str.contains("success", na=False)]
        source = successful if not successful.empty else group
        def modes(series):
            counts = series.dropna().astype(str).value_counts()
            if counts.empty:
                return set()
            return {str(counts.index[0])}

        baseline[username] = {
            "devices": modes(source["device"]),
            "locations": modes(source["location"]),
            "hours": set(source["timestamp"].dropna().dt.hour.value_counts().head(1).index),
        }
    return baseline
