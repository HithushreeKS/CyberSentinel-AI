from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DATABASE_PATH = BASE_DIR / "cybersentinel.db"
LOGIN_LOG_PATH = DATA_DIR / "sample_logins.csv"
ACTIVITY_LOG_PATH = DATA_DIR / "sample_activities.csv"
AUDIT_LOG_JSON_PATH = BASE_DIR / "audit_logs.json"
AUDIT_LOG_CSV_PATH = BASE_DIR / "audit_logs.csv"

RISK_WEIGHTS = {
    "unfamiliar_device": 20,
    "unfamiliar_location": 20,
    "unusual_login_time": 10,
    "multiple_failed_attempts": 10,
    "unusual_file_access": 15,
    "bulk_download": 25,
    "restricted_resource_access": 20,
}

APP_TITLE = "CyberSentinel AI"
APP_SUBTITLE = "Intelligent Security Monitoring and Threat Investigation"
