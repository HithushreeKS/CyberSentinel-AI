from pathlib import Path

from streamlit.testing.v1 import AppTest


PAGE_FILES = [
    "about.py",
    "ai_investigation.py",
    "dashboard.py",
    "incident_history.py",
    "incident_response.py",
    "login_monitoring.py",
    "post_login_activity.py",
    "reports.py",
    "risk_analysis.py",
    "threat_detection.py",
]


def test_all_pages_render_when_run_directly():
    root = Path(__file__).resolve().parents[1]
    for filename in PAGE_FILES:
        page = AppTest.from_file(str(root / "pages" / filename)).run()
        assert not page.exception, f"{filename} raised: {page.exception}"
        assert page.title, f"{filename} did not render a page title"
