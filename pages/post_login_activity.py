import sys
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from modules.page_context import initialize_page_context, render_shared_upload_widget


def render():
    initialize_page_context()
    render_shared_upload_widget()
    st.title("Post-Login Activity Monitoring")

    frame = st.session_state.activities
    if frame.empty:
        st.info("No post-login activity loaded.")
        return
    search = st.text_input("Search by username or session ID")
    filtered = frame
    if search:
        mask = (
            filtered["username"].astype(str).str.contains(search, case=False, na=False)
            | filtered["session_id"].astype(str).str.contains(search, case=False, na=False)
        )
        filtered = filtered[mask]

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Files Accessed", int(filtered["files_accessed"].sum()))
    c2.metric("Bulk Downloads", int(filtered["bulk_downloads"].sum()))
    c3.metric("Restricted Access", int(filtered["restricted_resource_access"].sum()))
    c4.metric("Repeated Attempts", int(filtered["repeated_attempts"].sum()))
    st.dataframe(filtered, use_container_width=True, hide_index=True)


if __name__ == "__main__":
    st.set_page_config(page_title="CyberSentinel AI", page_icon="CS", layout="wide")
    render()
