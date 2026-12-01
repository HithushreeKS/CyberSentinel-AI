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
    st.title("Login Monitoring")

    frame = st.session_state.logins
    if frame.empty:
        st.info("No login records loaded.")
        return
    search = st.text_input("Search username, device, IP, or location")
    status = st.multiselect("Login status", sorted(frame["login_status"].dropna().unique()), default=None)
    filtered = frame.copy()
    if search:
        mask = filtered.astype(str).apply(lambda column: column.str.contains(search, case=False, na=False)).any(axis=1)
        filtered = filtered[mask]
    if status:
        filtered = filtered[filtered["login_status"].isin(status)]

    c1, c2, c3 = st.columns(3)
    c1.metric("Records", len(filtered))
    c2.metric("Successful", int(filtered["login_status"].astype(str).str.contains("success", case=False).sum()))
    c3.metric("Failed", int(filtered["login_status"].astype(str).str.contains("failed", case=False).sum()))
    st.dataframe(filtered, use_container_width=True, hide_index=True)


if __name__ == "__main__":
    st.set_page_config(page_title="CyberSentinel AI", page_icon="CS", layout="wide")
    render()
