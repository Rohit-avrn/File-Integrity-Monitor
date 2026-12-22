
import streamlit as st
import database
import subprocess
import sys
import json
from pathlib import Path

# ---------------- PAGE CONFIGURATION ----------------

st.set_page_config(
    page_title="FIM | Security Dashboard",
    page_icon="🛡️",
    layout="wide"
)

# ---------------- CUSTOM STYLING ----------------

st.markdown("""
<style>
    .main {
        background-color: #0e1117;
    }

    h1, h2, h3 {
        color: #e6edf3;
    }

    div[data-testid="stMetric"] {
        background-color: #161b22;
        border: 1px solid #30363d;
        padding: 18px;
        border-radius: 10px;
    }

    div[data-testid="stMetricLabel"] {
        color: #8b949e;
    }

    div[data-testid="stMetricValue"] {
        color: #58a6ff;
    }
</style>
""", unsafe_allow_html=True)

# ---------------- HEADER ----------------

st.title("🛡️ File Integrity Monitoring System")
st.caption("Security monitoring and file integrity analysis")

st.divider()

# ---------------- DATABASE ----------------

database.create_tables()

files = database.get_all_files()
events = database.get_all_events()

# ---------------- METRICS ----------------

total_files = len(files)
total_events = len(events)

modified_events = sum(
    1 for event in events if event[2] == "FILE_MODIFIED"
)

added_events = sum(
    1 for event in events if event[2] == "FILE_ADDED"
)

deleted_events = sum(
    1 for event in events if event[2] == "FILE_DELETED"
)

col1, col2, col3, col4 = st.columns(4)

col1.metric("Monitored Files", total_files)
col2.metric("Total Security Events", total_events)
col3.metric("Modified Files", modified_events)
col4.metric("Deleted Files", deleted_events)

st.divider()


# ---------------- MANUAL SCAN ----------------

st.subheader("🔍 File Integrity Scan")

if "scan_result" not in st.session_state:
    st.session_state.scan_result = None

if st.button("Run Security Scan", type="primary"):

    with st.spinner("Scanning files and verifying baseline..."):

        try:
            result = subprocess.run(
                [
                    sys.executable,
                    "fim.py",
                    "scan",
                    "--directory",
                    "test_files",
                    "--baseline",
                    "data/baseline.json"
                ],
                capture_output=True,
                text=True,
                cwd=Path(__file__).resolve().parent,
                timeout=120
            )

            st.session_state.scan_result = {
                "returncode": result.returncode,
                "stdout": result.stdout,
                "stderr": result.stderr
            }

        except (OSError, subprocess.TimeoutExpired) as error:
            st.session_state.scan_result = {
                "returncode": 1,
                "stdout": "",
                "stderr": str(error)
            }

    st.rerun()

# Display the most recent scan result
if st.session_state.scan_result is not None:

    scan = st.session_state.scan_result

    if scan["returncode"] == 0:
        st.success("Scan completed successfully!")
    else:
        st.error("Scan failed or baseline verification failed.")

    if scan["stdout"]:
        st.code(scan["stdout"])

    if scan["stderr"]:
        st.code(scan["stderr"])




# ---------------- SECURITY OVERVIEW ----------------

st.divider()
st.subheader("📊 Security Overview")

# Latest scan status
scan_result = st.session_state.get("scan_result")

if scan_result is None:
    st.info("No scan has been performed during this dashboard session.")

elif scan_result["returncode"] == 0:
    st.success("Latest scan completed successfully.")

else:
    st.error("Latest scan failed. Check the scan output above.")

# Event summary
event_counts = {
    "FILE_ADDED": 0,
    "FILE_MODIFIED": 0,
    "FILE_DELETED": 0,
    "FILE_RENAMED": 0
}

for event in events:
    if event[2] in event_counts:
        event_counts[event[2]] += 1

col1, col2, col3, col4 = st.columns(4)

col1.metric("Files Added", event_counts["FILE_ADDED"])
col2.metric("Files Modified", event_counts["FILE_MODIFIED"])
col3.metric("Files Deleted", event_counts["FILE_DELETED"])
col4.metric("Files Renamed", event_counts["FILE_RENAMED"])

# Event chart
st.subheader("Security Event Distribution")

import pandas as pd

chart_data = pd.DataFrame({
    "Event Type": list(event_counts.keys()),
    "Count": list(event_counts.values())
})

st.bar_chart(
    chart_data,
    x="Event Type",
    y="Count"
)


# ---------------- SECURITY EVENTS ----------------

st.subheader("🚨 Security Event History")

if events:

    import pandas as pd

    event_types = sorted(set(event[2] for event in events))

    selected_type = st.selectbox(
        "Filter by event type",
        ["All Events"] + event_types
    )

    filtered_events = [
        event for event in events
        if selected_type == "All Events"
        or event[2] == selected_type
    ]

    st.write(f"Showing {len(filtered_events)} events")

    event_data = []

    for event in filtered_events:
        event_data.append({
            "Event ID": event[0],
            "File": event[1],
            "Event Type": event[2],
            "Timestamp": event[3]
        })

    df_events = pd.DataFrame(event_data)

    st.dataframe(
        df_events,
        use_container_width=True,
        hide_index=True
    )

    st.subheader("Event Details")

    for event in filtered_events[:10]:

        with st.expander(f"{event[2]} | {event[1]}"):

            st.write(f"**Event ID:** {event[0]}")
            st.write(f"**File:** {event[1]}")
            st.write(f"**Timestamp:** {event[3]}")

            try:
                details = json.loads(event[4])
                st.json(details)
            except (TypeError, json.JSONDecodeError):
                st.write(event[4])

else:
    st.success("No security events recorded yet.")


# ---------------- FOOTER ----------------

st.divider()

st.caption(
    "File Integrity Monitoring System | "
    "Built with Python, SHA-256, HMAC, SQLite and Streamlit"
)
