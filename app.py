import streamlit as st
import pandas as pd

from datetime import datetime, timedelta, timezone

from src.database import (
    initialize_database,
    get_events,
    get_alerts,
    save_event,
    save_alert
)

from src.collector import collect_windows_events
from src.detector import detect_brute_force


st.set_page_config(
    page_title="SentinelX Security Monitor",
    page_icon="🛡️",
    layout="wide"
)

initialize_database()

st.title("🛡️ SentinelX")
st.caption(
    "Windows Security Monitoring and Threat Detection System"
)

st.sidebar.header("Navigation")

page = st.sidebar.radio(
    "Select dashboard",
    ["Overview", "Security Events", "Alerts", "About"]
)

st.sidebar.divider()

st.sidebar.caption("SentinelX v1.0.0")
st.sidebar.caption("Windows Security Monitoring")


def run_detection():
    events = get_events()
    alerts = detect_brute_force(events)

    for alert in alerts:
        save_alert(alert)

    return len(alerts)


def add_demo_events():
    now = datetime.now(timezone.utc)

    for minute in range(5):
        event = {
            "event_id": 4625,
            "username": "demo_admin",
            "ip_address": "192.0.2.10",
            "computer": "SENTINELX-DEMO",
            "event_time": (
                now - timedelta(minutes=minute)
            ).isoformat(),
            "source": "Simulated Demo Data"
        }

        save_event(event)

    return 5


if page == "Overview":

    st.subheader("Security Monitoring Overview")

    col1, col2 = st.columns(2)

    with col1:
        if st.button("Collect Windows Security Events"):
            try:
                count = collect_windows_events()
                alerts = run_detection()

                st.success(
                    f"Collected {count} new events. "
                    f"Generated {alerts} detection alerts."
                )

            except Exception as error:
                st.error(str(error))

    with col2:
        if st.button("Generate Demo Brute-Force Activity"):
            count = add_demo_events()
            alerts = run_detection()

            st.success(
                f"Added {count} simulated events. "
                f"Generated {alerts} alerts."
            )

    events = get_events()
    alerts = get_alerts()

    total_events = len(events)
    failed = sum(
        1 for event in events
        if event["event_id"] == 4625
    )
    successful = sum(
        1 for event in events
        if event["event_id"] == 4624
    )

    high_alerts = sum(
        1 for alert in alerts
        if alert["severity"] == "HIGH"
    )

    st.divider()

    metric1, metric2, metric3, metric4 = st.columns(4)

    metric1.metric("Total Events", total_events)
    metric2.metric("Failed Logins", failed)
    metric3.metric("Successful Logins", successful)
    metric4.metric("High Severity Alerts", high_alerts)

    st.divider()

    st.subheader("Recent Security Events")

    if events:
        df = pd.DataFrame(events)
        st.dataframe(
            df.sort_values(
                "event_time", ascending=False
            ).head(20),
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info(
            "No events available. Collect Windows logs "
            "or generate demo activity."
        )

    st.subheader("Recent Security Alerts")

    if alerts:
        st.dataframe(
            pd.DataFrame(alerts).tail(20),
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("No security alerts detected yet.")


elif page == "Security Events":

    st.subheader("Security Event Explorer")

    events = get_events()

    if events:
        df = pd.DataFrame(events)

        event_filter = st.selectbox(
            "Filter by Event Type",
            ["All", "Successful Login (4624)", "Failed Login (4625)"]
        )

        if event_filter.startswith("Successful"):
            df = df[df["event_id"] == 4624]

        elif event_filter.startswith("Failed"):
            df = df[df["event_id"] == 4625]

        username_filter = st.text_input(
            "Search Username"
        )

        if username_filter:
            df = df[
                df["username"].str.contains(
                    username_filter,
                    case=False,
                    na=False
                )
            ]

        st.dataframe(
            df,
            use_container_width=True,
            hide_index=True
        )

        csv = df.to_csv(index=False).encode("utf-8")

        st.download_button(
            "Download Security Events CSV",
            csv,
            "sentinelx_security_events.csv",
            "text/csv"
        )

    else:
        st.info("No security events available.")


elif page == "Alerts":

    st.subheader("Security Alert Centre")

    alerts = get_alerts()

    if alerts:
        df = pd.DataFrame(alerts)

        st.dataframe(
            df.sort_values(
                "alert_time", ascending=False
            ),
            use_container_width=True,
            hide_index=True
        )

    else:
        st.success("No alerts currently recorded.")


elif page == "About":

    st.subheader("About SentinelX")

    st.markdown("""
    **SentinelX** is a Python-based Windows security
    monitoring and threat detection application.

    ### Main capabilities

    - Windows Security Event Log collection.
    - Successful and failed login monitoring.
    - Brute-force detection.
    - SQLite event and alert storage.
    - Security event exploration.
    - CSV security event export.

    ### Detection Rule

    Five or more failed login attempts from the same
    username and IP address within ten minutes
    generate a HIGH severity alert.

    ### Technology

    - Python
    - Streamlit
    - SQLite
    - Windows Event Logs
    - Pandas
    """)