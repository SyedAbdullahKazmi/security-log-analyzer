
import json
import sqlite3
import sys
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st
from streamlit_autorefresh import st_autorefresh


# ==================================================
# PROJECT CONFIGURATION
# ==================================================

PROJECT_ROOT = Path(__file__).resolve().parents[1]

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.server.heartbeat import get_endpoint_status

DATABASE_PATH = (
    PROJECT_ROOT
    / "data"
    / "processed"
    / "security_alerts.db"
)

TIMEZONE = "Asia/Karachi"


st.set_page_config(
    page_title="Security Log Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st_autorefresh(
    interval=10000,
    key="security_log_analyzer_refresh"
)


# ==================================================
# PREMIUM DARK THEME
# ==================================================

st.markdown("""
<style>

@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=Space+Grotesk:wght@500;600;700&display=swap');

.stApp {
    background: #05070D;
    color: #E5E7EB;
    font-family: 'Inter', sans-serif;
}

[data-testid="stHeader"] {
    background: rgba(5, 7, 13, 0.95);
}

[data-testid="stSidebar"] {
    background: #080B13;
    border-right: 1px solid #1E293B;
}

[data-testid="stSidebar"] * {
    font-family: 'Inter', sans-serif;
}

h1, h2, h3 {
    font-family: 'Space Grotesk', sans-serif !important;
    font-weight: 700 !important;
    letter-spacing: -0.5px;
}

h1 {
    background: linear-gradient(
        90deg,
        #22D3EE,
        #818CF8,
        #C084FC
    );
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
}

h2, h3 {
    color: #E2E8F0 !important;
}

[data-testid="stMetric"] {
    background: linear-gradient(
        145deg,
        #111827,
        #0B1220
    );
    border: 1px solid #243449;
    border-radius: 14px;
    padding: 18px 16px;
    box-shadow: 0 5px 22px rgba(0, 0, 0, 0.25);
}

[data-testid="stMetricLabel"] {
    color: #94A3B8 !important;
    font-size: 13px !important;
    font-weight: 600 !important;
}

[data-testid="stMetricValue"] {
    color: #22D3EE !important;
    font-family: 'Space Grotesk', sans-serif !important;
    font-weight: 700 !important;
}

.stTabs [data-baseweb="tab-list"] {
    gap: 12px;
    border-bottom: 1px solid #243449;
}

.stTabs [data-baseweb="tab"] {
    color: #94A3B8;
    font-weight: 600;
    padding: 12px 18px;
}

.stTabs [aria-selected="true"] {
    color: #22D3EE !important;
    border-bottom: 2px solid #22D3EE !important;
}

.stButton > button {
    background: linear-gradient(
        90deg,
        #0891B2,
        #6366F1
    );
    color: white;
    border: none;
    border-radius: 9px;
    font-weight: 600;
    transition: 0.2s ease;
}

.stButton > button:hover {
    border: 1px solid #22D3EE;
    box-shadow: 0 0 15px rgba(34, 211, 238, 0.25);
}

[data-testid="stDataFrame"] {
    border: 1px solid #243449;
    border-radius: 12px;
    overflow: hidden;
}

[data-testid="stPlotlyChart"] {
    background: linear-gradient(
        145deg,
        #0B1220,
        #080D18
    );
    border: 1px solid #1E293B;
    border-radius: 14px;
    padding: 8px;
}

.stTextInput input,
.stSelectbox div[data-baseweb="select"],
.stMultiSelect div[data-baseweb="select"] {
    background: #111827;
    border-color: #334155;
    color: #E2E8F0;
}

hr {
    border-color: #243449;
}

p, label, span {
    font-family: 'Inter', sans-serif;
}

.security-footer {
    text-align: center;
    color: #64748B;
    font-size: 12px;
    line-height: 2;
    padding: 20px;
}

.status-text {
    color: #22D3EE;
    font-size: 12px;
    font-weight: 700;
    letter-spacing: 1px;
}

</style>
""", unsafe_allow_html=True)


# ==================================================
# DATABASE FUNCTIONS
# ==================================================

def read_table(connection, table_name):

    exists = connection.execute(
        """
        SELECT name
        FROM sqlite_master
        WHERE type='table' AND name=?
        """,
        (table_name,)
    ).fetchone()

    if not exists:
        return pd.DataFrame()

    return pd.read_sql_query(
        f'SELECT * FROM "{table_name}"',
        connection
    )


def load_database():

    if not DATABASE_PATH.exists():

        return (
            pd.DataFrame(),
            pd.DataFrame(),
            pd.DataFrame()
        )

    connection = sqlite3.connect(DATABASE_PATH)

    try:

        dataset_alerts = read_table(
            connection,
            "alerts"
        )

        endpoint_alerts = read_table(
            connection,
            "endpoint_alerts"
        )

        endpoint_events = read_table(
            connection,
            "endpoint_events"
        )

    finally:

        connection.close()

    if not dataset_alerts.empty:
        dataset_alerts["source"] = "Dataset"

    if not endpoint_alerts.empty:
        endpoint_alerts["source"] = "Endpoint"

    alerts = pd.concat(
        [
            dataset_alerts,
            endpoint_alerts
        ],
        ignore_index=True
    )

    if not alerts.empty:

        defaults = {
            "alert_id": "Unknown",
            "rule_name": "Unknown",
            "affected_entity": "N/A",
            "reason": "N/A",
            "source_ip": "N/A",
            "severity": "Unknown",
            "rule_id": "Unknown",
            "computer": "Unknown",
            "event_category": "Unknown",
            "timestamp": None,
        }

        for column, default in defaults.items():

            if column not in alerts.columns:
                alerts[column] = default

        alerts["severity"] = (
            alerts["severity"]
            .fillna("Unknown")
            .astype(str)
            .str.title()
        )

        for column in [
            "alert_id",
            "rule_id",
            "rule_name",
            "computer",
            "event_category",
            "affected_entity",
            "reason",
            "source_ip",
            "source",
        ]:

            if column in alerts.columns:
                alerts[column] = (
                    alerts[column]
                    .fillna("Unknown")
                    .astype(str)
                )

        alerts["timestamp"] = pd.to_datetime(
            alerts["timestamp"],
            errors="coerce",
            utc=True
        )

        alerts = alerts.sort_values(
            "timestamp",
            ascending=False,
            na_position="last"
        ).reset_index(drop=True)

    return alerts, endpoint_events, endpoint_alerts


# ==================================================
# TIMESTAMP FORMATTING
# ==================================================

def format_timestamps(data):

    display = data.copy()

    if "timestamp" not in display.columns:
        display["timestamp"] = "N/A"
        return display

    timestamps = pd.to_datetime(
        display["timestamp"],
        errors="coerce",
        utc=True
    )

    timestamps = timestamps.dt.tz_convert(
        TIMEZONE
    )

    display["timestamp"] = timestamps.dt.strftime(
        "%d-%m-%Y %I:%M:%S %p"
    )

    display["timestamp"] = (
        display["timestamp"]
        .fillna("N/A")
    )

    return display


# ==================================================
# OTHER FUNCTIONS
# ==================================================

def parse_evidence(value):

    if value is None:
        return "No supporting evidence available."

    try:

        parsed = (
            json.loads(value)
            if isinstance(value, str)
            else value
        )

        return json.dumps(
            parsed,
            indent=2,
            ensure_ascii=False
        )

    except (ValueError, TypeError):

        return str(value)


def get_heartbeat_data():

    try:

        result = get_endpoint_status()

        if not result:
            return pd.DataFrame()

        return pd.DataFrame(result)

    except Exception as error:

        st.warning(
            f"Unable to load live endpoint status: {error}"
        )

        return pd.DataFrame()


def prepare_display_columns(data, columns):

    display = data.copy()

    for column in columns:

        if column not in display.columns:
            display[column] = "N/A"

    return display[columns]


# ==================================================
# LOAD DATA
# ==================================================

if not DATABASE_PATH.exists():

    st.error(
        f"Database not found: {DATABASE_PATH}"
    )

    st.stop()


alerts, endpoint_events, endpoint_alerts = load_database()

heartbeat_data = get_heartbeat_data()


# ==================================================
# SIDEBAR
# ==================================================

st.sidebar.markdown(
    "## 🛡️ SECURITY LOG ANALYZER"
)

st.sidebar.caption(
    "AUTOMATED ALERT SYSTEM"
)

st.sidebar.divider()

st.sidebar.markdown("### Navigation")

st.sidebar.markdown("""
- 📊 Security Overview
- 🚨 Security Alerts
- 💻 Endpoint Monitoring
- 📁 File Integrity Monitoring
- 🔍 Alert Investigation
""")

st.sidebar.divider()

st.sidebar.markdown("### System Information")

st.sidebar.caption("Database: SQLite")
st.sidebar.caption("Transport: HTTPS")
st.sidebar.caption("Refresh: Every 10 seconds")
st.sidebar.caption("Timezone: Pakistan Standard Time")

if st.sidebar.button(
    "🔄 Refresh Dashboard",
    width="stretch"
):

    st.rerun()

st.sidebar.divider()

st.sidebar.caption("Security Log Analyzer")
st.sidebar.caption("Automated Alert System")


# ==================================================
# MAIN HEADER
# ==================================================

with st.container(border=True):

    st.title("🛡️ SECURITY LOG ANALYZER")

    st.caption(
        "AUTOMATED ALERT SYSTEM  |  SECURITY EVENT ANALYSIS  |  "
        "ENDPOINT MONITORING  |  FILE INTEGRITY MONITORING"
    )

    st.markdown(
        "<span class='status-text'>● SECURITY MONITORING ACTIVE</span>",
        unsafe_allow_html=True
    )


# ==================================================
# METRICS
# ==================================================

total_alerts = len(alerts)

total_events = len(endpoint_events)

if (
    not endpoint_events.empty
    and "processed" in endpoint_events.columns
):

    pending_events = int(
        (
            pd.to_numeric(
                endpoint_events["processed"],
                errors="coerce"
            ).fillna(0) == 0
        ).sum()
    )

else:

    pending_events = 0


if (
    not heartbeat_data.empty
    and "computer" in heartbeat_data.columns
):

    live_endpoints = heartbeat_data[
        "computer"
    ].nunique()

    online_endpoints = int(
        heartbeat_data["status"]
        .astype(str)
        .str.lower()
        .eq("online")
        .sum()
    ) if "status" in heartbeat_data.columns else 0

    offline_endpoints = max(
        0,
        live_endpoints - online_endpoints
    )

else:

    live_endpoints = 0
    online_endpoints = 0
    offline_endpoints = 0


if not alerts.empty:

    high_alerts = int(
        (alerts["severity"] == "High").sum()
    )

    medium_alerts = int(
        (alerts["severity"] == "Medium").sum()
    )

    low_alerts = int(
        (alerts["severity"] == "Low").sum()
    )

    critical_alerts = int(
        (alerts["severity"] == "Critical").sum()
    )

else:

    high_alerts = 0
    medium_alerts = 0
    low_alerts = 0
    critical_alerts = 0


# ==================================================
# TOP METRICS
# ==================================================

st.markdown("## 📊 Security Overview")

m1, m2, m3, m4 = st.columns(4)

m1.metric("Total Alerts", total_alerts)
m2.metric("Endpoint Events", total_events)
m3.metric("High Severity", high_alerts)
m4.metric("Online Endpoints", online_endpoints)

m5, m6, m7, m8 = st.columns(4)

m5.metric("Critical Alerts", critical_alerts)
m6.metric("Medium Alerts", medium_alerts)
m7.metric("Pending Events", pending_events)
m8.metric("Offline Endpoints", offline_endpoints)

st.divider()


# ==================================================
# TABS
# ==================================================

(
    overview_tab,
    alerts_tab,
    endpoint_tab,
    fim_tab,
    investigation_tab
) = st.tabs([
    "📊 Overview",
    "🚨 Security Alerts",
    "💻 Endpoints",
    "📁 File Integrity",
    "🔍 Investigation",
])


# ==================================================
# OVERVIEW
# ==================================================

with overview_tab:

    left, right = st.columns(2)

    with left:

        st.subheader("Alert Severity Distribution")

        if not alerts.empty:

            severity_data = (
                alerts.groupby("severity")
                .size()
                .reset_index(name="count")
            )

            fig = px.pie(
                severity_data,
                names="severity",
                values="count",
                hole=0.66,
                color="severity",
                color_discrete_map={
                    "Critical": "#ef4444",
                    "High": "#f97316",
                    "Medium": "#facc15",
                    "Low": "#22c55e",
                    "Unknown": "#64748b",
                },
            )

            fig.update_layout(
                template="plotly_dark",
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                font_color="#e2e8f0",
                margin=dict(
                    t=25,
                    b=10,
                    l=10,
                    r=10
                ),
                legend_title_text="Severity",
            )

            st.plotly_chart(
                fig,
                width="stretch"
            )

        else:

            st.info("No alerts available yet.")

    with right:

        st.subheader("Detection Rule Activity")

        if not alerts.empty:

            rule_data = (
                alerts.groupby("rule_id")
                .size()
                .reset_index(name="count")
                .sort_values(
                    "count",
                    ascending=True
                )
            )

            fig = px.bar(
                rule_data,
                x="count",
                y="rule_id",
                orientation="h",
                color="count",
                color_continuous_scale=[
                    "#164e75",
                    "#0ea5e9",
                    "#a78bfa"
                ],
                text="count",
            )

            fig.update_layout(
                template="plotly_dark",
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                font_color="#e2e8f0",
                showlegend=False,
                coloraxis_showscale=False,
                margin=dict(
                    t=20,
                    b=20,
                    l=10,
                    r=10
                ),
                xaxis_title="Number of Alerts",
                yaxis_title="Detection Rule",
            )

            st.plotly_chart(
                fig,
                width="stretch"
            )

        else:

            st.info("No detection data available.")

    st.subheader("Recent Security Alerts")

    if not alerts.empty:

        recent = alerts.head(8).copy()

        recent = format_timestamps(recent)

        columns = [
            "alert_id",
            "timestamp",
            "rule_id",
            "rule_name",
            "severity",
            "computer",
            "source",
        ]

        st.dataframe(
            prepare_display_columns(
                recent,
                columns
            ),
            width="stretch",
            hide_index=True,
        )

    else:

        st.info(
            "No security alerts have been generated."
        )


# ==================================================
# SECURITY ALERTS
# ==================================================

with alerts_tab:

    st.subheader("🚨 Security Alert Management")

    if alerts.empty:

        st.info("No alerts found.")

    else:

        search = st.text_input(
            "Search Alerts",
            placeholder=(
                "Search computer, alert ID, rule or username..."
            )
        )

        c1, c2 = st.columns(2)

        with c1:

            selected_severity = st.multiselect(
                "Filter by Severity",
                options=sorted(
                    alerts["severity"].unique()
                ),
                default=sorted(
                    alerts["severity"].unique()
                ),
            )

        with c2:

            selected_source = st.multiselect(
                "Filter by Source",
                options=sorted(
                    alerts["source"].unique()
                ),
                default=sorted(
                    alerts["source"].unique()
                ),
            )

        filtered = alerts[
            alerts["severity"].isin(selected_severity)
            & alerts["source"].isin(selected_source)
        ].copy()

        if search:

            search_columns = [
                "alert_id",
                "rule_id",
                "rule_name",
                "computer",
                "affected_entity",
                "reason",
            ]

            available_columns = [
                column
                for column in search_columns
                if column in filtered.columns
            ]

            if available_columns:

                mask = (
                    filtered[available_columns]
                    .fillna("")
                    .astype(str)
                    .apply(
                        lambda column: column.str.contains(
                            search,
                            case=False,
                            regex=False
                        )
                    )
                    .any(axis=1)
                )

                filtered = filtered[mask]

        st.caption(
            f"Showing {len(filtered)} of {total_alerts} alerts"
        )

        filtered = format_timestamps(filtered)

        columns = [
            "alert_id",
            "timestamp",
            "source",
            "rule_id",
            "rule_name",
            "severity",
            "computer",
            "affected_entity",
            "reason",
        ]

        st.dataframe(
            prepare_display_columns(
                filtered,
                columns
            ),
            width="stretch",
            hide_index=True,
        )


# ==================================================
# ENDPOINT MONITORING
# ==================================================

with endpoint_tab:

    st.subheader("💻 Live Endpoint Monitoring")

    st.caption(
        "Endpoint connectivity is obtained from the central heartbeat service."
    )

    if not heartbeat_data.empty:

        online = int(
            heartbeat_data["status"]
            .astype(str)
            .str.lower()
            .eq("online")
            .sum()
        ) if "status" in heartbeat_data.columns else 0

        offline = len(heartbeat_data) - online

        e1, e2, e3 = st.columns(3)

        e1.metric(
            "Registered Endpoints",
            len(heartbeat_data)
        )

        e2.metric("Online", online)

        e3.metric("Offline", offline)

        st.subheader("Endpoint Connection Status")

        status_display = heartbeat_data.copy()

        if "last_seen" in status_display.columns:

            status_display["last_seen"] = (
                pd.to_datetime(
                    status_display["last_seen"],
                    errors="coerce",
                    utc=True
                )
                .dt.tz_convert(TIMEZONE)
                .dt.strftime("%d-%m-%Y %I:%M:%S %p")
                .fillna("N/A")
            )

        st.dataframe(
            status_display,
            width="stretch",
            hide_index=True,
        )

    else:

        st.warning(
            "No heartbeat records available. Start an authorized endpoint agent "
            "to register its heartbeat."
        )

    st.divider()

    st.subheader("Endpoint Event History")

    if endpoint_events.empty:

        st.info(
            "No endpoint events have been received."
        )

    else:

        group_columns = {}

        if "id" in endpoint_events.columns:

            group_columns["total_events"] = (
                "id",
                "count"
            )

        else:

            group_columns["total_events"] = (
                "computer",
                "count"
            )

        if "received_at" in endpoint_events.columns:

            group_columns["last_received"] = (
                "received_at",
                "max"
            )

        if "processed" in endpoint_events.columns:

            group_columns["pending"] = (
                "processed",
                lambda x: int(
                    (
                        pd.to_numeric(
                            x,
                            errors="coerce"
                        ).fillna(0) == 0
                    ).sum()
                )
            )

        endpoints = (
            endpoint_events.groupby("computer")
            .agg(**group_columns)
            .reset_index()
        )

        if "last_received" in endpoints.columns:

            endpoints = endpoints.rename(
                columns={
                    "last_received": "last_received_utc"
                }
            )

            endpoints["last_received"] = (
                pd.to_datetime(
                    endpoints["last_received_utc"],
                    errors="coerce",
                    utc=True
                )
                .dt.tz_convert(TIMEZONE)
                .dt.strftime("%d-%m-%Y %I:%M:%S %p")
                .fillna("N/A")
            )

        st.dataframe(
            endpoints,
            width="stretch",
            hide_index=True,
        )

        st.subheader("Endpoint Event Processing")

        if "processed" in endpoint_events.columns:

            processed = int(
                (
                    pd.to_numeric(
                        endpoint_events["processed"],
                        errors="coerce"
                    ).fillna(0) == 1
                ).sum()
            )

            pending = int(
                (
                    pd.to_numeric(
                        endpoint_events["processed"],
                        errors="coerce"
                    ).fillna(0) == 0
                ).sum()
            )

        else:

            processed = 0
            pending = 0

        p1, p2, p3 = st.columns(3)

        p1.metric(
            "Received Events",
            len(endpoint_events)
        )

        p2.metric(
            "Processed Events",
            processed
        )

        p3.metric(
            "Pending Events",
            pending
        )

        if "windows_event_id" in endpoint_events.columns:

            event_types = (
                endpoint_events.groupby("windows_event_id")
                .size()
                .reset_index(name="count")
            )

            fig = px.bar(
                event_types,
                x="windows_event_id",
                y="count",
                color="count",
                color_continuous_scale=[
                    "#164e75",
                    "#0ea5e9",
                    "#a78bfa"
                ],
                title="Endpoint Windows Event Types",
            )

            fig.update_layout(
                template="plotly_dark",
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                font_color="#e2e8f0",
                coloraxis_showscale=False,
            )

            st.plotly_chart(
                fig,
                width="stretch"
            )


# ==================================================
# FILE INTEGRITY MONITORING
# ==================================================

with fim_tab:

    st.subheader("📁 File Integrity Monitoring")

    if alerts.empty:

        fim_alerts = pd.DataFrame()

    else:

        fim_alerts = alerts[
            alerts["rule_id"]
            .astype(str)
            .str.startswith("FIM-")
        ].copy()

    if fim_alerts.empty:

        st.info("No FIM alerts found.")

    else:

        files_created = int(
            (fim_alerts["rule_id"] == "FIM-01").sum()
        )

        files_modified = int(
            (fim_alerts["rule_id"] == "FIM-02").sum()
        )

        files_deleted = int(
            (fim_alerts["rule_id"] == "FIM-03").sum()
        )

        folders_created = int(
            (fim_alerts["rule_id"] == "FIM-04").sum()
        )

        folders_deleted = int(
            (fim_alerts["rule_id"] == "FIM-05").sum()
        )

        f1, f2, f3, f4, f5 = st.columns(5)

        f1.metric("Files Created", files_created)
        f2.metric("Files Modified", files_modified)
        f3.metric("Files Deleted", files_deleted)
        f4.metric("Folders Created", folders_created)
        f5.metric("Folders Deleted", folders_deleted)

        st.divider()

        st.subheader("FIM Activity Records")

        fim_alerts = format_timestamps(
            fim_alerts
        )

        columns = [
            "alert_id",
            "timestamp",
            "rule_id",
            "rule_name",
            "severity",
            "computer",
            "affected_entity",
            "reason",
        ]

        st.dataframe(
            prepare_display_columns(
                fim_alerts,
                columns
            ),
            width="stretch",
            hide_index=True,
        )

        st.divider()

        st.subheader("FIM Activity Distribution")

        fim_rule_data = (
            fim_alerts.groupby(
                ["rule_id", "rule_name"]
            )
            .size()
            .reset_index(name="count")
        )

        fig = px.bar(
            fim_rule_data,
            x="rule_name",
            y="count",
            color="rule_id",
            text="count",
            title="File and Folder Activity",
            color_discrete_sequence=[
                "#22D3EE",
                "#818CF8",
                "#C084FC",
                "#F59E0B",
                "#F87171",
            ],
        )

        fig.update_layout(
            template="plotly_dark",
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font_color="#e2e8f0",
            xaxis_title="Activity",
            yaxis_title="Number of Alerts",
        )

        st.plotly_chart(
            fig,
            width="stretch"
        )


# ==================================================
# ALERT INVESTIGATION
# ==================================================

with investigation_tab:

    st.subheader("🔍 Alert Investigation")

    if alerts.empty:

        st.info(
            "No alerts available for investigation."
        )

    else:

        alert_options = (
            alerts["alert_id"]
            .fillna("Unknown")
            .astype(str)
            .tolist()
        )

        selected_alert = st.selectbox(
            "Select an Alert to Investigate",
            options=alert_options,
        )

        selected_rows = alerts[
            alerts["alert_id"]
            .fillna("")
            .astype(str)
            == selected_alert
        ]

        if not selected_rows.empty:

            alert = selected_rows.iloc[0]

            st.markdown("### Alert Details")

            a1, a2, a3 = st.columns(3)

            a1.metric(
                "Severity",
                alert.get("severity", "Unknown")
            )

            a2.metric(
                "Detection Rule",
                alert.get("rule_id", "Unknown")
            )

            a3.metric(
                "Source",
                alert.get("source", "Unknown")
            )

            st.write(
                "**Alert ID:**",
                alert.get("alert_id", "N/A")
            )

            st.write(
                "**Rule Name:**",
                alert.get("rule_name", "N/A")
            )

            st.write(
                "**Computer:**",
                alert.get("computer", "N/A")
            )

            timestamp_display = format_timestamps(
                pd.DataFrame([alert])
            )

            st.write(
                "**Timestamp (Pakistan Time):**",
                timestamp_display.iloc[0]["timestamp"]
            )

            st.write(
                "**Affected Entity:**",
                alert.get("affected_entity", "N/A")
            )

            st.write(
                "**Source IP:**",
                alert.get("source_ip", "N/A")
            )

            st.write(
                "**Reason:**",
                alert.get("reason", "N/A")
            )

            with st.expander(
                "📄 Supporting Evidence",
                expanded=True
            ):

                evidence = parse_evidence(
                    alert.get("supporting_evidence")
                )

                st.code(
                    evidence,
                    language="json"
                )


# ==================================================
# FOOTER
# ==================================================

st.divider()

st.markdown("""
<div class="security-footer">
    🛡️ SECURITY LOG ANALYZER AND AUTOMATED ALERT SYSTEM
    <br>
    CENTRALIZED SECURITY MONITORING
    <br>
    Live dashboard refreshes every 10 seconds
</div>
""", unsafe_allow_html=True)
