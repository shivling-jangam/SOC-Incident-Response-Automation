"""Streamlit dashboard for the SOC Incident Response Automation project.

Run from the repository root:
    python -m streamlit run dashboard.py

The dashboard reads alert, incident and audit records from the configured database.
Synthetic alerts are loaded automatically when the database has no alerts.
"""
from __future__ import annotations

import json
from datetime import timezone

import pandas as pd
import streamlit as st
from sqlalchemy import func, inspect, select
from sqlalchemy.orm import Session

from app.core.config import DATABASE_URL
from app.core.db import init_db, make_engine
from app.models.models import Alert, AuditLog, Incident
from app.services.threat_intel import analyze_indicator_context
from scripts.load_synthetic import main as load_synthetic_data
from dashboard_phase7 import render_phase7_section
from dashboard_phase8 import render_phase8_playbooks
from dashboard_phase9 import render_phase9_section
from dashboard_phase10 import render_phase10_section
from dashboard_phase11 import render_phase11_section


st.set_page_config(
    page_title="SOC Operations Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
      .block-container {padding-top: 1.6rem; padding-bottom: 2rem;}
      [data-testid="stMetric"] {
        border: 1px solid rgba(128,128,128,.25);
        padding: 14px;
        border-radius: 12px;
      }
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_resource
def get_engine():
    return make_engine()


def load_records(model, order_column, limit=2000):
    """Read records from the configured database."""
    engine = get_engine()
    if not inspect(engine).has_table(model.__tablename__):
        return []
    with Session(engine) as session:
        statement = select(model).order_by(order_column.desc()).limit(limit)
        return list(session.scalars(statement).all())


def enum_text(value, default="Unknown"):
    if value is None:
        return default
    return str(getattr(value, "value", value))


def iso(value):
    if value is None:
        return "—"
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def alerts_frame(records):
    rows = [
        {
            "Alert ID": item.alert_id,
            "Source": enum_text(item.source),
            "Received (UTC)": iso(item.received_at),
            "Raw payload": json.dumps(item.raw_payload, ensure_ascii=False, default=str),
        }
        for item in records
    ]
    return pd.DataFrame(
        rows,
        columns=["Alert ID", "Source", "Received (UTC)", "Raw payload"],
    )


def incidents_frame(records):
    rows = [
        {
            "Incident ID": item.incident_id,
            "Title": item.title,
            "Severity": enum_text(item.severity, "Unassigned"),
            "Status": enum_text(item.status),
            "Source": enum_text(item.alert_source),
            "Assigned analyst": item.assigned_analyst or "Unassigned",
            "Detected (UTC)": iso(item.detected_at),
            "Updated (UTC)": iso(item.updated_at),
        }
        for item in records
    ]
    return pd.DataFrame(
        rows,
        columns=[
            "Incident ID", "Title", "Severity", "Status", "Source",
            "Assigned analyst", "Detected (UTC)", "Updated (UTC)",
        ],
    )


def audit_frame(records):
    rows = [
        {
            "Timestamp (UTC)": iso(item.timestamp),
            "Actor": item.actor,
            "Action": item.action,
            "Entity": item.entity_type,
            "Entity ID": item.entity_id or "—",
            "Details": json.dumps(item.details or {}, ensure_ascii=False, default=str),
        }
        for item in records
    ]
    return pd.DataFrame(
        rows,
        columns=[
            "Timestamp (UTC)", "Actor", "Action", "Entity",
            "Entity ID", "Details",
        ],
    )


st.title("🛡️ SOC Operations Center")
st.caption("SOC monitoring, detection engineering and simulated incident response • Synthetic data only")

with st.sidebar:
    st.header("Navigation")
    page = st.radio(
        "Select view",
        ["Overview", "Alerts", "Incidents", "Threat Intelligence", "IOC Reputation Engine", "External Threat Intelligence", "Detection Engineering", "Incident Response Playbooks", "SOC Alert Correlation", "Audit log", "About"],
        label_visibility="collapsed",
    )
    if st.button("↻ Refresh data", use_container_width=True):
        st.cache_resource.clear()
        st.rerun()
    st.divider()
    st.caption("Local portfolio project • Analyst workflows • Simulation only")


# Initialize database and load demo alerts if the database is empty.
try:
    engine = get_engine()
    init_db(engine)

    with Session(engine) as session:
        alert_count = session.query(func.count(Alert.id)).scalar() or 0

    if alert_count == 0:
        load_synthetic_data()

    alerts = load_records(Alert, Alert.received_at)
    incidents = load_records(Incident, Incident.updated_at)
    audit_entries = load_records(AuditLog, AuditLog.timestamp)

except Exception as exc:
    st.error(f"Could not load dashboard data: {exc}")
    alerts = []
    incidents = []
    audit_entries = []


# IMPORTANT: Create these dataframes before any page tries to use them.
alert_df = alerts_frame(alerts)
incident_df = incidents_frame(incidents)
audit_df = audit_frame(audit_entries)


if page == "Overview":
    st.subheader("Operations overview")

    total_alerts = len(alerts)
    total_incidents = len(incidents)
    open_incidents = sum(
        1 for item in incidents
        if enum_text(item.status) not in ("Resolved", "Closed")
    )
    critical_incidents = sum(
        1 for item in incidents
        if enum_text(item.severity) == "Critical"
    )

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Total alerts", total_alerts)
    c2.metric("Total incidents", total_incidents)
    c3.metric("Open incidents", open_incidents)
    c4.metric("Critical incidents", critical_incidents)

    left, right = st.columns(2)

    with left:
        st.markdown("#### Alerts by source")
        if not alert_df.empty:
            source_counts = (
                alert_df["Source"].value_counts()
                .rename_axis("Source").to_frame("Alerts")
            )
            st.bar_chart(source_counts)
        else:
            st.info("No alerts found. Synthetic demo data could not be loaded.")

    with right:
        st.markdown("#### Incidents by severity")
        if not incident_df.empty:
            severity_counts = (
                incident_df["Severity"].value_counts()
                .rename_axis("Severity").to_frame("Incidents")
            )
            st.bar_chart(severity_counts)
        else:
            st.info("No incident records found in the current database.")

    st.markdown("#### Latest alerts")
    if not alert_df.empty:
        st.dataframe(
            alert_df.drop(columns=["Raw payload"]).head(10),
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("The dashboard is running, but the database has no alerts yet.")


elif page == "Alerts":
    st.subheader("Security alerts")

    if alert_df.empty:
        st.info("No alerts found. Check the database setup and synthetic data loader.")
    else:
        sources = ["All"] + sorted(alert_df["Source"].dropna().unique().tolist())
        selected_source = st.selectbox("Filter by source", sources)
        view = (
            alert_df if selected_source == "All"
            else alert_df[alert_df["Source"] == selected_source]
        )

        st.caption(f"Showing {len(view)} alert(s)")
        st.dataframe(
            view.drop(columns=["Raw payload"]),
            use_container_width=True,
            hide_index=True,
        )

        selected_id = st.selectbox("Inspect alert payload", view["Alert ID"].tolist())
        selected = next(item for item in alerts if item.alert_id == selected_id)
        st.json(selected.raw_payload)


elif page == "Incidents":
    st.subheader("Incident queue")

    if incident_df.empty:
        st.info(
            "No incident records are available yet. The repository has an Incident model, "
            "but synthetic alert ingestion does not automatically create incident records."
        )
    else:
        f1, f2 = st.columns(2)
        severities = ["All"] + sorted(incident_df["Severity"].dropna().unique().tolist())
        statuses = ["All"] + sorted(incident_df["Status"].dropna().unique().tolist())

        severity_filter = f1.selectbox("Severity", severities)
        status_filter = f2.selectbox("Status", statuses)

        view = incident_df.copy()
        if severity_filter != "All":
            view = view[view["Severity"] == severity_filter]
        if status_filter != "All":
            view = view[view["Status"] == status_filter]

        st.dataframe(view, use_container_width=True, hide_index=True)


elif page == "Threat Intelligence":
    st.subheader("Threat intelligence workbench")
    st.caption("Offline IOC extraction and explainable triage • Synthetic data only")

    if not alerts:
        st.info("No alerts found. Check the database setup and synthetic data loader.")
    else:
        alert_options = {
            f"{item.alert_id} · {enum_text(item.source)}": item
            for item in alerts
        }
        selected_label = st.selectbox(
            "Choose an alert to analyze",
            list(alert_options.keys()),
        )
        selected_alert = alert_options[selected_label]
        analysis = analyze_indicator_context(selected_alert.raw_payload)

        st.markdown("#### Indicator inventory")
        ioc = analysis["iocs"]
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("IP addresses", len(ioc["ips"]))
        c2.metric("Domains", len(ioc["domains"]))
        c3.metric("URLs", len(ioc["urls"]))
        c4.metric("File hashes", len(ioc["file_hashes"]))
        st.json(ioc)

        st.markdown("#### Explainable triage")
        st.metric(
            "Heuristic risk score",
            f"{analysis['risk_score']}/100",
            analysis["risk_label"],
        )

        if analysis["risk_reasons"]:
            st.dataframe(
                pd.DataFrame([
                    {
                        "Rule": reason["rule"],
                        "Points": reason["points"],
                        "Matched terms": ", ".join(reason["matched_terms"]),
                    }
                    for reason in analysis["risk_reasons"]
                ]),
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info(
                "No configured suspicious keyword rule matched. "
                "IOC presence alone is not a malicious verdict."
            )

        st.markdown("#### Tentative MITRE ATT&CK mappings")
        if analysis["mitre_matches"]:
            st.dataframe(
                pd.DataFrame(analysis["mitre_matches"]),
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info("No configured ATT&CK keyword hypothesis matched this alert.")

        st.markdown("#### Enrichment status")
        st.info(analysis["enrichment"]["note"])


elif page == "IOC Reputation Engine":
    render_phase10_section(alerts)
elif page == "External Threat Intelligence":
    render_phase11_section()
elif page == "Detection Engineering":
    render_phase7_section()

elif page == "Incident Response Playbooks":
    render_phase8_playbooks(db_url=DATABASE_URL)

elif page == "SOC Alert Correlation":
    render_phase9_section(alerts)

elif page == "Audit log":
    st.subheader("Audit trail")

    if audit_df.empty:
        st.info("No audit events found.")
    else:
        st.dataframe(audit_df, use_container_width=True, hide_index=True)


else:
    st.subheader("About this dashboard")
    st.markdown(
        """
        **Current capabilities**
        - Reads alert, incident and audit-log records from the configured database.
        - Displays alert-source counts, incident severity counts and recent activity.
        - Filters alerts and incidents and allows inspection of synthetic alert payloads.
        - Provides offline IOC extraction and explainable heuristic triage.
        - Supports simulated analyst approval and rejection through Phase 8 playbooks.

        **Data and safety**
        - Synthetic training data only.
        - Demo alerts are loaded when the configured database has no alerts.
        - No real blocking, account changes, containment or external security actions occur.
        """
    )
