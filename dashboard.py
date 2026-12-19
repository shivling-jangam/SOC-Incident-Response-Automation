"""Streamlit dashboard for the SOC Incident Response Automation project.

Run from the repository root:
    streamlit run dashboard.py

The dashboard reads the existing SQLite database. It does not create incidents,
perform containment, or modify security records.
"""
from __future__ import annotations

import json
from datetime import UTC

import pandas as pd
import streamlit as st
from sqlalchemy import inspect, select
from sqlalchemy.orm import Session

from app.core.db import make_engine
from app.models.models import Alert, AuditLog, Incident
from app.services.threat_intel import analyze_indicator_context
from scripts.load_synthetic import main as load_synthetic_data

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
      [data-testid="stMetric"] {border: 1px solid rgba(128,128,128,.25);
        padding: 14px; border-radius: 12px;}
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_resource
def get_engine():
    return make_engine()


def load_records(model, order_column, limit=2000):
    """Read existing rows; return an empty list if the local DB is not initialized."""
    engine = get_engine()
    if not inspect(engine).has_table(model.__tablename__):
        return []
    with Session(engine) as session:
        statement = select(model).order_by(order_column.desc()).limit(limit)
        return list(session.scalars(statement).all())


def iso(value):
    if value is None:
        return "—"
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def alerts_frame(alerts):
    return pd.DataFrame(
        [
            {
                "Alert ID": a.alert_id,
                "Source": a.source.value if hasattr(a.source, "value") else str(a.source),
                "Received (UTC)": iso(a.received_at),
                "Raw payload": json.dumps(a.raw_payload, ensure_ascii=False),
            }
            for a in alerts
        ]
    )


def incidents_frame(incidents):
    return pd.DataFrame(
        [
            {
                "Incident ID": i.incident_id,
                "Title": i.title,
                "Severity": i.severity.value if i.severity else "Unassigned",
                "Status": i.status.value if hasattr(i.status, "value") else str(i.status),
                "Source": i.alert_source.value if hasattr(i.alert_source, "value") else str(i.alert_source),
                "Assigned analyst": i.assigned_analyst or "Unassigned",
                "Detected (UTC)": iso(i.detected_at),
                "Updated (UTC)": iso(i.updated_at),
            }
            for i in incidents
        ]
    )


def audit_frame(entries):
    return pd.DataFrame(
        [
            {
                "Timestamp (UTC)": iso(e.timestamp),
                "Actor": e.actor,
                "Action": e.action,
                "Entity": e.entity_type,
                "Entity ID": e.entity_id or "—",
                "Details": json.dumps(e.details or {}, ensure_ascii=False),
            }
            for e in entries
        ]
    )


st.title("🛡️ SOC Operations Center")
st.caption("Security alert visibility and incident monitoring • Synthetic data only")

with st.sidebar:
    st.header("Navigation")
    page = st.radio(
        "Select view",
        ["Overview", "Alerts", "Incidents", "Threat Intelligence", "Audit log", "About"],
        label_visibility="collapsed",
    )
    if st.button("↻ Refresh data", width="stretch"):
        st.rerun()
    st.divider()
    st.caption("Local portfolio project • Read-only dashboard")
try:
    engine = get_engine()
    from sqlalchemy import func

    from app.core.db import init_db

    init_db(engine)

    with Session(engine) as session:
        alert_count = session.query(func.count(Alert.id)).scalar() or 0

    if alert_count == 0:
        load_synthetic_data()

    alerts = load_records(Alert, Alert.received_at)
    incidents = load_records(Incident, Incident.updated_at)
    audit_entries = load_records(AuditLog, AuditLog.timestamp)

except Exception as exc:  # noqa: BLE001  (show any load problem in the UI instead of crashing)
    st.error(f"Could not load dashboard data: {exc}")
    alerts = []
    incidents = []
    audit_entries = []

# Build the tables once. These names are used by every page below.
alert_df = alerts_frame(alerts)
incident_df = incidents_frame(incidents)
audit_df = audit_frame(audit_entries)

if page == "Overview":
    st.subheader("Operations overview")
    total_alerts = len(alerts)
    total_incidents = len(incidents)
    open_incidents = sum(
        1 for item in incidents
        if getattr(item.status, "value", str(item.status)) not in ("Resolved", "Closed")
    )
    critical_incidents = sum(
        1 for item in incidents
        if getattr(item.severity, "value", str(item.severity)) == "Critical"
    )
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Total alerts", total_alerts)
    c2.metric("Total incidents", total_incidents)
    c3.metric("Open incidents", open_incidents)
    c4.metric("Critical incidents", critical_incidents)

    left, right = st.columns(2)
    with left:
        st.markdown("#### Alerts by source")
        if alerts:
            source_counts = alert_df["Source"].value_counts().rename_axis("Source").to_frame("Alerts")
            st.bar_chart(source_counts)
        else:
            st.info("No alerts found. Load the synthetic sample data to populate this chart.")
    with right:
        st.markdown("#### Incidents by severity")
        if incidents:
            severity_counts = (
                incident_df["Severity"].value_counts().rename_axis("Severity").to_frame("Incidents")
            )
            st.bar_chart(severity_counts)
        else:
            st.info("No incident records found in the current database.")

    st.markdown("#### Latest alerts")
    if alerts:
        st.dataframe(alert_df.drop(columns=["Raw payload"]).head(10), width="stretch", hide_index=True)
    else:
        st.info("The dashboard is running, but the database has no alerts yet.")

elif page == "Alerts":
    st.subheader("Security alerts")
    if alert_df.empty:
        st.info("No alerts found. Run `python -m scripts.load_synthetic` from the project root.")
    else:
        sources = ["All"] + sorted(alert_df["Source"].dropna().unique().tolist())
        selected_source = st.selectbox("Filter by source", sources)
        view = alert_df if selected_source == "All" else alert_df[alert_df["Source"] == selected_source]
        st.caption(f"Showing {len(view)} alert(s)")
        st.dataframe(view.drop(columns=["Raw payload"]), width="stretch", hide_index=True)
        selected_id = st.selectbox("Inspect alert payload", view["Alert ID"].tolist())
        selected = next(item for item in alerts if item.alert_id == selected_id)
        st.json(selected.raw_payload)

elif page == "Incidents":
    st.subheader("Incident queue")
    if incident_df.empty:
        st.warning(
            "No incident records are available. The uploaded repository defines an Incident database "
            "model, but it does not yet include the Phase 3 incident-creation API/workflow."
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
        st.dataframe(view, width="stretch", hide_index=True)

elif page == "Threat Intelligence":
    st.subheader("Threat intelligence workbench")
    st.caption("Offline IOC extraction and explainable triage • Synthetic data only")
    if not alerts:
        st.info("No alerts found. Load synthetic data with `python -m scripts.load_synthetic`.")
    else:
        alert_options = {f"{a.alert_id} · {getattr(a.source, 'value', a.source)}": a for a in alerts}
        selected_label = st.selectbox("Choose an alert to analyze", list(alert_options))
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
        st.metric("Heuristic risk score", f"{analysis['risk_score']}/100", analysis["risk_label"])
        if analysis["risk_reasons"]:
            st.dataframe(pd.DataFrame([
                {"Rule": r["rule"], "Points": r["points"], "Matched terms": ", ".join(r["matched_terms"])}
                for r in analysis["risk_reasons"]
            ]), width="stretch", hide_index=True)
        else:
            st.info("No configured suspicious keyword rule matched. IOC presence alone is not a malicious verdict.")
        st.markdown("#### Tentative MITRE ATT&CK mappings")
        if analysis["mitre_matches"]:
            st.dataframe(pd.DataFrame(analysis["mitre_matches"]), width="stretch", hide_index=True)
        else:
            st.info("No configured ATT&CK keyword hypothesis matched this alert.")
        st.markdown("#### Enrichment status")
        st.info(analysis["enrichment"]["note"])

elif page == "Audit log":
    st.subheader("Audit trail")
    if audit_df.empty:
        st.info("No audit events found.")
    else:
        st.dataframe(audit_df, width="stretch", hide_index=True)

else:
    st.subheader("About this dashboard")
    st.markdown(
        """
        **Current capabilities**
        - Reads existing alert, incident and audit-log records from the configured database.
        - Shows alert-source counts, incident severity counts and recent activity.
        - Filters alerts and incidents and allows inspection of raw synthetic alert payloads.
        - Uses a read-only workflow: this dashboard does not change database records.

        **Current repository limitation**
        The uploaded ZIP contains the Phase 2 alert ingestion foundation. Although incident,
        evidence, note and escalation tables are defined as models, the corresponding Phase 3
        API workflows were not present in the uploaded source. The incident queue will populate
        when those workflows create incident rows.

        **Safety**
        Synthetic training data only. No real containment, blocking, account changes or
        external security actions are performed.
        """
    )
