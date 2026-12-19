"""Phase 9 dashboard: SOC alert correlation and threat hunting."""

import pandas as pd
import streamlit as st

from correlation.engine import correlate_alerts


def render_phase9_section(alerts):
    st.title("SOC Alert Correlation & Threat Hunting")
    st.caption(
        "Correlates stored synthetic alerts to identify suspicious "
        "authentication patterns. Simulation only."
    )

    st.markdown("### Correlation settings")
    window = st.slider(
        "Correlation time window (minutes)",
        min_value=1,
        max_value=60,
        value=10,
    )

    prepared_alerts = []
    for index, alert in enumerate(alerts):
        prepared_alerts.append({
            "alert_id": str(
                getattr(alert, "alert_id", None)
                or getattr(alert, "id", None)
                or f"alert-{index + 1}"
            ),
            "raw_payload": getattr(alert, "raw_payload", {}),
            "received_at": getattr(alert, "received_at", None),
            "source": str(getattr(alert, "source", "unknown")),
            "title": str(getattr(alert, "title", "SOC alert")),
        })

    incidents = correlate_alerts(
        prepared_alerts,
        window_minutes=window,
    )

    total = len(incidents)
    high = sum(
        1 for incident in incidents
        if incident["severity"] == "High"
    )
    medium = sum(
        1 for incident in incidents
        if incident["severity"] == "Medium"
    )

    col1, col2, col3 = st.columns(3)
    col1.metric("Correlated incidents", total)
    col2.metric("High severity", high)
    col3.metric("Medium severity", medium)

    st.divider()
    st.subheader("Correlation findings")

    if not incidents:
        st.info(
            "No matching correlation rules were detected in the "
            "currently loaded alerts. Try a wider time window or "
            "load the synthetic sample data."
        )
        return

    summary_rows = []
    for number, incident in enumerate(incidents, start=1):
        summary_rows.append({
            "Incident": f"COR-{number:03d}",
            "Detection rule": incident["rule"],
            "Severity": incident["severity"],
            "Risk score": incident["risk_score"],
            "Source IP": incident["source_ip"],
            "User": incident["user"] or "Unknown",
            "Events": len(incident["events"]),
        })

    st.dataframe(
        pd.DataFrame(summary_rows),
        use_container_width=True,
        hide_index=True,
    )

    st.subheader("Investigation timeline")

    for number, incident in enumerate(incidents, start=1):
        with st.expander(
            f"COR-{number:03d} — {incident['rule']} "
            f"({incident['severity']})"
        ):
            st.write(f"**Evidence:** {incident['evidence']}")
            st.write(f"**Source IP:** {incident['source_ip']}")
            st.write(f"**Risk score:** {incident['risk_score']}/100")
            st.caption(
                "Risk score is a heuristic indicator, not proof "
                "of malicious activity."
            )

            timeline_rows = []
            for event in incident["timeline"]:
                timeline_rows.append({
                    "Timestamp (UTC)": event["timestamp"].isoformat(),
                    "Event": event["event_type"],
                    "Username": event["user"] or "Unknown",
                    "Source IP": event["source_ip"] or "Unknown",
                    "Host": event["host"] or "Unknown",
                    "Description": event["description"],
                })

            st.dataframe(
                pd.DataFrame(timeline_rows),
                use_container_width=True,
                hide_index=True,
            )

    st.info(
        "Analyst note: These are simulated correlation findings. "
        "Investigate the evidence before treating an alert as an incident."
    )
