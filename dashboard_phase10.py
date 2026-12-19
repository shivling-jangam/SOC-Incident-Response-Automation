"""Phase 10: IOC Reputation Engine dashboard."""

import pandas as pd
import streamlit as st

from app.services.ioc_reputation import lookup_indicator, enrich_iocs
from app.services.threat_intel import analyze_indicator_context


def render_phase10_section(alerts):
    st.title("IOC Reputation Engine")
    st.caption(
        "Local IOC enrichment and reputation investigation "
        "• Simulated training feed • No external API calls"
    )

    st.info(
        "Training environment: SIMULATED_MATCH means a match in the "
        "local demonstration feed, not a confirmed real-world threat."
    )

    st.subheader("Manual IOC investigation")

    indicator_type = st.selectbox(
        "Indicator type",
        ["ip", "domain", "url", "md5", "sha1", "sha256"],
    )

    value = st.text_input(
        "Enter an indicator",
        placeholder="Example: 198.51.100.77",
    )

    if st.button("Investigate IOC", type="primary"):
        if not value.strip():
            st.warning("Enter an indicator before starting the investigation.")
        else:
            result = lookup_indicator(indicator_type, value)

            st.markdown("#### Reputation result")

            if result["status"] == "SIMULATED_MATCH":
                st.warning("Simulated training-feed match")
            elif result["status"] == "NOT_IN_LOCAL_FEED":
                st.info("No match in the local feed — reputation unknown")
            else:
                st.error("Invalid indicator format")

            st.metric("Status", result["status"])
            st.write("**Indicator:**", result["value"])
            st.write("**Normalized value:**", result["normalized_value"])
            st.write("**Confidence:**", result["confidence"])
            st.write("**Source:**", result["source"])
            st.write("**Description:**", result["description"])
            st.write("**Fingerprint:**", result["fingerprint"])

    st.divider()
    st.subheader("Enrich indicators from an existing alert")

    if not alerts:
        st.info("No alerts are currently available.")
        return

    alert_options = {
        f"{item.alert_id} · {item.source}": item
        for item in alerts
    }

    selected_label = st.selectbox(
        "Select an alert",
        list(alert_options.keys()),
        key="phase10_alert_selector",
    )

    selected_alert = alert_options[selected_label]
    analysis = analyze_indicator_context(selected_alert.raw_payload)

    results = enrich_iocs(analysis["iocs"])

    if not results:
        st.info("No supported indicators were extracted from this alert.")
        return

    st.metric("Indicators enriched", len(results))

    matches = sum(
        item["status"] == "SIMULATED_MATCH"
        for item in results
    )
    st.metric("Simulated feed matches", matches)

    table = [
        {
            "Type": item["type"],
            "Indicator": item["normalized_value"] or item["value"],
            "Status": item["status"],
            "Confidence": item["confidence"],
            "Source": item["source"],
        }
        for item in results
    ]

    st.dataframe(
        pd.DataFrame(table),
        use_container_width=True,
        hide_index=True,
    )

    st.caption(
        "Unknown indicators are not classified as benign. "
        "External reputation checks are not enabled in this phase."
    )
