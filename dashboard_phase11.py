"""Phase 11: External Threat Intelligence dashboard."""

from datetime import datetime, timezone

import streamlit as st

from app.services.virustotal import (
    lookup_indicator,
    VirusTotalError,
    VirusTotalConfigurationError,
)

from app.services.urlhaus import (
    lookup_url,
    URLhausError,
    URLhausConfigurationError,
)


def render_virustotal():
    st.subheader("VirusTotal IOC investigation")

    indicator_type = st.selectbox(
        "Indicator type",
        ["ip", "domain", "url", "md5", "sha1", "sha256"],
        format_func=lambda value: value.upper(),
        key="vt_indicator_type",
    )

    indicator = st.text_input(
        "Enter indicator",
        placeholder="Example: 8.8.8.8",
        key="vt_indicator",
    )

    if st.button("Investigate with VirusTotal", type="primary"):
        if not indicator.strip():
            st.warning("Please enter an indicator.")
            return

        try:
            with st.spinner("Investigating with VirusTotal..."):
                result = lookup_indicator(
                    indicator_type,
                    indicator.strip(),
                )

            st.divider()
            st.subheader("VirusTotal investigation result")

            st.write("**Provider:**", result.get("provider", "VirusTotal"))
            st.write("**Indicator:**", result.get("indicator", indicator))
            st.write("**Status:**", result.get("status", "Unknown"))

            if result.get("status") == "NOT_FOUND":
                st.info(
                    "VirusTotal returned no report. "
                    "This does not mean the indicator is safe."
                )
                return

            stats = result.get("analysis_stats") or {}

            st.markdown("#### Detection analysis")

            col1, col2, col3, col4 = st.columns(4)

            col1.metric("Malicious", stats.get("malicious", 0))
            col2.metric("Suspicious", stats.get("suspicious", 0))
            col3.metric("Harmless", stats.get("harmless", 0))
            col4.metric("Undetected", stats.get("undetected", 0))

            st.markdown("#### Reputation")

            reputation = result.get("reputation")

            st.metric(
                "VirusTotal reputation",
                reputation if reputation is not None else "Not available",
            )

            timestamp = result.get("last_analysis_date")

            if timestamp:
                readable_date = datetime.fromtimestamp(
                    timestamp,
                    tz=timezone.utc,
                ).astimezone().strftime(
                    "%d %B %Y, %I:%M:%S %p %Z"
                )
                st.write("**Last analysis:**", readable_date)
            else:
                st.write("**Last analysis:** Not available")

            st.caption("Source: VirusTotal API v3")

            st.warning(
                "Detection counts are vendor analysis results, "
                "not proof of malicious activity."
            )

        except VirusTotalConfigurationError as exc:
            st.error(f"Configuration error: {exc}")

        except VirusTotalError as exc:
            st.error(f"VirusTotal API error: {exc}")

        except ValueError as exc:
            st.error(f"Invalid indicator: {exc}")

        except Exception as exc:
            st.error(
                f"Unexpected error: {type(exc).__name__}: {exc}"
            )


def render_urlhaus():
    st.subheader("URLhaus malware URL investigation")

    st.caption(
        "Investigate suspicious URLs using URLhaus Community API."
    )

    url = st.text_input(
        "Enter suspicious URL",
        placeholder="Example: https://example.com/suspicious-file",
        key="urlhaus_indicator",
    )

    st.caption(
        "URLhaus checks the submitted URL against its database. "
        "This application does not visit or download the submitted URL."
    )

    if st.button("Investigate with URLhaus", type="primary"):
        if not url.strip():
            st.warning("Please enter a URL.")
            return

        try:
            with st.spinner("Checking URLhaus threat intelligence..."):
                result = lookup_url(url.strip())

            st.divider()
            st.subheader("URLhaus investigation result")

            st.write("**Provider:**", result.get("provider", "URLhaus"))
            st.write("**Indicator:**", result.get("indicator", url))
            st.write("**Status:**", result.get("status", "Unknown"))

            if result.get("status") == "NO_RESULTS":
                st.info(
                    "URLhaus returned no matching report. "
                    "This does not mean the URL is safe."
                )
                st.caption("Source: URLhaus Community API v1")
                return

            st.markdown("#### Threat intelligence details")

            col1, col2 = st.columns(2)

            col1.metric(
                "URLhaus ID",
                result.get("urlhaus_id") or "Not available",
            )

            col2.metric(
                "URL status",
                result.get("url_status") or "Unknown",
            )

            st.write("**Threat:**", result.get("threat") or "Not available")
            st.write("**Host:**", result.get("host") or "Not available")
            st.write(
                "**Date added:**",
                result.get("date_added") or "Not available",
            )
            st.write(
                "**Last online:**",
                result.get("last_online") or "Not available",
            )

            reference = result.get("urlhaus_reference")

            if reference and reference.startswith("https://urlhaus.abuse.ch/"):
                st.markdown(f"[View URLhaus reference]({reference})")

            tags = result.get("tags") or []

            st.markdown("#### Threat tags")

            if tags:
                st.write(", ".join(str(tag) for tag in tags))
            else:
                st.write("No tags reported.")

            st.markdown("#### Blacklist information")

            blacklists = result.get("blacklists") or {}

            if blacklists:
                st.json(blacklists)
            else:
                st.write("No blacklist information available.")

            payloads = result.get("payloads") or []

            st.markdown("#### Associated payload information")

            if payloads:
                st.json(payloads)
            else:
                st.write("No associated payload information reported.")

            st.caption("Source: URLhaus Community API v1")

            st.warning(
                "A URLhaus match is threat-intelligence evidence. "
                "Verify the context before making an incident decision. "
                "Never visit or download suspicious URLs."
            )

        except URLhausConfigurationError as exc:
            st.error(f"Configuration error: {exc}")

        except URLhausError as exc:
            st.error(f"URLhaus API error: {exc}")

        except ValueError as exc:
            st.error(f"Invalid URL: {exc}")

        except Exception as exc:
            st.error(
                f"Unexpected error: {type(exc).__name__}: {exc}"
            )


def render_phase11_section():
    st.title("External Threat Intelligence")

    st.caption(
        "Live IOC investigation • VirusTotal API v3 • URLhaus Community API"
    )

    st.info(
        "API lookups happen only when you click an investigation button. "
        "Never enter private, confidential, or sensitive indicators."
    )

    virustotal_tab, urlhaus_tab = st.tabs(
        ["VirusTotal", "URLhaus"]
    )

    with virustotal_tab:
        render_virustotal()

    with urlhaus_tab:
        render_urlhaus()
