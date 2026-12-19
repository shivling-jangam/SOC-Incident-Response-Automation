import json
from pathlib import Path
import streamlit as st

from detections.engine import evaluate_telemetry, load_rules


def render_phase7_section(base_dir: Path | None = None) -> None:
    root = base_dir or Path(__file__).resolve().parent
    st.subheader("Phase 7: SOC Detection Engineering")

    rules = load_rules(root / "detections" / "rules.json")
    sample_file = root / "detections" / "sample_telemetry.json"
    events = json.loads(sample_file.read_text(encoding="utf-8")) if sample_file.exists() else []
    alerts = evaluate_telemetry(events, rules)

    col1, col2 = st.columns(2)
    sev = col1.selectbox("Severity", ["All", "Critical", "High", "Medium", "Low"])
    dom = col2.selectbox("Domain", ["All"] + sorted({r["domain"] for r in rules}))

    filtered = [
        a
        for a in alerts
        if (sev == "All" or a["severity"] == sev) and (dom == "All" or a["domain"] == dom)
    ]

    st.metric("Alerts", len(filtered))
    st.dataframe(filtered, use_container_width=True)
    for alert in filtered:
        with st.expander(f"[{alert['severity']}] {alert['rule_id']} - {alert['title']}"):
            st.write(f"**Tactic:** {alert['mitre_tactic']} | **Category:** {alert['mitre_category']}")
            st.write(alert["details"])
