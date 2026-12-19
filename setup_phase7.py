"""One-file installer for Phase 7: SOC Detection Engineering.

Drop this file into the root of SOC-Incident-Response-Automation and run:
    python setup_phase7.py
"""

import json
from pathlib import Path

FILES = {
    "detections/__init__.py": '"""Phase 7 SOC Detection Engineering package."""\n',
    "detections/rules.json": json.dumps(
        [
            {
                "id": "DET-001",
                "name": "Repeated Failed Logins",
                "domain": "brute_force",
                "severity": "High",
                "threshold": 5,
            },
            {
                "id": "DET-002",
                "name": "Suspicious Sender or Link",
                "domain": "phishing",
                "severity": "High",
                "threshold": 1,
            },
            {
                "id": "DET-003",
                "name": "Multi-Port Probe Burst",
                "domain": "port_scan",
                "severity": "Medium",
                "threshold": 10,
            },
            {
                "id": "DET-004",
                "name": "Anomalous Host Event",
                "domain": "windows_events",
                "severity": "High",
                "threshold": 1,
            },
            {
                "id": "DET-005",
                "name": "Privileged Cloud API Change",
                "domain": "cloudtrail",
                "severity": "Critical",
                "threshold": 1,
            },
        ],
        indent=2,
    )
    + "\n",
    "detections/sample_telemetry.json": json.dumps(
        [
            {"domain": "brute_force", "source": "auth_sim"},
            {"domain": "brute_force", "source": "auth_sim"},
            {"domain": "brute_force", "source": "auth_sim"},
            {"domain": "brute_force", "source": "auth_sim"},
            {"domain": "brute_force", "source": "auth_sim"},
            {"domain": "phishing", "source": "mail_sim"},
            {"domain": "windows_events", "source": "host_sim"},
            {"domain": "cloudtrail", "source": "cloud_sim"},
        ],
        indent=2,
    )
    + "\n",
    "detections/mitre_mapper.py": '''CATEGORIES = {
    "brute_force": {"tactic": "Credential Access", "category": "Authentication Abuse"},
    "phishing": {"tactic": "Initial Access", "category": "Social Engineering Indicators"},
    "port_scan": {"tactic": "Discovery", "category": "Network Reconnaissance"},
    "windows_events": {"tactic": "Execution / Defense Evasion", "category": "Host Telemetry Anomalies"},
    "cloudtrail": {"tactic": "Persistence / Impact", "category": "Cloud Control-Plane Activity"},
}


def map_mitre(domain: str) -> dict[str, str]:
    return CATEGORIES.get(domain, {"tactic": "General Monitoring", "category": "Unclassified"})
''',
    "detections/engine.py": '''from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .mitre_mapper import map_mitre

SEVERITY_RANK = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}


def load_rules(rules_path: Path) -> list[dict[str, Any]]:
    data = json.loads(rules_path.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError("rules.json must contain a list")
    return data


def evaluate_telemetry(
    events: list[dict[str, Any]], rules: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    counts: dict[str, int] = {}
    for event in events:
        domain = str(event.get("domain", "unknown"))
        counts[domain] = counts.get(domain, 0) + 1

    alerts: list[dict[str, Any]] = []
    for rule in rules:
        domain = rule["domain"]
        count = counts.get(domain, 0)
        if count >= int(rule.get("threshold", 1)):
            mitre = map_mitre(domain)
            alerts.append(
                {
                    "rule_id": rule["id"],
                    "title": rule["name"],
                    "domain": domain,
                    "severity": rule["severity"],
                    "severity_rank": SEVERITY_RANK.get(rule["severity"], 0),
                    "event_count": count,
                    "mitre_tactic": mitre["tactic"],
                    "mitre_category": mitre["category"],
                    "details": f"{count} synthetic {domain} records (threshold: {rule['threshold']}).",
                }
            )
    alerts.sort(key=lambda x: x["severity_rank"], reverse=True)
    return alerts
''',
    "dashboard_phase7.py": '''import json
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
''',
    "tests/test_phase7_detections.py": '''from pathlib import Path

from detections.engine import evaluate_telemetry, load_rules


def test_phase7_evaluation():
    root = Path(__file__).resolve().parents[1]
    rules = load_rules(root / "detections" / "rules.json")
    events = [{"domain": "brute_force"}] * 5 + [{"domain": "cloudtrail"}]
    alerts = evaluate_telemetry(events, rules)
    assert {a["rule_id"] for a in alerts} == {"DET-001", "DET-005"}
    assert alerts[0]["severity"] == "Critical"
''',
    "PHASE7_SETUP.md": '''# Phase 7: SOC Detection Engineering Setup

1. Install `streamlit` and `pytest`.
2. Import `render_phase7_section` in your existing Streamlit entry file:
   ```python
   from dashboard_phase7 import render_phase7_section
   render_phase7_section()
   ```
3. Run unit tests:
   ```bash
   python -m pytest -v
   ```

Uses offline synthetic telemetry only; no live attacks or automated response actions.
''',
}


def main() -> None:
    root = Path.cwd()
    for rel_path, content in FILES.items():
        target = root / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        print(f"Created: {rel_path}")
    print("\nDone! Now run: python -m pytest -v")


if __name__ == "__main__":
    main()
