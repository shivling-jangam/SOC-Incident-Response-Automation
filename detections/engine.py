from __future__ import annotations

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
