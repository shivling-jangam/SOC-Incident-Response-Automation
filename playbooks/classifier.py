"""Automated incident classification and risk-level assessment."""

from __future__ import annotations

from typing import Any

SEVERITY_SCORES = {"Low": 25, "Medium": 50, "High": 75, "Critical": 95}
TYPE_MODIFIERS = {"malware": 10, "brute_force": 5, "phishing": 5, "suspicious_login": 0}
SUPPORTED_INCIDENT_TYPES = {"brute_force", "phishing", "malware", "suspicious_login"}


def classify_incident(incident: dict[str, Any], catalog: list[dict[str, Any]]) -> str:
    if not isinstance(incident, dict) or not incident:
        raise ValueError("Incident payload must be a non-empty dictionary.")
    explicit = str(incident.get("incident_type", "")).strip().lower()
    if explicit in SUPPORTED_INCIDENT_TYPES:
        return explicit
    title = str(incident.get("title", "")).strip()
    description = str(incident.get("description", "")).strip()
    if not title and not description:
        raise ValueError("Incident must include at least a title, description, or valid incident_type.")
    corpus = f"{title} {description}".lower()
    best_type = "suspicious_login"
    best_hits = 0
    for pb in catalog:
        hits = sum(1 for kw in pb.get("keywords", []) if kw.lower() in corpus)
        if hits > best_hits:
            best_hits = hits
            best_type = pb["incident_type"]
    return best_type


def assess_risk_level(severity: str, incident_type: str) -> dict[str, Any]:
    normalized_sev = str(severity or "Medium").strip().capitalize()
    if normalized_sev not in SEVERITY_SCORES:
        normalized_sev = "Medium"
    score = min(100, SEVERITY_SCORES[normalized_sev] + TYPE_MODIFIERS.get(incident_type, 0))
    if score >= 85:
        tier, sla = "Critical Risk — Immediate L1 Containment Recommended", 15
    elif score >= 70:
        tier, sla = "High Risk — Priority L1 Review & Containment", 30
    elif score >= 45:
        tier, sla = "Medium Risk — Standard L1 Verification & Containment", 60
    else:
        tier, sla = "Low Risk — Monitor & Document", 240
    return {"severity": normalized_sev, "risk_score": score, "risk_tier": tier, "target_sla_minutes": sla}
