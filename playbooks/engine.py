"""Simulation-only Incident Response Playbook Engine."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .classifier import assess_risk_level, classify_incident
from .models import PlaybookAuditLog, PlaybookDecisionRecord
from .repository import DuplicateDecisionError, PlaybookRepository


class PlaybookEngine:
    """Evaluates incidents, selects playbooks, and records simulated L1 decisions."""

    def __init__(
        self,
        catalog_path: Path | None = None,
        db_url: str = "sqlite:///data/soc.db",
        repository: PlaybookRepository | None = None,
    ) -> None:
        base_dir = Path(__file__).resolve().parent
        self.catalog_path = catalog_path or (base_dir / "playbooks_catalog.json")
        self.catalog = self._load_catalog(self.catalog_path)
        self.repo = repository or PlaybookRepository(db_url=db_url)

    @staticmethod
    def _load_catalog(path: Path) -> list[dict[str, Any]]:
        if not path.exists():
            raise FileNotFoundError(f"Playbook catalog not found: {path}")
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or not isinstance(raw.get("playbooks"), list):
            raise ValueError("Invalid playbooks_catalog.json format.")
        return raw["playbooks"]

    def select_playbook(self, incident: dict[str, Any]) -> dict[str, Any]:
        incident_type = classify_incident(incident, self.catalog)
        matched = next((pb for pb in self.catalog if pb["incident_type"] == incident_type), None)
        if matched is None:
            raise ValueError(f"No playbook configured for incident type '{incident_type}'.")
        severity = incident.get("severity") or matched.get("default_severity", "Medium")
        risk = assess_risk_level(severity=severity, incident_type=incident_type)
        actions = [
            {**dict(act), "execution_mode": "SIMULATION_ONLY", "requires_approval": True}
            for act in matched.get("recommended_actions", [])
        ]
        return {
            "incident_id": str(incident.get("incident_id", "UNKNOWN")),
            "incident_title": str(incident.get("title", "Untitled Incident")),
            "incident_type": incident_type,
            "playbook_id": matched["playbook_id"],
            "playbook_name": matched["name"],
            "mitre_tactic": matched["mitre_tactic"],
            "description": matched["description"],
            "severity": risk["severity"],
            "risk_score": risk["risk_score"],
            "risk_tier": risk["risk_tier"],
            "target_sla_minutes": risk["target_sla_minutes"],
            "recommended_actions": actions,
            "simulation_only": True,
        }

    def approve_playbook(self, incident: dict[str, Any], analyst: str, notes: str = "") -> PlaybookDecisionRecord:
        clean_analyst = str(analyst or "").strip()
        if not clean_analyst:
            raise ValueError("Analyst name is required to approve a playbook.")
        plan = self.select_playbook(incident)
        incident_id = plan["incident_id"]
        if not incident_id or incident_id == "UNKNOWN":
            raise ValueError("Valid incident_id is required.")
        record = self.repo.save_decision(
            incident_id=incident_id,
            incident_title=plan["incident_title"],
            incident_type=plan["incident_type"],
            playbook_id=plan["playbook_id"],
            playbook_name=plan["playbook_name"],
            severity=plan["severity"],
            risk_score=plan["risk_score"],
            decision="APPROVED",
            analyst=clean_analyst,
            analyst_notes=notes.strip(),
            recommended_actions=plan["recommended_actions"],
            simulation_status="SIMULATED_ACTIONS_EXECUTED",
        )
        self.repo.log_audit_event(
            incident_id=incident_id,
            playbook_id=plan["playbook_id"],
            event_type="PLAYBOOK_APPROVED",
            actor=clean_analyst,
            details=f"Approved {plan['playbook_name']} ({plan['playbook_id']}) [Risk {plan['risk_score']}/100]. Notes: {notes.strip() or 'None'}",
        )
        return record

    def reject_playbook(self, incident: dict[str, Any], analyst: str, notes: str = "") -> PlaybookDecisionRecord:
        clean_analyst = str(analyst or "").strip()
        if not clean_analyst:
            raise ValueError("Analyst name is required to reject a playbook.")
        plan = self.select_playbook(incident)
        incident_id = plan["incident_id"]
        if not incident_id or incident_id == "UNKNOWN":
            raise ValueError("Valid incident_id is required.")
        record = self.repo.save_decision(
            incident_id=incident_id,
            incident_title=plan["incident_title"],
            incident_type=plan["incident_type"],
            playbook_id=plan["playbook_id"],
            playbook_name=plan["playbook_name"],
            severity=plan["severity"],
            risk_score=plan["risk_score"],
            decision="REJECTED",
            analyst=clean_analyst,
            analyst_notes=notes.strip(),
            recommended_actions=plan["recommended_actions"],
            simulation_status="NO_ACTION_TAKEN",
        )
        self.repo.log_audit_event(
            incident_id=incident_id,
            playbook_id=plan["playbook_id"],
            event_type="PLAYBOOK_REJECTED",
            actor=clean_analyst,
            details=f"Rejected {plan['playbook_name']} ({plan['playbook_id']}). Notes: {notes.strip() or 'None'}",
        )
        return record

    def get_decision_history(self) -> list[PlaybookDecisionRecord]:
        return self.repo.list_decisions()

    def get_audit_trail(self, incident_id: str | None = None) -> list[PlaybookAuditLog]:
        return self.repo.list_audit_logs(incident_id=incident_id)


__all__ = ["PlaybookEngine", "DuplicateDecisionError"]
