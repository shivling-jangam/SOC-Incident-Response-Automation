"""Comprehensive pytest suite for Phase 8: Automated Incident Response Playbooks."""

from __future__ import annotations

from pathlib import Path
import pytest

from playbooks.classifier import assess_risk_level, classify_incident
from playbooks.engine import DuplicateDecisionError, PlaybookEngine


@pytest.fixture()
def engine(tmp_path: Path) -> PlaybookEngine:
    return PlaybookEngine(db_url=f"sqlite:///{tmp_path / 'test_phase8.db'}")


def test_incident_classification_for_all_four_categories(engine: PlaybookEngine) -> None:
    assert classify_incident({"title": "SSH Brute force failed login burst"}, engine.catalog) == "brute_force"
    assert classify_incident({"title": "Spoofed phishing email with malicious link"}, engine.catalog) == "phishing"
    assert classify_incident({"title": "Ransomware malware payload detected"}, engine.catalog) == "malware"
    assert classify_incident({"title": "Impossible travel suspicious login"}, engine.catalog) == "suspicious_login"


def test_playbook_selection_and_recommended_actions(engine: PlaybookEngine) -> None:
    plan = engine.select_playbook({"incident_id": "INC-101", "title": "Malware Trojan Payload Execution", "severity": "Critical"})
    assert plan["playbook_id"] == "PB-MW-003"
    assert plan["simulation_only"] is True
    assert len(plan["recommended_actions"]) >= 3


def test_risk_assessment_scales_with_severity() -> None:
    low = assess_risk_level("Low", "suspicious_login")
    crit = assess_risk_level("Critical", "malware")
    assert low["risk_score"] < crit["risk_score"]


def test_approval_workflow_and_audit_trail(engine: PlaybookEngine) -> None:
    inc = {"incident_id": "INC-202", "title": "Brute force SSH attack", "severity": "High"}
    rec = engine.approve_playbook(inc, analyst="alice_l1", notes="Verified 50 failed attempts")
    assert rec.decision == "APPROVED"
    assert engine.get_audit_trail(incident_id="INC-202")[0].event_type == "PLAYBOOK_APPROVED"


def test_rejection_workflow_and_audit_trail(engine: PlaybookEngine) -> None:
    inc = {"incident_id": "INC-303", "title": "Suspicious login from VPN", "severity": "Medium"}
    rec = engine.reject_playbook(inc, analyst="bob_l1", notes="Authorized travel")
    assert rec.decision == "REJECTED"
    assert engine.get_audit_trail(incident_id="INC-303")[0].event_type == "PLAYBOOK_REJECTED"


def test_duplicate_decision_blocked(engine: PlaybookEngine) -> None:
    inc = {"incident_id": "INC-404", "title": "Phishing credential harvest email", "severity": "High"}
    engine.approve_playbook(inc, analyst="alice_l1")
    with pytest.raises(DuplicateDecisionError):
        engine.reject_playbook(inc, analyst="bob_l1")


def test_invalid_input_handling(engine: PlaybookEngine) -> None:
    with pytest.raises(ValueError):
        engine.select_playbook({})
    with pytest.raises(ValueError):
        engine.approve_playbook({"incident_id": "INC-505", "title": "Phishing lure"}, analyst="   ")


def test_database_persistence_across_engine_instances(tmp_path: Path) -> None:
    db_url = f"sqlite:///{tmp_path / 'persistent.db'}"
    PlaybookEngine(db_url=db_url).approve_playbook(
        {"incident_id": "INC-606", "title": "Malware hash alert", "severity": "Critical"},
        analyst="charlie_l1",
        notes="Persisted check",
    )
    history = PlaybookEngine(db_url=db_url).get_decision_history()
    assert len(history) == 1 and history[0].incident_id == "INC-606"
