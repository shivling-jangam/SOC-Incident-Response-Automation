"""Streamlit UI module for Phase 8: Incident Response Playbooks."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

from playbooks.engine import DuplicateDecisionError, PlaybookEngine


def load_sample_incidents(base_dir: Path) -> list[dict[str, Any]]:
    sample_path = base_dir / "playbooks" / "sample_incidents.json"
    return json.loads(sample_path.read_text(encoding="utf-8")) if sample_path.exists() else []


def render_phase8_playbooks(base_dir: Path | None = None, db_url: str = "sqlite:///data/soc.db") -> None:
    root = base_dir or Path(__file__).resolve().parent
    engine = PlaybookEngine(catalog_path=root / "playbooks" / "playbooks_catalog.json", db_url=db_url)
    st.header("Incident Response Playbooks")
    st.info("Simulation-Only Mode: All containment actions are educational simulations requiring analyst approval.")

    incidents = load_sample_incidents(root)
    if not incidents:
        st.warning("No sample incidents found in playbooks/sample_incidents.json.")
        return

    options = {f"{inc['incident_id']} — {inc['title']} ({inc['severity']})": inc for inc in incidents}
    selected_incident = options[st.selectbox("Select Active Incident", list(options.keys()))]
    plan = engine.select_playbook(selected_incident)

    c1, c2, c3 = st.columns(3)
    c1.metric("Matched Playbook", plan["playbook_id"])
    c2.metric("Severity / Risk Score", f"{plan['severity']} ({plan['risk_score']}/100)")
    c3.metric("Target L1 SLA", f"{plan['target_sla_minutes']} mins")

    st.subheader(f"Recommended Response Actions — {plan['playbook_name']}")
    for idx, act in enumerate(plan["recommended_actions"], start=1):
        st.markdown(f"**{idx}. {act['title']}** (`{act['action_id']}` | Risk: **{act['risk_level']}**)")
        st.caption(act["explanation"])

    existing = engine.repo.get_decision(selected_incident["incident_id"])
    if existing:
        st.warning(f"Decision already recorded for {existing.incident_id}: {existing.decision} by {existing.analyst}.")
    else:
        analyst = st.text_input("SOC Analyst Name", value="SOC_Analyst_L1")
        notes = st.text_area("Analyst Justification / Triage Notes")
        b1, b2 = st.columns(2)
        if b1.button("Approve & Simulate Playbook", type="primary", use_container_width=True):
            try:
                rec = engine.approve_playbook(selected_incident, analyst=analyst, notes=notes)
                st.success(f"Approved {rec.playbook_id} for {rec.incident_id} ({rec.simulation_status}).")
            except (ValueError, DuplicateDecisionError) as err:
                st.error(str(err))
        if b2.button("Reject Playbook", use_container_width=True):
            try:
                rec = engine.reject_playbook(selected_incident, analyst=analyst, notes=notes)
                st.success(f"Rejected {rec.playbook_id} for {rec.incident_id} ({rec.simulation_status}).")
            except (ValueError, DuplicateDecisionError) as err:
                st.error(str(err))

    decisions = engine.get_decision_history()
    if decisions:
        st.subheader("Response Decision History")
        st.dataframe(pd.DataFrame([vars(d) for d in decisions]), use_container_width=True)

    logs = engine.get_audit_trail()
    if logs:
        st.subheader("Playbook Audit Log")
        st.dataframe(pd.DataFrame([vars(l) for l in logs]), use_container_width=True)
