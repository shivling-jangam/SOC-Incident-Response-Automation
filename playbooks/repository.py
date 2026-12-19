"""SQLite persistence layer for Phase 8 playbook decisions and audit logs."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class DuplicateDecisionError(ValueError):
    """Raised when an analyst attempts to record a second decision for the same incident."""


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class PlaybookDecisionRecord:
    id: int
    incident_id: str
    incident_title: str
    incident_type: str
    playbook_id: str
    playbook_name: str
    severity: str
    risk_score: int
    decision: str
    analyst: str
    analyst_notes: str
    recommended_actions_json: str
    simulation_status: str
    decided_at: datetime


@dataclass
class PlaybookAuditLog:
    id: int
    incident_id: str
    playbook_id: str | None
    event_type: str
    actor: str
    details: str
    created_at: datetime


class PlaybookRepository:
    """Database repository supporting SQLite file URLs (`sqlite:///...`) or `:memory:`."""

    def __init__(self, db_url: str = "sqlite:///data/soc.db") -> None:
        if db_url == "sqlite:///:memory:":
            self.db_target = ":memory:"
            self._shared_conn: sqlite3.Connection | None = sqlite3.connect(":memory:", check_same_thread=False)
        elif db_url.startswith("sqlite:///"):
            rel_path = db_url.replace("sqlite:///", "", 1)
            db_path = Path(rel_path)
            if db_path.parent and str(db_path.parent) != ".":
                db_path.parent.mkdir(parents=True, exist_ok=True)
            self.db_target = str(db_path)
            self._shared_conn = None
        else:
            raise ValueError(f"Unsupported db_url for PlaybookRepository: {db_url}")
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = self._shared_conn or sqlite3.connect(self.db_target, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _close(self, conn: sqlite3.Connection) -> None:
        if self._shared_conn is None:
            conn.close()

    def _init_schema(self) -> None:
        conn = self._connect()
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS phase8_playbook_decisions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL UNIQUE,
                    incident_title TEXT NOT NULL,
                    incident_type TEXT NOT NULL,
                    playbook_id TEXT NOT NULL,
                    playbook_name TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    decision TEXT NOT NULL,
                    analyst TEXT NOT NULL,
                    analyst_notes TEXT,
                    recommended_actions_json TEXT NOT NULL,
                    simulation_status TEXT NOT NULL,
                    decided_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS phase8_playbook_audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL,
                    playbook_id TEXT,
                    event_type TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    details TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
            conn.commit()
        finally:
            self._close(conn)

    @staticmethod
    def _row_to_decision(row: sqlite3.Row) -> PlaybookDecisionRecord:
        return PlaybookDecisionRecord(
            id=int(row["id"]),
            incident_id=str(row["incident_id"]),
            incident_title=str(row["incident_title"]),
            incident_type=str(row["incident_type"]),
            playbook_id=str(row["playbook_id"]),
            playbook_name=str(row["playbook_name"]),
            severity=str(row["severity"]),
            risk_score=int(row["risk_score"]),
            decision=str(row["decision"]),
            analyst=str(row["analyst"]),
            analyst_notes=str(row["analyst_notes"] or ""),
            recommended_actions_json=str(row["recommended_actions_json"]),
            simulation_status=str(row["simulation_status"]),
            decided_at=datetime.fromisoformat(str(row["decided_at"])),
        )

    @staticmethod
    def _row_to_audit(row: sqlite3.Row) -> PlaybookAuditLog:
        return PlaybookAuditLog(
            id=int(row["id"]),
            incident_id=str(row["incident_id"]),
            playbook_id=row["playbook_id"],
            event_type=str(row["event_type"]),
            actor=str(row["actor"]),
            details=str(row["details"]),
            created_at=datetime.fromisoformat(str(row["created_at"])),
        )

    def get_decision(self, incident_id: str) -> PlaybookDecisionRecord | None:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM phase8_playbook_decisions WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
            return self._row_to_decision(row) if row else None
        finally:
            self._close(conn)

    def list_decisions(self) -> list[PlaybookDecisionRecord]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT * FROM phase8_playbook_decisions ORDER BY decided_at DESC, id DESC"
            ).fetchall()
            return [self._row_to_decision(r) for r in rows]
        finally:
            self._close(conn)

    def list_audit_logs(self, incident_id: str | None = None) -> list[PlaybookAuditLog]:
        conn = self._connect()
        try:
            if incident_id:
                rows = conn.execute(
                    "SELECT * FROM phase8_playbook_audit_logs WHERE incident_id = ? ORDER BY created_at DESC, id DESC",
                    (incident_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM phase8_playbook_audit_logs ORDER BY created_at DESC, id DESC"
                ).fetchall()
            return [self._row_to_audit(r) for r in rows]
        finally:
            self._close(conn)

    def log_audit_event(
        self,
        incident_id: str,
        event_type: str,
        actor: str,
        details: str,
        playbook_id: str | None = None,
    ) -> PlaybookAuditLog:
        now_iso = utcnow().isoformat()
        conn = self._connect()
        try:
            cur = conn.execute(
                """
                INSERT INTO phase8_playbook_audit_logs
                    (incident_id, playbook_id, event_type, actor, details, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (incident_id, playbook_id, event_type, actor, details, now_iso),
            )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM phase8_playbook_audit_logs WHERE id = ?",
                (cur.lastrowid,),
            ).fetchone()
            return self._row_to_audit(row)
        finally:
            self._close(conn)

    def save_decision(
        self,
        incident_id: str,
        incident_title: str,
        incident_type: str,
        playbook_id: str,
        playbook_name: str,
        severity: str,
        risk_score: int,
        decision: str,
        analyst: str,
        analyst_notes: str,
        recommended_actions: list[dict[str, Any]],
        simulation_status: str,
    ) -> PlaybookDecisionRecord:
        if self.get_decision(incident_id) is not None:
            raise DuplicateDecisionError(f"Decision already recorded for incident '{incident_id}'.")
        now_iso = utcnow().isoformat()
        conn = self._connect()
        try:
            cur = conn.execute(
                """
                INSERT INTO phase8_playbook_decisions (
                    incident_id, incident_title, incident_type, playbook_id, playbook_name,
                    severity, risk_score, decision, analyst, analyst_notes,
                    recommended_actions_json, simulation_status, decided_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    incident_id,
                    incident_title,
                    incident_type,
                    playbook_id,
                    playbook_name,
                    severity,
                    risk_score,
                    decision,
                    analyst,
                    analyst_notes,
                    json.dumps(recommended_actions),
                    simulation_status,
                    now_iso,
                ),
            )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM phase8_playbook_decisions WHERE id = ?",
                (cur.lastrowid,),
            ).fetchone()
            return self._row_to_decision(row)
        except sqlite3.IntegrityError as exc:
            conn.rollback()
            raise DuplicateDecisionError(f"Decision already recorded for incident '{incident_id}'.") from exc
        finally:
            self._close(conn)
