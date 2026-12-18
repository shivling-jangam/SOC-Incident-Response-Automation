from datetime import UTC, datetime, timedelta, timezone

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError, StatementError

from app.core.db import init_db, make_engine, make_session_factory
from app.models.enums import AlertSource, Classification, Severity, Status
from app.models.models import Alert, AuditLog, Evidence, Incident
from app.services.audit import record_audit

NOW = datetime(2026, 1, 5, 10, 0, tzinfo=UTC)


@pytest.fixture()
def session():
    engine = make_engine("sqlite://")
    init_db(engine)
    with make_session_factory(engine)() as s:
        yield s


def make_incident(**kw):
    base = {"incident_id": "INC-000001", "alert_source": "Manual", "title": "t", "detected_at": NOW}
    base.update(kw)
    base["alert_source"] = AlertSource(base["alert_source"])
    return Incident(**base)


def test_unknown_fields_stay_null_and_defaults_apply(session):
    session.add(make_incident())
    session.commit()
    inc = session.query(Incident).one()
    assert inc.severity is None and inc.confidence is None
    assert inc.source_ip is None and inc.affected_user is None
    assert inc.status == Status.NEW and inc.classification == Classification.UNDETERMINED


def test_times_come_back_as_utc_and_naive_is_rejected(session):
    local = datetime(2026, 1, 5, 15, 30, tzinfo=timezone(timedelta(hours=5, minutes=30)))
    session.add(make_incident(detected_at=local))
    session.commit()
    got = session.query(Incident).one().detected_at
    assert got == datetime(2026, 1, 5, 10, 0, tzinfo=UTC) and got.utcoffset() == timedelta(0)
    session.add(make_incident(incident_id="INC-000002", detected_at=datetime(2026, 1, 5, 10, 0)))
    with pytest.raises(StatementError, match="naive datetime rejected"):
        session.commit()


def test_database_rejects_invalid_severity(session):
    session.add(make_incident())
    session.commit()
    with pytest.raises(IntegrityError):
        session.execute(text("UPDATE incidents SET severity='Catastrophic'"))


def test_foreign_keys_and_unique_incident_id(session):
    session.add(Evidence(incident_id=999, evidence_type="log", description="x"))
    with pytest.raises(IntegrityError):
        session.commit()
    session.rollback()
    session.add_all([make_incident(), make_incident()])
    with pytest.raises(IntegrityError):
        session.commit()


def test_alert_links_to_incident(session):
    alert = Alert(alert_id="A-1", source="Manual", raw_payload={"k": "v"})
    session.add(alert)
    session.flush()
    session.add(make_incident(alert_id=alert.id, severity=Severity.HIGH))
    session.commit()
    assert session.query(Incident).one().severity == Severity.HIGH


def test_audit_log_is_append_only(session):
    record_audit(session, "analyst1", "incident_created", "incident", "INC-000001", {"a": 1})
    session.commit()
    assert session.query(AuditLog).count() == 1
    with pytest.raises(IntegrityError, match="append-only"):
        session.execute(text("UPDATE audit_log SET actor='attacker'"))
    session.rollback()
    with pytest.raises(IntegrityError, match="append-only"):
        session.execute(text("DELETE FROM audit_log"))
    session.rollback()
    assert session.query(AuditLog).one().actor == "analyst1"


def test_init_db_can_run_twice():
    engine = make_engine("sqlite://")
    init_db(engine)
    init_db(engine)
