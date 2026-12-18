import pytest
from sqlalchemy.orm import Session

from app.adapters.base import AdapterError
from app.core import config
from app.core.db import init_db, make_engine
from app.models.models import Alert, AuditLog
from app.services.ingest import fingerprint, ingest_alert
from scripts import generate_synthetic as gen

PAYLOAD = gen.LINUX[0]


@pytest.fixture()
def session():
    engine = make_engine("sqlite://")
    init_db(engine)
    with Session(engine) as s:
        yield s


def test_ingest_saves_raw_alert_and_audit_row(session):
    result = ingest_alert(session, "Linux Authentication", PAYLOAD, actor="analyst1")
    session.commit()
    assert result.created and result.alert.alert_id.startswith("ALT-")
    assert session.query(Alert).one().raw_payload == PAYLOAD
    audit = session.query(AuditLog).one()
    assert audit.actor == "analyst1" and audit.action == "alert_ingested"
    assert audit.entity_id == result.alert.alert_id


def test_duplicate_is_ignored_and_not_audited_twice(session):
    first = ingest_alert(session, "Linux Authentication", PAYLOAD)
    second = ingest_alert(session, "Linux Authentication", dict(PAYLOAD))
    session.commit()
    assert first.created and not second.created
    assert session.query(Alert).count() == 1 and session.query(AuditLog).count() == 1


def test_fingerprint_ignores_key_order_and_changes_with_content():
    reordered = dict(reversed(list(PAYLOAD.items())))
    assert fingerprint("Linux Authentication", PAYLOAD) == fingerprint("Linux Authentication", reordered)
    assert fingerprint("Linux Authentication", PAYLOAD) != fingerprint("Linux Authentication", gen.LINUX[1])
    assert fingerprint("Linux Authentication", PAYLOAD) != fingerprint("Manual", PAYLOAD)


@pytest.mark.parametrize("case", gen.MALFORMED, ids=lambda c: c["error_contains"])
def test_malformed_alert_saves_nothing(session, case):
    with pytest.raises(AdapterError):
        ingest_alert(session, case["source"], case["payload"])
    session.commit()
    assert session.query(Alert).count() == 0 and session.query(AuditLog).count() == 0


def test_all_synthetic_alerts_load(session):
    total = 0
    for source, payloads in gen.FILES.values():
        for payload in payloads:
            assert ingest_alert(session, source, payload).created
            total += 1
    session.commit()
    assert session.query(Alert).count() == total == session.query(AuditLog).count()


def test_oversized_payload_is_rejected(session, monkeypatch):
    monkeypatch.setattr(config, "MAX_UPLOAD_BYTES", 50)
    with pytest.raises(AdapterError, match="too large"):
        ingest_alert(session, "Linux Authentication", PAYLOAD)
