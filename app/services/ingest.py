import hashlib
import json
from dataclasses import dataclass

from app.adapters.base import AdapterError, NormalizedAlert
from app.adapters.registry import normalize
from app.core import config
from app.models.enums import AlertSource
from app.models.models import Alert
from app.services.audit import record_audit


@dataclass
class IngestResult:
    alert: Alert
    normalized: NormalizedAlert
    created: bool


def fingerprint(source, payload):
    """Same source + same content always gives the same alert id, so duplicates are caught."""
    canonical = json.dumps({"s": AlertSource(source).value, "p": payload}, sort_keys=True, default=str)
    return "ALT-" + hashlib.sha256(canonical.encode()).hexdigest()[:12].upper()


def ingest_alert(session, source, payload, actor="system"):
    """Validate first, then save the raw alert. The caller commits."""
    source = AlertSource(source)
    if len(json.dumps(payload, default=str)) > config.MAX_UPLOAD_BYTES:
        raise AdapterError("alert payload is too large")
    normalized = normalize(source, payload)  # raises AdapterError before anything is saved
    alert_id = fingerprint(source, payload)
    existing = session.query(Alert).filter_by(alert_id=alert_id).one_or_none()
    if existing:
        return IngestResult(existing, normalized, False)
    alert = Alert(alert_id=alert_id, source=source, raw_payload=payload)
    session.add(alert)
    session.flush()
    record_audit(session, actor, "alert_ingested", "alert", alert_id, {"source": source.value})
    return IngestResult(alert, normalized, True)
