from app.models.models import AuditLog


def record_audit(session, actor, action, entity_type, entity_id=None, details=None):
    """Append one row to the audit log. The caller commits."""
    entry = AuditLog(actor=actor, action=action, entity_type=entity_type,
                     entity_id=None if entity_id is None else str(entity_id), details=details)
    session.add(entry)
    session.flush()
    return entry
