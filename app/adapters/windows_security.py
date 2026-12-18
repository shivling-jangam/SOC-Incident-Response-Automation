from app.adapters.base import AdapterError, NormalizedAlert, clean_ip, clip, parse_time, require
from app.models.enums import AlertSource

# event id -> (title, field that holds the affected account)
EVENTS = {
    4624: ("Successful logon", "TargetUserName"),
    4625: ("Failed logon", "TargetUserName"),
    4720: ("User account created", "TargetUserName"),
    4740: ("User account locked out", "TargetUserName"),
    4672: ("Special privileges assigned to new logon", "SubjectUserName"),
}


def parse(payload):
    require(payload, "EventID", "TimeCreated", "Computer")
    try:
        event_id = int(payload["EventID"])
    except (TypeError, ValueError):
        raise AdapterError("EventID must be a number") from None
    when = parse_time(payload["TimeCreated"], "TimeCreated")
    warnings = []
    if event_id in EVENTS:
        label, user_field = EVENTS[event_id]
        title = f"Windows {event_id}: {label}"
        user = payload.get(user_field)
    else:
        title, user = f"Windows event {event_id}", payload.get("TargetUserName")
        warnings.append("event ID is not mapped to a known meaning")
    details = [f"{k}={clip(payload[k], 60)}" for k in ("LogonType", "WorkstationName") if payload.get(k)]
    return NormalizedAlert(
        source=AlertSource.WINDOWS_SECURITY, title=clip(title, 200),
        description="; ".join(details) or None, detected_at=when,
        affected_user=clip(user, 128) if user else None, affected_asset=clip(payload["Computer"], 128),
        source_ip=clean_ip(payload.get("IpAddress"), warnings, "IpAddress"), warnings=warnings)
