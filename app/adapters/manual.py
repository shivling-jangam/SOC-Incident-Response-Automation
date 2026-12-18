from app.adapters.base import NormalizedAlert, clean_ip, clip, parse_time, require
from app.models.enums import AlertSource


def parse(payload):
    require(payload, "title", "detected_at")
    when = parse_time(payload["detected_at"], "detected_at")
    warnings = []

    def opt(key, limit):
        return clip(payload[key], limit) if payload.get(key) else None

    return NormalizedAlert(
        source=AlertSource.MANUAL, title=clip(payload["title"], 200), description=opt("description", 2000),
        detected_at=when, affected_user=opt("affected_user", 128), affected_asset=opt("affected_asset", 128),
        source_ip=clean_ip(payload.get("source_ip"), warnings, "source_ip"),
        destination_ip=clean_ip(payload.get("destination_ip"), warnings, "destination_ip"),
        warnings=warnings)
