from app.adapters.base import NormalizedAlert, clean_ip, clip, parse_time, require
from app.models.enums import AlertSource


def parse(payload):
    require(payload, "timestamp", "src_ip", "dst_ip", "signature")
    when = parse_time(payload["timestamp"], "timestamp")
    warnings = []
    parts = [f"{k}={clip(payload[k], 20)}" for k in ("proto", "dst_port") if payload.get(k)]
    return NormalizedAlert(
        source=AlertSource.NETWORK, title=clip(payload["signature"], 200),
        description="; ".join(parts) or None, detected_at=when,
        source_ip=clean_ip(payload["src_ip"], warnings, "src_ip"),
        destination_ip=clean_ip(payload["dst_ip"], warnings, "dst_ip"), warnings=warnings)
