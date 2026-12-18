from app.adapters.base import NormalizedAlert, clean_ip, clip, parse_time, require
from app.models.enums import AlertSource


def parse(payload):
    require(payload, "eventTime", "eventName", "eventSource")
    when = parse_time(payload["eventTime"], "eventTime")
    warnings = []
    who = payload.get("userIdentity") or {}
    identity = who.get("arn") or who.get("userName") or who.get("principalId")
    ip_text = payload.get("sourceIPAddress")
    ip = clean_ip(ip_text, [], "sourceIPAddress")
    if ip_text and ip is None:
        warnings.append("sourceIPAddress is not an IP address (for example an AWS service name)")
    parts = [f"{payload['eventName']} on {payload['eventSource']}"]
    if payload.get("awsRegion"):
        parts.append(f"region {payload['awsRegion']}")
    if payload.get("errorCode"):
        parts.append(f"error {payload['errorCode']}")
    return NormalizedAlert(
        source=AlertSource.AWS_CLOUDTRAIL, title=clip(f"CloudTrail: {payload['eventName']}", 200),
        description=clip("; ".join(parts), 500), detected_at=when,
        affected_user=clip(identity, 128) if identity else None,
        affected_asset=clip(payload["eventSource"], 128), source_ip=ip, warnings=warnings)
