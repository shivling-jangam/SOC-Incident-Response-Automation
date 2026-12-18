import re

from app.adapters.base import NormalizedAlert, clean_ip, clip, parse_time, require
from app.models.enums import AlertSource

FAILED = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+) port \d+")
ACCEPTED = re.compile(r"Accepted (?:password|publickey) for (\S+) from (\S+) port \d+")
INVALID = re.compile(r"Invalid user (\S+) from (\S+)")
SUDO = re.compile(r"sudo:\s+(\S+) : .*COMMAND=")


def parse(payload):
    require(payload, "timestamp", "host", "message")
    when = parse_time(payload["timestamp"], "timestamp")
    msg = str(payload["message"])
    warnings, user, ip = [], None, None
    if m := FAILED.search(msg):
        title, user, ip = f"Failed SSH login for {clip(m.group(1), 40)}", m.group(1), m.group(2)
    elif m := ACCEPTED.search(msg):
        title, user, ip = f"Successful SSH login for {clip(m.group(1), 40)}", m.group(1), m.group(2)
    elif m := INVALID.search(msg):
        title, user, ip = f"SSH attempt with invalid user {clip(m.group(1), 40)}", m.group(1), m.group(2)
    elif m := SUDO.search(msg):
        title, user = f"sudo command run by {clip(m.group(1), 40)}", m.group(1)
    else:
        title = "Linux authentication event"
        warnings.append("message did not match a known pattern")
    return NormalizedAlert(
        source=AlertSource.LINUX_AUTH, title=clip(title, 200), description=clip(msg, 500),
        detected_at=when, affected_user=clip(user, 128) if user else None,
        affected_asset=clip(payload["host"], 128), source_ip=clean_ip(ip, warnings, "source IP"),
        warnings=warnings)
