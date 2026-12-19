"""Phase 9: SOC alert correlation and threat hunting engine."""

from collections import defaultdict
from datetime import datetime, timezone
import re


FAILURE_PATTERN = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})",
    re.IGNORECASE,
)

SUCCESS_PATTERN = re.compile(
    r"Accepted \S+ for (?P<user>\S+) "
    r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})",
    re.IGNORECASE,
)


def parse_time(value):
    """Convert supported timestamp formats into UTC."""
    if not value:
        return None

    try:
        parsed = datetime.fromisoformat(
            str(value).replace("Z", "+00:00")
        )
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (ValueError, TypeError):
        return None


def normalize_alert(alert, index=0):
    """Extract common identity, host, IP and timestamp fields."""
    if not isinstance(alert, dict):
        return None

    raw = alert.get("raw_payload", alert)
    if isinstance(raw, str):
        import json
        try:
            raw = json.loads(raw)
        except (ValueError, TypeError):
            raw = {"message": raw}

    if not isinstance(raw, dict):
        return None

    timestamp = (
        raw.get("timestamp")
        or raw.get("TimeCreated")
        or raw.get("eventTime")
        or raw.get("detected_at")
        or raw.get("received")
        or alert.get("received_at")
    )

    message = str(raw.get("message", ""))
    user = (
        raw.get("TargetUserName")
        or raw.get("user")
        or raw.get("username")
        or raw.get("affected_user")
    )
    source_ip = (
        raw.get("IpAddress")
        or raw.get("sourceIPAddress")
        or raw.get("src_ip")
        or raw.get("sending_ip")
        or raw.get("source_ip")
    )
    host = (
        raw.get("Computer")
        or raw.get("host")
        or raw.get("hostname")
        or raw.get("affected_asset")
    )

    event_type = str(
        raw.get("event_type")
        or raw.get("EventID")
        or raw.get("eventName")
        or raw.get("signature")
        or alert.get("title")
        or alert.get("source")
        or "unknown"
    )

    if message:
        failed = FAILURE_PATTERN.search(message)
        successful = SUCCESS_PATTERN.search(message)

        if failed:
            user = failed.group("user")
            source_ip = failed.group("ip")
            event_type = "authentication_failure"
        elif successful:
            user = successful.group("user")
            source_ip = successful.group("ip")
            event_type = "authentication_success"

    if str(raw.get("EventID", "")) == "4625":
        event_type = "authentication_failure"
    elif str(raw.get("EventID", "")) == "4624":
        event_type = "authentication_success"

    if not source_ip and raw.get("source_ip"):
        source_ip = raw["source_ip"]

    parsed_time = parse_time(timestamp)
    if parsed_time is None:
        return None

    return {
        "id": str(alert.get("alert_id", f"event-{index + 1}")),
        "timestamp": parsed_time,
        "event_type": event_type,
        "user": str(user) if user else None,
        "source_ip": str(source_ip) if source_ip else None,
        "host": str(host) if host else None,
        "description": message or str(
            raw.get("description")
            or raw.get("title")
            or event_type
        ),
    }


def correlate_alerts(alerts, window_minutes=10):
    """
    Find related authentication events.

    Rules:
    - Multiple failed logins from one IP within the time window.
    - Failed login followed by successful login for the same user and IP.
    """
    events = []

    for index, alert in enumerate(alerts):
        normalized = normalize_alert(alert, index)
        if normalized:
            events.append(normalized)

    events.sort(key=lambda item: item["timestamp"])

    groups = defaultdict(list)
    for event in events:
        if event["source_ip"]:
            groups[event["source_ip"]].append(event)

    incidents = []
    window_seconds = window_minutes * 60

    for source_ip, ip_events in groups.items():
        for current in ip_events:
            related = [
                item for item in ip_events
                if 0 <= (
                    item["timestamp"] - current["timestamp"]
                ).total_seconds() <= window_seconds
            ]

            failures = [
                item for item in related
                if item["event_type"] == "authentication_failure"
            ]
            successes = [
                item for item in related
                if item["event_type"] == "authentication_success"
            ]

            if len(failures) >= 3:
                ids = {item["id"] for item in failures}
                if not any(
                    incident["rule"] == "Repeated Failed Logins"
                    and incident["source_ip"] == source_ip
                    for incident in incidents
                ):
                    incidents.append({
                        "rule": "Repeated Failed Logins",
                        "source_ip": source_ip,
                        "user": current["user"],
                        "risk_score": min(95, 50 + len(failures) * 10),
                        "severity": "High",
                        "evidence": f"{len(failures)} failed logins from {source_ip}",
                        "events": sorted(
                            [item for item in failures if item["id"] in ids],
                            key=lambda item: item["timestamp"],
                        ),
                    })

            for failure in failures:
                matching_successes = [
                    success for success in successes
                    if failure["user"]
                    and success["user"] == failure["user"]
                    and success["timestamp"] > failure["timestamp"]
                ]

                if matching_successes:
                    success = matching_successes[0]
                    if not any(
                        incident["rule"] == "Failed Login Followed by Success"
                        and incident["source_ip"] == source_ip
                        and incident["user"] == failure["user"]
                        for incident in incidents
                    ):
                        incidents.append({
                            "rule": "Failed Login Followed by Success",
                            "source_ip": source_ip,
                            "user": failure["user"],
                            "risk_score": 85,
                            "severity": "High",
                            "evidence": (
                                f"Failed login followed by successful login "
                                f"for {failure['user']} from {source_ip}"
                            ),
                            "events": [failure, success],
                        })

    for incident in incidents:
        incident["timeline"] = sorted(
            incident["events"],
            key=lambda item: item["timestamp"],
        )

    return sorted(
        incidents,
        key=lambda item: item["risk_score"],
        reverse=True,
    )
