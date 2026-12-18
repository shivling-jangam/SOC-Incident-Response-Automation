"""Shared pieces for the alert adapters. An adapter turns one raw alert into a NormalizedAlert.

Rule: a field the alert does not contain stays None. Nothing is guessed or invented.
"""
import ipaddress
import re
from datetime import UTC, datetime

from pydantic import AwareDatetime, BaseModel, Field

from app.models.enums import AlertSource


class AdapterError(ValueError):
    """The raw alert is unusable (missing required field, bad timestamp, wrong shape)."""


class NormalizedAlert(BaseModel):
    source: AlertSource
    title: str
    description: str | None = None
    detected_at: AwareDatetime
    affected_user: str | None = None
    affected_asset: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    indicators: list[str] = Field(default_factory=list)  # defanged, never clickable
    warnings: list[str] = Field(default_factory=list)


def clip(value, limit):
    """Turn a value into text, drop control characters and cap the length."""
    text = re.sub(r"[\x00-\x1f\x7f]", " ", str(value)).strip()
    return text if len(text) <= limit else text[: limit - 3] + "..."


def require(payload, *keys):
    missing = [k for k in keys if payload.get(k) in (None, "")]
    if missing:
        raise AdapterError("missing required field(s): " + ", ".join(missing))


def parse_time(value, field):
    if not isinstance(value, str):
        raise AdapterError(f"{field}: timestamp must be an ISO 8601 string")
    try:
        parsed = datetime.fromisoformat(value.strip())
    except ValueError:
        raise AdapterError(f"{field}: not a valid ISO 8601 timestamp") from None
    if parsed.tzinfo is None:
        raise AdapterError(f"{field}: timestamp has no timezone (use Z or an offset)")
    return parsed.astimezone(UTC)


def clean_ip(value, warnings, label):
    """Return a valid IP string or None. A bad value becomes a warning, never a guess."""
    if value in (None, "", "-"):
        return None
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        warnings.append(f"{label} is not a valid IP address and was left empty")
        return None


def defang(value):
    return re.sub(r"^http", "hxxp", str(value), flags=re.IGNORECASE).replace(".", "[.]")
