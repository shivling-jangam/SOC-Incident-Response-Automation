"""Local IOC reputation enrichment for SOC training.

Matches are simulated training-feed results, not real-world threat verdicts.
Unknown indicators are never automatically considered benign.
"""

import hashlib
import ipaddress
import json
from pathlib import Path
from urllib.parse import urlsplit


FEED_PATH = (
    Path(__file__).resolve().parents[2]
    / "data"
    / "threat_intel"
    / "local_ioc_feed.json"
)

SUPPORTED_TYPES = {"ip", "domain", "url", "md5", "sha1", "sha256"}


def normalize_indicator(indicator_type, value):
    """Validate and normalize a supported IOC."""
    indicator_type = str(indicator_type).lower().strip()
    value = str(value).strip()

    if indicator_type not in SUPPORTED_TYPES or not value:
        return None

    try:
        if indicator_type == "ip":
            return str(ipaddress.ip_address(value))

        if indicator_type == "domain":
            domain = value.rstrip(".").lower()
            if (
                len(domain) > 253
                or "." not in domain
                or any(not part or len(part) > 63 for part in domain.split("."))
                or any(
                    not part[0].isalnum()
                    or not part[-1].isalnum()
                    or any(not (c.isalnum() or c == "-") for c in part)
                    for part in domain.split(".")
                )
            ):
                return None
            return domain

        if indicator_type == "url":
            parsed = urlsplit(value)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                return None
            return value.rstrip(".")

        expected_lengths = {"md5": 32, "sha1": 40, "sha256": 64}
        if (
            len(value) != expected_lengths[indicator_type]
            or any(c not in "0123456789abcdefABCDEF" for c in value)
        ):
            return None

        return value.lower()

    except ValueError:
        return None


def load_local_feed():
    """Load the local JSON training feed."""
    if not FEED_PATH.exists():
        return []

    with FEED_PATH.open("r", encoding="utf-8") as file:
        data = json.load(file)

    return data.get("indicators", [])


def indicator_fingerprint(indicator_type, value):
    """Create a stable SHA-256 identifier for an indicator."""
    raw = f"{indicator_type}:{value}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def lookup_indicator(indicator_type, value, feed=None):
    """Look up one IOC without making external network requests."""
    indicator_type = str(indicator_type).lower().strip()
    normalized = normalize_indicator(indicator_type, value)

    result = {
        "type": indicator_type,
        "value": str(value),
        "normalized_value": normalized,
        "status": "INVALID_INDICATOR" if normalized is None else "NOT_IN_LOCAL_FEED",
        "confidence": "none",
        "source": "local training feed",
        "description": (
            "Indicator format is invalid or unsupported."
            if normalized is None
            else "No match found in the local training feed. Reputation is unknown."
        ),
        "fingerprint": (
            indicator_fingerprint(indicator_type, normalized)
            if normalized is not None
            else None
        ),
    }

    if normalized is None:
        return result

    records = load_local_feed() if feed is None else feed

    for record in records:
        record_type = str(record.get("type", "")).lower().strip()
        record_value = normalize_indicator(record_type, record.get("value", ""))

        if record_type == indicator_type and record_value == normalized:
            result.update({
                "status": record.get("status", "SIMULATED_MATCH"),
                "confidence": record.get("confidence", "training-only"),
                "source": record.get("source", "local training feed"),
                "description": record.get(
                    "description",
                    "Matched a simulated training indicator.",
                ),
            })
            break

    return result


def enrich_iocs(iocs, feed=None):
    """Enrich all extracted IOC categories using the local training feed."""
    results = []

    category_types = {
        "ips": "ip",
        "domains": "domain",
        "urls": "url",
        "file_hashes": None,
    }

    for category, indicator_type in category_types.items():
        for value in iocs.get(category, []):
            resolved_type = indicator_type

            if category == "file_hashes":
                length = len(str(value))
                resolved_type = {
                    32: "md5",
                    40: "sha1",
                    64: "sha256",
                }.get(length, "unsupported")

            results.append(
                lookup_indicator(resolved_type, value, feed=feed)
            )

    return results
