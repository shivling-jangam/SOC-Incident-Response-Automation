"""VirusTotal API v3 integration for SOC investigations."""

import os
import re
import time
from urllib.parse import quote, urlparse

import requests
from dotenv import load_dotenv

load_dotenv()

BASE_URL = "https://www.virustotal.com/api/v3"
TIMEOUT = 15


class VirusTotalError(Exception):
    """Base exception for VirusTotal integration errors."""


class VirusTotalConfigurationError(VirusTotalError):
    """Raised when the API key is missing."""


def get_api_key():
    """Read the key from environment variables or Streamlit secrets."""
    key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()

    if not key:
        try:
            import streamlit as st
            key = str(st.secrets.get("VIRUSTOTAL_API_KEY", "")).strip()
        except Exception:
            key = ""

    if not key:
        raise VirusTotalConfigurationError(
            "VirusTotal API key is not configured."
        )

    return key


def normalize_indicator(indicator_type, value):
    """Validate and normalize supported VirusTotal indicators."""
    value = value.strip()

    if indicator_type == "ip":
        import ipaddress
        return str(ipaddress.ip_address(value))

    if indicator_type == "domain":
        domain = value.lower().rstrip(".")
        if not re.fullmatch(
            r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}",
            domain,
        ):
            raise ValueError("Invalid domain format.")
        return domain

    if indicator_type == "url":
        parsed = urlparse(value)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError("Invalid URL format.")
        return value

    hash_lengths = {"md5": 32, "sha1": 40, "sha256": 64}

    if indicator_type in hash_lengths:
        if not re.fullmatch(
            rf"[a-fA-F0-9]{{{hash_lengths[indicator_type]}}}",
            value,
        ):
            raise ValueError("Invalid file hash format.")
        return value.lower()

    raise ValueError("Unsupported indicator type.")


def _request(endpoint):
    """Perform an authenticated VirusTotal API request."""
    headers = {
        "x-apikey": get_api_key(),
        "Accept": "application/json",
    }

    try:
        response = requests.get(
            f"{BASE_URL}/{endpoint}",
            headers=headers,
            timeout=TIMEOUT,
        )
    except requests.Timeout as exc:
        raise VirusTotalError("VirusTotal request timed out.") from exc
    except requests.RequestException as exc:
        raise VirusTotalError("VirusTotal connection failed.") from exc

    if response.status_code == 429:
        raise VirusTotalError(
            "VirusTotal rate limit reached. Try again later."
        )

    if response.status_code == 401:
        raise VirusTotalConfigurationError(
            "VirusTotal rejected the API key."
        )

    if response.status_code == 403:
        raise VirusTotalError(
            "VirusTotal denied this request. Check API permissions."
        )

    if response.status_code == 404:
        return None

    if response.status_code >= 400:
        raise VirusTotalError(
            f"VirusTotal returned HTTP {response.status_code}."
        )

    try:
        return response.json()
    except ValueError as exc:
        raise VirusTotalError(
            "VirusTotal returned an invalid JSON response."
        ) from exc


def lookup_indicator(indicator_type, value):
    """Look up an IP, domain, URL, or file hash."""
    normalized = normalize_indicator(indicator_type, value)

    endpoint_types = {
        "ip": "ip_addresses",
        "domain": "domains",
        "url": "urls",
        "md5": "files",
        "sha1": "files",
        "sha256": "files",
    }

    if indicator_type == "url":
        import base64
        identifier = base64.urlsafe_b64encode(
            normalized.encode()
        ).decode().rstrip("=")
    else:
        identifier = normalized

    encoded_identifier = quote(identifier, safe="")

    result = _request(
        f"{endpoint_types[indicator_type]}/{encoded_identifier}"
    )

    if result is None:
        return {
            "provider": "VirusTotal",
            "status": "NOT_FOUND",
            "indicator_type": indicator_type,
            "indicator": normalized,
            "message": "No report found for this indicator.",
        }

    attributes = result.get("data", {}).get("attributes", {})
    stats = attributes.get("last_analysis_stats", {})

    return {
        "provider": "VirusTotal",
        "status": "REPORT_FOUND",
        "indicator_type": indicator_type,
        "indicator": normalized,
        "reputation": attributes.get("reputation"),
        "analysis_stats": {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
        },
        "last_analysis_date": attributes.get("last_analysis_date"),
        "source": "VirusTotal API v3",
    }
