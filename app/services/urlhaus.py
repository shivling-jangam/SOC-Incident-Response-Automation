"""URLhaus Community API integration for malware URL intelligence."""

import os
from urllib.parse import urlsplit

import requests
from dotenv import load_dotenv

load_dotenv(override=True)

API_URL = "https://urlhaus-api.abuse.ch/v1/url/"
TIMEOUT_SECONDS = 15


class URLhausError(Exception):
    """Base exception for URLhaus lookup failures."""


class URLhausConfigurationError(URLhausError):
    """Raised when the URLhaus credential is missing."""


def get_api_key():
    """Read the key from environment variables or Streamlit secrets."""
    key = os.getenv("URLHAUS_AUTH_KEY", "").strip()

    if not key:
        try:
            import streamlit as st
            key = str(st.secrets.get("URLHAUS_AUTH_KEY", "")).strip()
        except Exception:
            key = ""

    if not key:
        raise URLhausConfigurationError(
            "URLhaus Auth-Key is not configured."
        )

    return key


def normalize_url(value):
    if not isinstance(value, str):
        raise ValueError("URL must be text.")

    value = value.strip()

    if not value or len(value) > 2048:
        raise ValueError("URL must contain 1 to 2048 characters.")

    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
        _ = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid URL format.") from exc

    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Only HTTP and HTTPS URLs are supported.")

    if not hostname or any(char.isspace() for char in value):
        raise ValueError("Enter a valid URL with a hostname.")

    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URLs containing embedded credentials are not accepted.")

    return value


def lookup_url(value):
    """Query URLhaus. This function never visits the submitted URL."""

    normalized = normalize_url(value)
    api_key = get_api_key()

    try:
        response = requests.post(
            API_URL,
            headers={"Auth-Key": api_key},
            data={"url": normalized},
            timeout=TIMEOUT_SECONDS,
        )
    except requests.exceptions.Timeout as exc:
        raise URLhausError("URLhaus request timed out.") from exc
    except requests.exceptions.ConnectionError as exc:
        raise URLhausError("Could not connect to URLhaus.") from exc
    except requests.exceptions.RequestException as exc:
        raise URLhausError("URLhaus request failed.") from exc

    if response.status_code in (401, 403):
        raise URLhausConfigurationError(
            "URLhaus rejected the Auth-Key. Check your local .env file."
        )

    if response.status_code == 429:
        raise URLhausError("URLhaus rate limit reached. Try again later.")

    if response.status_code >= 500:
        raise URLhausError(
            f"URLhaus service error (HTTP {response.status_code})."
        )

    if response.status_code >= 400:
        raise URLhausError(
            f"URLhaus request rejected (HTTP {response.status_code})."
        )

    try:
        payload = response.json()
    except ValueError as exc:
        raise URLhausError("URLhaus returned invalid JSON.") from exc

    if not isinstance(payload, dict):
        raise URLhausError("Unexpected URLhaus response format.")

    query_status = payload.get("query_status", "unknown")

    if query_status == "no_results":
        return {
            "provider": "URLhaus",
            "indicator": normalized,
            "status": "NO_RESULTS",
            "source": "URLhaus Community API v1",
        }

    if query_status == "invalid_url":
        raise ValueError("URLhaus rejected the submitted URL as invalid.")

    if query_status != "ok":
        raise URLhausError(
            f"URLhaus returned query status: {query_status}."
        )

    return {
        "provider": "URLhaus",
        "indicator": normalized,
        "status": "MATCH_FOUND",
        "urlhaus_id": payload.get("id"),
        "urlhaus_reference": payload.get("urlhaus_reference"),
        "url_status": payload.get("url_status", "unknown"),
        "host": payload.get("host"),
        "date_added": payload.get("date_added"),
        "last_online": payload.get("last_online"),
        "threat": payload.get("threat"),
        "blacklists": payload.get("blacklists") or {},
        "tags": payload.get("tags") or [],
        "payloads": payload.get("payloads") or [],
        "source": "URLhaus Community API v1",
    }
