"""Offline IOC extraction and explainable threat triage for synthetic SOC data.

No external lookups are performed. Public/reserved IPs and example domains in
training data are not treated as malicious merely because they are indicators.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
from collections.abc import Mapping, Sequence
from urllib.parse import urlsplit

IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
URL_RE = re.compile(r"\bhttps?://[^\s<>'\"),]+", re.IGNORECASE)
DOMAIN_RE = re.compile(
    r"(?i)(?<![@\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:[a-z]{2,63}|example|test|invalid|localhost)(?![\w.-])"
)
HASH_RE = re.compile(r"(?i)\b(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})\b")
SUSPICIOUS_TERMS = {
    "credential_phishing": ("password expires", "verify your account", "login.php", "credential"),
    "ssh_bruteforce": ("failed password", "invalid user", "ssh scan", "possible ssh scan"),
    "cloud_audit_tampering": ("stoplogging", "delete trail", "stop logging"),
    "suspicious_persistence": ("createaccesskey", "create access key", "runinstances"),
}

def _walk(value):
    if isinstance(value, Mapping):
        for key, item in value.items():
            yield str(key), item
            yield from _walk(item)
    elif isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        for item in value:
            yield from _walk(item)

def _valid_ip(value):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None

def extract_iocs(payload):
    """Extract IPs, domains, URLs and hashes from nested JSON-like payloads."""
    text_parts = []
    explicit_urls = []
    if isinstance(payload, (dict, list)):
        for key, value in _walk(payload):
            if isinstance(value, str):
                text_parts.append(value)
                if key.lower() in {"url", "urls", "uri", "link"}:
                    explicit_urls.extend(URL_RE.findall(value))
    elif isinstance(payload, str):
        text_parts.append(payload)
    text = " ".join(text_parts)

    urls = set(URL_RE.findall(text))
    urls.update(explicit_urls)
    ips = set()
    domains = set()
    hashes = set(HASH_RE.findall(text))

    for candidate in IPV4_RE.findall(text):
        valid = _valid_ip(candidate)
        if valid:
            ips.add(valid)

    for url in urls:
        try:
            host = urlsplit(url).hostname
        except ValueError:
            host = None
        if host:
            valid = _valid_ip(host)
            if valid:
                ips.add(valid)
            elif "." in host:
                domains.add(host.lower())

    for domain in DOMAIN_RE.findall(text):
        domains.add(domain.lower())

    # Email addresses are not emitted as domains/IOCs; remove hostnames already
    # represented by URL and retain domain-only candidates.
    return {
        "ips": sorted(ips),
        "domains": sorted(domains),
        "urls": sorted(urls),
        "file_hashes": sorted(hashes),
    }

def _mitre_matches(payload):
    """Conservative keyword mapping; results are hypotheses, not confirmed attribution."""
    flat = " ".join(str(v) for _, v in _walk(payload)).lower()
    matches = []
    rules = [
        (("failed password", "invalid user", "ssh scan"), "T1110", "Brute Force", "Credential Access"),
        (("login.php", "password expires", "verify your account"), "T1566.002", "Spearphishing Link", "Initial Access"),
        (("stoplogging", "stop logging", "delete trail"), "T1562.008", "Disable or Modify Cloud Logs", "Defense Evasion"),
        (("createaccesskey", "create access key"), "T1098.001", "Additional Cloud Credentials", "Persistence"),
        (("runinstances",), "T1578.002", "Create Cloud Instance", "Defense Evasion"),
    ]
    for terms, technique_id, name, tactic in rules:
        if any(term in flat for term in terms):
            matches.append({
                "technique_id": technique_id,
                "name": name,
                "tactic": tactic,
                "confidence": "low",
                "basis": "Keyword match in supplied alert text; analyst validation required.",
            })
    return matches

def analyze_indicator_context(payload):
    """Return IOC inventory, explainable risk score and tentative ATT&CK matches."""
    iocs = extract_iocs(payload)
    flat = " ".join(str(v) for _, v in _walk(payload)).lower()
    reasons = []
    score = 0

    for label, terms in SUSPICIOUS_TERMS.items():
        hits = [term for term in terms if term in flat]
        if hits:
            points = 25 if label in {"credential_phishing", "ssh_bruteforce"} else 30
            score += points
            reasons.append({"rule": label, "points": points, "matched_terms": hits})

    # IOC presence alone earns no maliciousness points.
    if iocs["file_hashes"]:
        reasons.append({"rule": "hash_observed", "points": 0, "matched_terms": ["file hash present; reputation not checked"]})
    score = min(score, 100)
    return {
        "iocs": iocs,
        "risk_score": score,
        "risk_label": "High" if score >= 70 else "Medium" if score >= 35 else "Low",
        "risk_reasons": reasons,
        "mitre_matches": _mitre_matches(payload),
        "enrichment": {
            "provider": "offline",
            "reputation_checked": False,
            "note": "No external threat-intelligence provider was queried. Validate indicators using approved sources.",
        },
    }

def indicator_fingerprint(indicator_type, value):
    raw = f"{indicator_type}:{value}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()
