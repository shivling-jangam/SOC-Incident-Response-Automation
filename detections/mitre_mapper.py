CATEGORIES = {
    "brute_force": {"tactic": "Credential Access", "category": "Authentication Abuse"},
    "phishing": {"tactic": "Initial Access", "category": "Social Engineering Indicators"},
    "port_scan": {"tactic": "Discovery", "category": "Network Reconnaissance"},
    "windows_events": {"tactic": "Execution / Defense Evasion", "category": "Host Telemetry Anomalies"},
    "cloudtrail": {"tactic": "Persistence / Impact", "category": "Cloud Control-Plane Activity"},
}


def map_mitre(domain: str) -> dict[str, str]:
    return CATEGORIES.get(domain, {"tactic": "General Monitoring", "category": "Unclassified"})
