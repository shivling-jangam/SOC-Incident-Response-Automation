from app.services.threat_intel import analyze_indicator_context, extract_iocs, indicator_fingerprint


def test_extracts_synthetic_ips_domains_urls_and_hashes():
    payload = {
        "src_ip": "203.0.113.5",
        "message": "Visit http://secure-pay.example/login.php and hash "
                   "0123456789abcdef0123456789abcdef",
    }
    result = extract_iocs(payload)
    assert "203.0.113.5" in result["ips"]
    assert "secure-pay.example" in result["domains"]
    assert any("secure-pay.example" in url for url in result["urls"])
    assert "0123456789abcdef0123456789abcdef" in result["file_hashes"]

def test_invalid_ip_is_not_emitted():
    assert extract_iocs({"src_ip": "999.999.999.999"})["ips"] == []

def test_ioc_presence_alone_does_not_mean_malicious():
    result = analyze_indicator_context({"src_ip": "203.0.113.5"})
    assert result["risk_score"] == 0
    assert result["risk_label"] == "Low"

def test_phishing_keyword_match_is_explainable():
    result = analyze_indicator_context({"subject": "Password expires today", "url": "https://login.example"})
    assert result["risk_score"] >= 25
    assert any(item["technique_id"] == "T1566.002" for item in result["mitre_matches"])

def test_cloudtrail_stop_logging_maps_to_defense_evasion():
    result = analyze_indicator_context({"eventName": "StopLogging"})
    assert any(item["technique_id"] == "T1562.008" for item in result["mitre_matches"])

def test_fingerprint_is_stable():
    assert indicator_fingerprint("ip", "203.0.113.5") == indicator_fingerprint("ip", "203.0.113.5")
