from app.services.ioc_reputation import (
    enrich_iocs,
    indicator_fingerprint,
    lookup_indicator,
    normalize_indicator,
)


def test_simulated_ip_match():
    result = lookup_indicator("ip", "198.51.100.77")
    assert result["status"] == "SIMULATED_MATCH"


def test_simulated_domain_match():
    result = lookup_indicator("domain", "TRAINING-MALWARE.EXAMPLE")
    assert result["status"] == "SIMULATED_MATCH"


def test_simulated_url_match():
    result = lookup_indicator(
        "url",
        "https://training-malware.example/payload.bin",
    )
    assert result["status"] == "SIMULATED_MATCH"


def test_simulated_sha256_match():
    result = lookup_indicator("sha256", "a" * 64)
    assert result["status"] == "SIMULATED_MATCH"


def test_unknown_ip_is_not_marked_safe():
    result = lookup_indicator("ip", "8.8.8.8")
    assert result["status"] == "NOT_IN_LOCAL_FEED"


def test_invalid_ip_is_rejected():
    result = lookup_indicator("ip", "999.999.999.999")
    assert result["status"] == "INVALID_INDICATOR"


def test_domain_normalization():
    assert normalize_indicator("domain", "EXAMPLE.COM") == "example.com"


def test_invalid_hash_is_rejected():
    assert normalize_indicator("sha256", "12345") is None


def test_enriches_all_ioc_categories():
    results = enrich_iocs({
        "ips": ["198.51.100.77"],
        "domains": ["training-malware.example"],
        "urls": ["https://training-malware.example/payload.bin"],
        "file_hashes": ["a" * 64],
    })

    assert len(results) == 4
    assert all(item["status"] == "SIMULATED_MATCH" for item in results)


def test_fingerprint_is_stable():
    first = indicator_fingerprint("ip", "198.51.100.77")
    second = indicator_fingerprint("ip", "198.51.100.77")
    assert first == second
