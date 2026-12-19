import base64

import pytest
import requests

from app.services import virustotal


def test_normalize_ip():
    assert virustotal.normalize_indicator(
        "ip", "8.8.8.8"
    ) == "8.8.8.8"


def test_normalize_domain():
    assert virustotal.normalize_indicator(
        "domain", "EXAMPLE.COM."
    ) == "example.com"


def test_normalize_url():
    url = "https://example.com/test"
    assert virustotal.normalize_indicator("url", url) == url


def test_normalize_sha256():
    value = "A" * 64
    assert virustotal.normalize_indicator(
        "sha256", value
    ) == "a" * 64


def test_invalid_ip():
    with pytest.raises(ValueError):
        virustotal.normalize_indicator("ip", "999.999.999.999")


def test_invalid_hash():
    with pytest.raises(ValueError):
        virustotal.normalize_indicator("sha256", "invalid")


def test_missing_api_key(monkeypatch):
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)

    with pytest.raises(virustotal.VirusTotalConfigurationError):
        virustotal.get_api_key()


def test_ip_lookup_success(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test-key")

    class FakeResponse:
        status_code = 200

        def json(self):
            return {
                "data": {
                    "attributes": {
                        "reputation": -5,
                        "last_analysis_stats": {
                            "malicious": 3,
                            "suspicious": 1,
                            "harmless": 5,
                            "undetected": 10,
                        },
                    }
                }
            }

    def fake_get(url, headers, timeout):
        assert url.endswith("/ip_addresses/8.8.8.8")
        assert headers["x-apikey"] == "test-key"
        assert timeout == virustotal.TIMEOUT
        return FakeResponse()

    monkeypatch.setattr(virustotal.requests, "get", fake_get)

    result = virustotal.lookup_indicator("ip", "8.8.8.8")

    assert result["status"] == "REPORT_FOUND"
    assert result["analysis_stats"]["malicious"] == 3
    assert result["analysis_stats"]["harmless"] == 5


def test_url_lookup_uses_urlsafe_base64(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test-key")

    url = "https://example.com/test"
    expected_id = base64.urlsafe_b64encode(
        url.encode()
    ).decode().rstrip("=")

    class FakeResponse:
        status_code = 404

    def fake_get(request_url, headers, timeout):
        assert request_url.endswith("/urls/" + expected_id)
        return FakeResponse()

    monkeypatch.setattr(virustotal.requests, "get", fake_get)

    result = virustotal.lookup_indicator("url", url)

    assert result["status"] == "NOT_FOUND"


def test_rate_limit_handling(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test-key")

    class FakeResponse:
        status_code = 429

    monkeypatch.setattr(
        virustotal.requests,
        "get",
        lambda *args, **kwargs: FakeResponse(),
    )

    with pytest.raises(virustotal.VirusTotalError, match="rate limit"):
        virustotal.lookup_indicator("ip", "8.8.8.8")


def test_timeout_handling(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test-key")

    def fake_get(*args, **kwargs):
        raise requests.Timeout()

    monkeypatch.setattr(virustotal.requests, "get", fake_get)

    with pytest.raises(virustotal.VirusTotalError, match="timed out"):
        virustotal.lookup_indicator("ip", "8.8.8.8")
