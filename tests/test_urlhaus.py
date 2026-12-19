import requests
import pytest

from app.services import urlhaus


def test_normalize_http_url():
    assert urlhaus.normalize_url("http://example.com/malware") == (
        "http://example.com/malware"
    )


def test_normalize_https_url():
    assert urlhaus.normalize_url("https://example.com") == (
        "https://example.com"
    )


def test_reject_invalid_scheme():
    with pytest.raises(ValueError):
        urlhaus.normalize_url("ftp://example.com/file")


def test_reject_missing_hostname():
    with pytest.raises(ValueError):
        urlhaus.normalize_url("https://")


def test_reject_embedded_credentials():
    with pytest.raises(ValueError):
        urlhaus.normalize_url("https://user:password@example.com")


def test_missing_api_key(monkeypatch):
    monkeypatch.delenv("URLHAUS_AUTH_KEY", raising=False)

    with pytest.raises(urlhaus.URLhausConfigurationError):
        urlhaus.get_api_key()


def test_urlhaus_match_success(monkeypatch):
    monkeypatch.setenv("URLHAUS_AUTH_KEY", "test-key")

    class MockResponse:
        status_code = 200

        def json(self):
            return {
                "query_status": "ok",
                "id": "12345",
                "urlhaus_reference": "https://urlhaus.abuse.ch/url/12345/",
                "url_status": "online",
                "host": "example.com",
                "date_added": "2026-12-19 10:00:00",
                "last_online": "2026-12-19 11:00:00",
                "threat": "malware_download",
                "blacklists": {"spamhaus_dbl": "not listed"},
                "tags": ["test"],
                "payloads": [],
            }

    def mock_post(*args, **kwargs):
        assert args[0] == urlhaus.API_URL
        assert kwargs["headers"]["Auth-Key"] == "test-key"
        assert kwargs["data"]["url"] == "https://example.com/malware"
        return MockResponse()

    monkeypatch.setattr(urlhaus.requests, "post", mock_post)

    result = urlhaus.lookup_url("https://example.com/malware")

    assert result["provider"] == "URLhaus"
    assert result["status"] == "MATCH_FOUND"
    assert result["urlhaus_id"] == "12345"
    assert result["threat"] == "malware_download"


def test_no_results(monkeypatch):
    monkeypatch.setenv("URLHAUS_AUTH_KEY", "test-key")

    class MockResponse:
        status_code = 200

        def json(self):
            return {"query_status": "no_results"}

    monkeypatch.setattr(
        urlhaus.requests,
        "post",
        lambda *args, **kwargs: MockResponse(),
    )

    result = urlhaus.lookup_url("https://example.com")

    assert result["status"] == "NO_RESULTS"


def test_rate_limit(monkeypatch):
    monkeypatch.setenv("URLHAUS_AUTH_KEY", "test-key")

    class MockResponse:
        status_code = 429

    monkeypatch.setattr(
        urlhaus.requests,
        "post",
        lambda *args, **kwargs: MockResponse(),
    )

    with pytest.raises(urlhaus.URLhausError, match="rate limit"):
        urlhaus.lookup_url("https://example.com")


def test_invalid_auth_key(monkeypatch):
    monkeypatch.setenv("URLHAUS_AUTH_KEY", "test-key")

    class MockResponse:
        status_code = 401

    monkeypatch.setattr(
        urlhaus.requests,
        "post",
        lambda *args, **kwargs: MockResponse(),
    )

    with pytest.raises(urlhaus.URLhausConfigurationError):
        urlhaus.lookup_url("https://example.com")


def test_timeout_handling(monkeypatch):
    monkeypatch.setenv("URLHAUS_AUTH_KEY", "test-key")

    def mock_post(*args, **kwargs):
        raise requests.exceptions.Timeout()

    monkeypatch.setattr(urlhaus.requests, "post", mock_post)

    with pytest.raises(urlhaus.URLhausError, match="timed out"):
        urlhaus.lookup_url("https://example.com")


def test_connection_error(monkeypatch):
    monkeypatch.setenv("URLHAUS_AUTH_KEY", "test-key")

    def mock_post(*args, **kwargs):
        raise requests.exceptions.ConnectionError()

    monkeypatch.setattr(urlhaus.requests, "post", mock_post)

    with pytest.raises(urlhaus.URLhausError, match="connect"):
        urlhaus.lookup_url("https://example.com")
