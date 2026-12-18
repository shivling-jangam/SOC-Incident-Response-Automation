import re
from datetime import UTC, datetime

import pytest

from app.adapters.base import AdapterError, clip
from app.adapters.registry import ADAPTERS, normalize
from app.models.enums import AlertSource
from scripts import generate_synthetic as gen


def alerts(name):
    source, payloads = gen.FILES[name]
    return [normalize(source, p) for p in payloads]


def test_every_alert_source_has_an_adapter():
    assert set(ADAPTERS) == set(AlertSource)


def test_every_synthetic_alert_normalizes_with_utc_time():
    for name in gen.FILES:
        for n in alerts(name):
            assert n.detected_at.utcoffset().total_seconds() == 0 and n.title


def test_linux_failed_login():
    n = alerts("linux_auth.json")[0]
    assert n.title == "Failed SSH login for admin" and n.affected_user == "admin"
    assert n.source_ip == "203.0.113.5" and n.affected_asset == "web01"


def test_linux_other_patterns_and_unmatched_message():
    items = alerts("linux_auth.json")
    assert items[3].title == "Successful SSH login for deploy"
    assert items[4].title == "SSH attempt with invalid user oracle"
    assert items[5].title == "sudo command run by deploy" and items[5].source_ip is None
    assert items[6].affected_user is None and items[6].warnings == ["message did not match a known pattern"]


def test_windows_events():
    items = alerts("windows_security.json")
    assert items[0].title == "Windows 4625: Failed logon" and items[0].affected_user == "svc-backup"
    assert items[0].source_ip == "198.51.100.44" and "LogonType=3" in items[0].description
    assert items[2].affected_user == "tempadmin"
    assert items[3].source_ip is None and items[3].warnings == []   # "-" means no address
    assert items[4].affected_user == "tempadmin"                    # SubjectUserName for 4672
    assert items[5].title == "Windows event 4688" and items[5].warnings


def test_phishing_indicators_are_defanged_and_warnings_raised():
    items = alerts("phishing.json")
    assert items[0].affected_user == "a.kumar@corp.example" and items[0].source_ip == "198.51.100.9"
    assert "secure-pay[.]example" in items[0].indicators
    assert any(i.startswith("hxxp://") for i in items[0].indicators)
    assert not any(i.startswith("http") or "." in i.replace("[.]", "") for i in items[0].indicators)
    assert "SPF=fail" in items[0].description
    assert items[1].affected_user == "m.rao@corp.example, s.iyer@corp.example"
    assert "sender address has no valid domain" in items[2].warnings
    assert items[2].detected_at == datetime(2026, 1, 5, 3, 30, tzinfo=UTC)   # +05:30 converted
    assert "urls was not a list and was ignored" in items[3].warnings


def test_cloudtrail_identity_and_service_source():
    items = alerts("aws_cloudtrail.json")
    assert items[0].affected_user == "arn:aws:iam::111122223333:user/svc-backup"
    assert items[1].affected_user == "svc-backup" and items[3].affected_user == "AIDAEXAMPLE000000000"
    assert items[2].source_ip is None and items[2].affected_user is None and items[2].warnings
    assert "error AccessDenied" in items[3].description


def test_network_bad_ip_becomes_warning_not_guess():
    items = alerts("network.json")
    assert items[0].source_ip == "203.0.113.5" and items[0].destination_ip == "10.0.0.5"
    assert items[3].destination_ip is None and "dst_ip is not a valid IP address and was left empty" in items[3].warnings


def test_manual_optional_fields_stay_none():
    items = alerts("manual.json")
    assert items[1].description is None and items[1].source_ip is None
    assert items[2].source_ip is None and items[2].warnings


@pytest.mark.parametrize("case", gen.MALFORMED, ids=lambda c: c["error_contains"])
def test_malformed_alerts_are_rejected(case):
    with pytest.raises(AdapterError, match=re.escape(case["error_contains"])):
        normalize(case["source"], case["payload"])


def test_clip_removes_control_characters_and_limits_length():
    assert clip("a\x00b\nc", 50) == "a b c"
    assert len(clip("x" * 500, 100)) == 100 and clip("x" * 500, 100).endswith("...")


def test_huge_subject_cannot_overflow_the_title():
    payload = {"received": "2026-01-05T10:00:00Z", "from": "a@b.example", "to": "c@d.example", "subject": "S" * 5000}
    assert len(normalize("Phishing", payload).title) <= 200
