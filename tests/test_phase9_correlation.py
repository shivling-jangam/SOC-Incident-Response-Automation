from correlation.engine import correlate_alerts


def test_detects_repeated_failed_logins():
    alerts = [
        {
            "alert_id": "1",
            "raw_payload": {
                "timestamp": "2026-12-19T10:00:00Z",
                "message": "Failed password for admin from 203.0.113.10 port 5001 ssh2",
            },
        },
        {
            "alert_id": "2",
            "raw_payload": {
                "timestamp": "2026-12-19T10:01:00Z",
                "message": "Failed password for admin from 203.0.113.10 port 5002 ssh2",
            },
        },
        {
            "alert_id": "3",
            "raw_payload": {
                "timestamp": "2026-12-19T10:02:00Z",
                "message": "Failed password for root from 203.0.113.10 port 5003 ssh2",
            },
        },
    ]

    incidents = correlate_alerts(alerts)

    assert any(
        item["rule"] == "Repeated Failed Logins"
        for item in incidents
    )


def test_detects_failed_login_followed_by_success():
    alerts = [
        {
            "alert_id": "1",
            "raw_payload": {
                "timestamp": "2026-12-19T10:00:00Z",
                "message": "Failed password for admin from 203.0.113.20 port 5001 ssh2",
            },
        },
        {
            "alert_id": "2",
            "raw_payload": {
                "timestamp": "2026-12-19T10:02:00Z",
                "message": "Accepted password for admin from 203.0.113.20 port 5002 ssh2",
            },
        },
    ]

    incidents = correlate_alerts(alerts)

    assert any(
        item["rule"] == "Failed Login Followed by Success"
        for item in incidents
    )


def test_does_not_group_unrelated_ips():
    alerts = [
        {
            "alert_id": "1",
            "raw_payload": {
                "timestamp": "2026-12-19T10:00:00Z",
                "message": "Failed password for admin from 203.0.113.30 port 5001 ssh2",
            },
        },
        {
            "alert_id": "2",
            "raw_payload": {
                "timestamp": "2026-12-19T10:01:00Z",
                "message": "Accepted password for admin from 198.51.100.20 port 5002 ssh2",
            },
        },
    ]

    incidents = correlate_alerts(alerts)

    assert incidents == []


def test_skips_invalid_timestamps():
    alerts = [
        {
            "alert_id": "1",
            "raw_payload": {
                "timestamp": "invalid-time",
                "message": "Failed password for admin from 203.0.113.40 port 5001 ssh2",
            },
        }
    ]

    assert correlate_alerts(alerts) == []


def test_risk_score_is_bounded():
    alerts = []

    for number in range(12):
        alerts.append({
            "alert_id": str(number),
            "raw_payload": {
                "timestamp": f"2026-12-19T10:{number:02d}:00Z",
                "message": (
                    "Failed password for admin from "
                    "203.0.113.50 port 5001 ssh2"
                ),
            },
        })

    incidents = correlate_alerts(alerts)

    assert incidents
    assert all(
        0 <= item["risk_score"] <= 100
        for item in incidents
    )
