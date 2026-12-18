"""Writes the synthetic alert files to data/synthetic/. All data is made up.

Addresses come from the documentation ranges (203.0.113.0/24, 198.51.100.0/24, 192.0.2.0/24)
and domains use the reserved .example name, so nothing here points at a real system.
"""
import json
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "data" / "synthetic"

LINUX = [
    {"timestamp": "2026-01-05T10:00:03Z", "host": "web01",
     "message": "Failed password for invalid user admin from 203.0.113.5 port 52113 ssh2"},
    {"timestamp": "2026-01-05T10:00:07Z", "host": "web01",
     "message": "Failed password for root from 203.0.113.5 port 52114 ssh2"},
    {"timestamp": "2026-01-05T10:00:12Z", "host": "web01",
     "message": "Failed password for root from 203.0.113.5 port 52120 ssh2"},
    {"timestamp": "2026-01-05T11:15:40Z", "host": "web01",
     "message": "Accepted publickey for deploy from 198.51.100.20 port 40022 ssh2"},
    {"timestamp": "2026-01-05T11:20:01Z", "host": "db01",
     "message": "Invalid user oracle from 192.0.2.77 port 33100"},
    {"timestamp": "2026-01-05T11:42:10Z", "host": "web01",
     "message": "sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx"},
    {"timestamp": "2026-01-05T12:00:00Z", "host": "web01",
     "message": "pam_unix(cron:session): session opened for user root"},
]
WINDOWS = [
    {"EventID": 4625, "TimeCreated": "2026-01-05T09:58:00Z", "Computer": "WS-FIN-07",
     "TargetUserName": "svc-backup", "IpAddress": "198.51.100.44", "LogonType": 3},
    {"EventID": 4624, "TimeCreated": "2026-01-05T09:59:30Z", "Computer": "WS-FIN-07",
     "TargetUserName": "svc-backup", "IpAddress": "198.51.100.44", "LogonType": 3},
    {"EventID": 4720, "TimeCreated": "2026-01-05T10:05:00Z", "Computer": "DC-01",
     "TargetUserName": "tempadmin", "SubjectUserName": "svc-backup"},
    {"EventID": 4740, "TimeCreated": "2026-01-05T10:10:00Z", "Computer": "DC-01",
     "TargetUserName": "jdoe", "IpAddress": "-"},
    {"EventID": 4672, "TimeCreated": "2026-01-05T10:12:00Z", "Computer": "DC-01",
     "SubjectUserName": "tempadmin"},
    {"EventID": 4688, "TimeCreated": "2026-01-05T10:14:00Z", "Computer": "WS-FIN-07",
     "TargetUserName": "svc-backup"},
]
PHISHING = [
    {"received": "2026-01-05T08:30:00Z", "from": "billing@secure-pay.example", "to": "a.kumar@corp.example",
     "subject": "Invoice 4471 overdue: act now", "sending_ip": "198.51.100.9",
     "auth_results": {"spf": "fail", "dkim": "none", "dmarc": "fail"},
     "urls": ["http://secure-pay.example/login.php", "http://198.51.100.9/pay"]},
    {"received": "2026-01-05T08:45:00Z", "from": "it-helpdesk@corp-support.example",
     "to": ["m.rao@corp.example", "s.iyer@corp.example"], "subject": "Password expires today",
     "urls": ["https://corp-support.example/reset"]},
    {"received": "2026-01-05T09:00:00+05:30", "from": "undisclosed sender", "to": "n.shah@corp.example",
     "subject": "Prize notification"},
    {"received": "2026-01-05T09:20:00Z", "from": "hr@corp.example", "to": "p.nair@corp.example",
     "subject": "Updated holiday policy", "urls": "not-a-list"},
]
CLOUDTRAIL = [
    {"eventTime": "2026-01-05T14:35:00Z", "eventName": "StopLogging", "eventSource": "cloudtrail.amazonaws.com",
     "awsRegion": "us-east-1", "sourceIPAddress": "203.0.113.50",
     "userIdentity": {"arn": "arn:aws:iam::111122223333:user/svc-backup"}},
    {"eventTime": "2026-01-05T14:19:00Z", "eventName": "CreateAccessKey", "eventSource": "iam.amazonaws.com",
     "awsRegion": "us-east-1", "sourceIPAddress": "203.0.113.50",
     "userIdentity": {"userName": "svc-backup"}},
    {"eventTime": "2026-01-05T14:10:00Z", "eventName": "ConsoleLogin", "eventSource": "signin.amazonaws.com",
     "awsRegion": "us-east-1", "sourceIPAddress": "signin.amazonaws.com", "userIdentity": {}},
    {"eventTime": "2026-01-05T14:13:00Z", "eventName": "GetSecretValue",
     "eventSource": "secretsmanager.amazonaws.com", "awsRegion": "us-east-1",
     "sourceIPAddress": "203.0.113.50", "errorCode": "AccessDenied",
     "userIdentity": {"principalId": "AIDAEXAMPLE000000000"}},
    {"eventTime": "2026-01-05T14:27:00Z", "eventName": "RunInstances", "eventSource": "ec2.amazonaws.com",
     "sourceIPAddress": "203.0.113.50", "userIdentity": {"userName": "svc-backup"}},
]
NETWORK = [
    {"timestamp": "2026-01-05T10:00:00Z", "src_ip": "203.0.113.5", "dst_ip": "10.0.0.5",
     "proto": "TCP", "dst_port": 22, "signature": "Possible SSH scan"},
    {"timestamp": "2026-01-05T10:20:00Z", "src_ip": "10.0.0.23", "dst_ip": "198.51.100.53",
     "proto": "UDP", "dst_port": 53, "signature": "DNS query to suspicious domain evil-login.example"},
    {"timestamp": "2026-01-05T10:30:00Z", "src_ip": "10.0.0.23", "dst_ip": "203.0.113.80",
     "proto": "TCP", "dst_port": 443, "signature": "Repeated outbound connections every 60 seconds"},
    {"timestamp": "2026-01-05T10:40:00Z", "src_ip": "192.0.2.15", "dst_ip": "n/a",
     "signature": "Malformed packet"},
]
MANUAL = [
    {"title": "User reports unexpected MFA prompts", "detected_at": "2026-01-05T07:50:00Z",
     "description": "User received several MFA prompts they did not start.",
     "affected_user": "r.menon", "affected_asset": "laptop-114"},
    {"title": "Lost company laptop", "detected_at": "2026-01-05T06:10:00Z",
     "affected_user": "k.das", "affected_asset": "laptop-072"},
    {"title": "Suspicious USB device found", "detected_at": "2026-01-05T13:00:00Z",
     "source_ip": "not-an-ip"},
]
FILES = {
    "linux_auth.json": ("Linux Authentication", LINUX),
    "windows_security.json": ("Windows Security", WINDOWS),
    "phishing.json": ("Phishing", PHISHING),
    "aws_cloudtrail.json": ("AWS CloudTrail", CLOUDTRAIL),
    "network.json": ("Network", NETWORK),
    "manual.json": ("Manual", MANUAL),
}
# Bad alerts that must be rejected. error_contains is the text expected in the error.
MALFORMED = [
    {"source": "Linux Authentication", "error_contains": "missing required field(s): host",
     "payload": {"timestamp": "2026-01-05T10:00:00Z", "message": "Failed password for root from 203.0.113.5 port 1"}},
    {"source": "Windows Security", "error_contains": "no timezone",
     "payload": {"EventID": 4625, "TimeCreated": "2026-01-05T10:00:00", "Computer": "WS-1"}},
    {"source": "Windows Security", "error_contains": "EventID must be a number",
     "payload": {"EventID": "abc", "TimeCreated": "2026-01-05T10:00:00Z", "Computer": "WS-1"}},
    {"source": "Phishing", "error_contains": "missing required field(s): subject",
     "payload": {"received": "2026-01-05T10:00:00Z", "from": "a@b.example", "to": "c@d.example"}},
    {"source": "AWS CloudTrail", "error_contains": "not a valid ISO 8601",
     "payload": {"eventTime": "yesterday", "eventName": "StopLogging", "eventSource": "cloudtrail.amazonaws.com"}},
    {"source": "Network", "error_contains": "missing required field(s): signature",
     "payload": {"timestamp": "2026-01-05T10:00:00Z", "src_ip": "1.2.3.4", "dst_ip": "5.6.7.8"}},
    {"source": "Manual", "error_contains": "missing required field(s): title",
     "payload": {"detected_at": "2026-01-05T10:00:00Z"}},
    {"source": "Linux Authentication", "error_contains": "must be a JSON object", "payload": ["not", "an", "object"]},
]


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    for name, (_source, payloads) in FILES.items():
        (OUT / name).write_text(json.dumps(payloads, indent=2) + "\n", encoding="utf-8")
    (OUT / "malformed.json").write_text(json.dumps(MALFORMED, indent=2) + "\n", encoding="utf-8")
    total = sum(len(p) for _s, p in FILES.values())
    print(f"Wrote {len(FILES) + 1} files to {OUT} ({total} valid alerts, {len(MALFORMED)} malformed)")


if __name__ == "__main__":
    main()
