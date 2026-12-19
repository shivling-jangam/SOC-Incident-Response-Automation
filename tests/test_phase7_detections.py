from pathlib import Path

from detections.engine import evaluate_telemetry, load_rules


def test_phase7_evaluation():
    root = Path(__file__).resolve().parents[1]
    rules = load_rules(root / "detections" / "rules.json")
    events = [{"domain": "brute_force"}] * 5 + [{"domain": "cloudtrail"}]
    alerts = evaluate_telemetry(events, rules)
    assert {a["rule_id"] for a in alerts} == {"DET-001", "DET-005"}
    assert alerts[0]["severity"] == "Critical"
