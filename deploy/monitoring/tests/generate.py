"""Turn scenarios.yaml into a promtool unit-test file for the alert rules.

    python deploy/monitoring/tests/generate.py > /tmp/rules_test.yaml
    promtool test rules /tmp/rules_test.yaml

Each alert's expected labels and annotations come from the rule itself (plus any labels the
scenario says its expression keeps), so the tests check when alerts fire, not their wording.
"""
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
RULES = sorted((HERE.parent / "rules").glob("*.yaml"))


def alerts() -> dict:
    out = {}
    for f in RULES:
        for g in yaml.safe_load(f.read_text())["groups"]:
            for r in g["rules"]:
                if "alert" in r:
                    out[r["alert"]] = r
    return out


def build(rule_dir: str | None = None) -> dict:
    rules = alerts()
    tests = []
    for sc in yaml.safe_load((HERE / "scenarios.yaml").read_text()):
        checks = []
        for name, at in (sc.get("fires") or {}).items():
            r = rules[name]
            labels = {**(sc.get("labels") or {}).get(name, {}), **r.get("labels", {})}
            checks.append({"eval_time": at, "alertname": name,
                           "exp_alerts": [{"exp_labels": labels, "exp_annotations": r.get("annotations", {})}]})
        for name, at in (sc.get("quiet") or {}).items():
            assert name in rules, f"unknown alert {name}"
            checks.append({"eval_time": at, "alertname": name, "exp_alerts": []})
        tests.append({"name": sc["name"], "interval": "1m",
                      "input_series": [{"series": k, "values": v} for k, v in sc["series"].items()],
                      "alert_rule_test": checks})
    base = rule_dir or str(HERE.parent / "rules")
    return {"rule_files": [f"{base}/{f.name}" for f in RULES], "evaluation_interval": "1m", "tests": tests}


if __name__ == "__main__":
    yaml.safe_dump(build(sys.argv[1] if len(sys.argv) > 1 else None), sys.stdout, sort_keys=False, width=200)
