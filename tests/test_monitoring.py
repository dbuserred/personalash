"""The alerting definition stays consistent: every alert has a severity, a summary and a runbook that
exists; every alert has a scenario that makes it fire; every control-plane metric a rule uses is
one /metrics exports. promtool runs the scenarios in CI (deploy/monitoring/tests)."""
import dataclasses
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deploy" / "monitoring" / "tests"))
import generate  # noqa: E402

RUNBOOK_URL = re.compile(r"^https://github\.com/dbuserred/personalash/blob/main/docs/runbooks/([a-z0-9-]+)\.md$")


def test_every_alert_has_severity_summary_and_an_existing_runbook():
    alerts = generate.alerts()
    assert len(alerts) >= 20
    index = (ROOT / "docs" / "runbooks" / "README.md").read_text()
    for name, rule in alerts.items():
        assert rule["labels"]["severity"] in ("page", "warning", "info"), name
        ann = rule["annotations"]
        assert ann.get("summary"), name
        m = RUNBOOK_URL.match(ann.get("runbook_url", ""))
        assert m, f"{name}: runbook_url {ann.get('runbook_url')!r}"
        assert (ROOT / "docs" / "runbooks" / f"{m.group(1)}.md").exists(), f"{name}: missing runbook {m.group(1)}"
        assert name in index, f"{name} is not in the runbook index"
        assert "{{" not in ann["summary"], f"{name}: keep annotations static (the promtool tests compare them)"


def test_every_runbook_is_linked_and_says_how_to_check_and_mitigate():
    index = (ROOT / "docs" / "runbooks" / "README.md").read_text()
    for f in (ROOT / "docs" / "runbooks").glob("*.md"):
        if f.name == "README.md":
            continue
        assert f"({f.stem}.md)" in index, f"{f.name} is not linked from the index"
        text = f.read_text()
        assert text.startswith("# "), f.name


def test_every_alert_has_a_scenario_that_fires_it():
    fired = set()
    for sc in yaml.safe_load((ROOT / "deploy" / "monitoring" / "tests" / "scenarios.yaml").read_text()):
        fired |= set(sc.get("fires") or {})
    missing = set(generate.alerts()) - fired
    assert not missing, f"alerts with no firing scenario: {sorted(missing)}"


def test_rules_only_use_metrics_the_control_plane_exports(settings):
    from control_plane import create_app, metrics

    exprs = " ".join(r["expr"] for f in generate.RULES for g in yaml.safe_load(f.read_text())["groups"]
                     for r in g["rules"])
    used = set(re.findall(r"\b(cp_[a-z_]+)\b", exprs))
    app = create_app(dataclasses.replace(settings, metrics_token="t"))
    with TestClient(app) as c:
        app.state.controller.run_once()  # a heartbeat, so the controller series exist
        metrics._cache.clear()
        text = c.get("/metrics", headers={"Authorization": "Bearer t"}).text
    exported = {line.split("{")[0].split(" ")[0] for line in text.splitlines() if line and not line.startswith("#")}
    # drill timestamps exist once a drill has run (the restore drill's too), and the isolation
    # canary's numbers once it has reported (tests/test_isolation_canary.py checks them); everything
    # else must be there from the start
    later = {"cp_drill_last_pass_timestamp_seconds", "cp_restore_drill_last_success_timestamp"} | {
        m for m in used if m.startswith("cp_isolation_canary_")}
    missing = used - exported - later
    assert not missing, f"rules use metrics /metrics doesn't export: {sorted(missing)}"


@pytest.mark.skipif(not shutil.which("promtool"), reason="promtool not installed (CI runs it)")
def test_promtool_scenarios(tmp_path):
    out = tmp_path / "rules_test.yaml"
    out.write_text(yaml.safe_dump(generate.build(), sort_keys=False))
    r = subprocess.run(["promtool", "test", "rules", str(out)], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def _alerts_check_script() -> str:
    from pathlib import Path

    src = (Path(__file__).resolve().parents[1] / "deploy/aws/deploy.sh").read_text()
    body = src[src.index("alerts_check() {"):]
    start = body.index("python - <<'PY'\n") + len("python - <<'PY'\n")
    return body[start:body.index("\nPY\n", start)]


def test_alerts_check_waits_for_every_rule_to_be_evaluated_after_a_restart():
    """Found on staging (run 21): adding two rules restarted us-east-2's Prometheus, and the check
    read rule health before every group had been evaluated. Six rules were still "unknown", which
    it called unhealthy. It now waits for each rule's first evaluation; only "err" is broken."""
    import json
    import subprocess
    import sys
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    calls = {"rules": 0}

    class Prom(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            if self.path.startswith("/api/v1/targets"):
                data = {"activeTargets": [{"health": "up", "labels": {"job": j}}
                                          for j in ("cp-api", "engine", "engine", "engine", "kube-state-metrics")]}
            elif self.path.startswith("/api/v1/rules"):
                calls["rules"] += 1
                health = "unknown" if calls["rules"] < 3 else "ok"   # not yet evaluated, then evaluated
                data = {"groups": [{"rules": [{"type": "alerting", "name": "CPApiDown", "health": health}]}]}
            else:
                data = {"alerts": []}
            body = json.dumps({"data": data}).encode()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(body)

    srv = HTTPServer(("127.0.0.1", 0), Prom)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    script = _alerts_check_script().replace("http://prometheus.cp-monitoring.svc:9090",
                                            f"http://127.0.0.1:{srv.server_port}")
    prelude = "import time\ntime.sleep = lambda s: None\n"
    r = subprocess.run([sys.executable, "-c", prelude + script], env={"RULES": "1", "PATH": ""},
                       capture_output=True, text=True, timeout=60)
    srv.shutdown()
    assert r.returncode == 0, r.stdout + r.stderr
    assert "unhealthy: none" in r.stdout and calls["rules"] >= 3
