"""Observability and console fixes from staging: wake waits logged under the caller's real role
and never as errors, alert rules and their alerts that agree, test alerts that don't linger,
automatic scale-to-zero operations hidden on request, chart ticks without repeats, built-in
engines, the header's database state, and a missing relation in a query as a 400."""
import dataclasses
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from control_plane import clock, notify
from tests.test_alerts_telemetry_reports import _channels, receiver  # noqa: F401
from tests.test_strata import account, needs_pg, org, project, run, sapp, sc, sql  # noqa: F401

APP_JS = Path(__file__).parent.parent / "control_plane/strata/static/app.js"


@pytest.fixture
def settings(settings):
    """Webhooks may be on localhost here (the test receiver)."""
    return dataclasses.replace(settings, allow_private_webhooks=True)


def flush(sapp):
    sapp.state.strata_obs.flush(sapp.state.platform)


def strata_logs(sc, p, **params):
    r = sc.get(f"/v1/projects/{p['pid']}/logs", params={"limit": 200, **params}, headers=p["h"])
    assert r.status_code == 200, r.text
    return [e for e in r.json()["items"] if e["service"].startswith("strata-")]


def series(sc, p, metric):
    return sc.get(f"/v1/projects/{p['pid']}/metrics/series", params={"metric": metric, "minutes": 60},
                  headers=p["h"]).json()["points"]


def asleep(sc, sapp, p):
    clock.advance(400)
    run(sapp, 5)
    assert sc.get(f"/v1/projects/{p['pid']}", headers=p["h"]).json()["state"] == "suspended"


# ---- 1. a wake wait: the caller's role, and not an error -------------------------------------------------

@needs_pg
def test_a_wake_wait_is_logged_under_the_real_role_and_is_not_an_error(sc, sapp, project):
    p = project
    b = p["base"]
    sql(sc, p, "create table notes (id int)")
    r = sc.post(f"{b}/auth/v1/signup", json={"email": "ann@example.com", "password": "pw-long-enough"},
                headers=p["anon"])
    jwt = r.json()["access_token"]
    rule = sc.post(f"/v1/projects/{p['pid']}/alert-rules", headers=p["h"],
                   json={"name": "errors", "metric": "error_rate_pct", "threshold": 0, "comparator": ">"}).json()
    flush(sapp)
    asleep(sc, sapp, p)

    calls = [(p["anon"], "anon"), (p["service"], "service_role"),
             ({**p["anon"], "Authorization": f"Bearer {jwt}"}, "authenticated"),
             ({"apikey": "not-a-key"}, "unauthenticated"), ({}, "unauthenticated")]
    for headers, _ in calls:
        r = sc.get(f"{b}/rest/v1/notes", headers=headers)
        assert r.status_code == 503 and "waking up" in r.json()["error"]["message"], r.text
    flush(sapp)
    waking = strata_logs(sc, p, level="waking")
    assert len(waking) == len(calls)
    assert sorted(e["attrs"]["role"] for e in waking) == sorted(role for _, role in calls)
    assert all(e["attrs"]["outcome"] == "waking" and e["attrs"]["status"] == 503 for e in waking)
    assert not strata_logs(sc, p, level="error")  # not 5xx errors
    # Counted apart: the request series (error rate, Reports) never see them.
    assert sum(x["count"] for x in series(sc, p, "strata.waking")) == len(calls)
    assert sum(x["errors"] for x in series(sc, p, "strata.requests")) == 0
    assert sum(x["errors"] for x in series(sc, p, "strata.rest")) == 0
    # The database wakes; the error-rate rule (any error at all) never fired.
    run(sapp, 5)
    assert sc.get(f"{b}/rest/v1/notes", headers=p["anon"]).status_code == 200
    flush(sapp)
    run(sapp, 2)
    got = next(x for x in sc.get(f"/v1/projects/{p['pid']}/alert-rules", headers=p["h"]).json()["items"]
               if x["id"] == rule["id"])
    assert got["state"] == "ok" and got["last_value"] == 0.0
    # Not a key or token in what was stored.
    assert jwt not in json.dumps(waking) and p["api"]["anon_key"] not in json.dumps(waking)


def test_only_the_wake_answer_is_a_wake_wait():
    """A request that waited for the wake and then failed otherwise is that failure."""
    from control_plane.strata import obs

    r = obs.Recorder()
    pid = "prj_" + "0" * 20
    r.observe(pid, "rest", "GET", "/p/x/rest/v1/t", 503, 1.0,
              {"outcome": "waking", "error": "the project's database is waking up"})
    r.observe(pid, "rest", "GET", "/p/x/rest/v1/t", 503, 1.0,
              {"outcome": "waking", "error": "the project's database can't be reached"})
    r.observe(pid, "mcp", "POST", "/p/x/mcp", 200, 1.0, {"outcome": "waking", "role": "agent"})
    assert [e["outcome"] for e in r.buf] == ["waking", None, None]


# ---- 8. a missing relation is a bad request ----------------------------------------------------------

@needs_pg
def test_a_missing_relation_in_a_query_is_400_undefined_table(sc, project):
    p = project
    r = sc.post(f"{p['base']}/pg/v1/query", json={"query": "select * from nope"}, headers=p["service"])
    assert r.status_code == 400, r.text
    e = r.json()["error"]
    assert e["code"] == "undefined_table" and 'relation "nope" does not exist' in e["message"]
    assert e["details"]["pg_code"] == "42P01" and e["next_step"]
    # REST still says a table it doesn't know is not found; an unknown function is still 404.
    assert sc.get(f"{p['base']}/rest/v1/nope", headers=p["service"]).status_code == 404
    r = sc.post(f"{p['base']}/pg/v1/query", json={"query": "select no_such_fn()"}, headers=p["service"])
    assert r.status_code == 404 and r.json()["error"]["details"]["pg_code"] == "42883"


# ---- 2. a rule and its alerts agree ----------------------------------------------------------------------

def _rule(client, dev, pid, **kw):
    r = client.post(f"/v1/projects/{pid}/alert-rules", headers=dev.h,
                    json={"name": "busy", "metric": "current_cu", "comparator": ">", "threshold": 0.5, **kw})
    assert r.status_code == 201, r.text
    return r.json()


def _alerts(client, dev, pid):
    return client.get(f"/v1/tenants/{dev.tenant_id}/alerts", params={"project_id": pid}, headers=dev.h).json()


def test_a_rule_is_firing_while_its_alert_is_open_and_recovery_resolves_it(client, dev, run, platform):
    from control_plane.models import AlertRule

    pid, _ = dev.create_project(run=run)
    rule = _rule(client, dev, pid)
    run()
    alert = next(a for a in _alerts(client, dev, pid)["items"] if a["kind"] == "metric")
    assert alert["state"] == "open" and alert["rule_id"] == rule["id"] and alert["resolved_at"] is None
    # Staging: the rule read OK while its alert was still open (the rule's state had been reset).
    with platform.sessions() as db:
        r = db.get(AlertRule, rule["id"])
        r.state, r.breaches = "ok", r.breaches + 1
        db.commit()
    got = client.get(f"/v1/projects/{pid}/alert-rules", headers=dev.h).json()["items"][0]
    assert got["state"] == "firing" and got["open_alerts"] == [alert["id"]]
    run()  # still breaching: the open alert stands, no second one
    assert [a["id"] for a in _alerts(client, dev, pid)["items"] if a["kind"] == "metric"] == [alert["id"]]
    # The metric recovers: the alert resolves itself, with the time, and the rule reads OK.
    client.post(f"/v1/projects/{pid}:suspend", headers=dev.h)
    run()
    got = client.get(f"/v1/projects/{pid}/alert-rules", headers=dev.h).json()["items"][0]
    assert got["state"] == "ok" and got["open_alerts"] == []
    full = client.get(f"/v1/alerts/{alert['id']}", headers=dev.h).json()
    assert full["state"] == "resolved" and full["resolved_at"]
    assert any(h["event"] == "cleared" for h in full["history"])
    listed = _alerts(client, dev, pid)
    assert listed["totals"] == {"open": 0, "acknowledged": 0, "resolved": 1}


def test_deleting_a_rule_resolves_its_open_alerts(client, dev, run):
    pid, _ = dev.create_project(run=run)
    rule = _rule(client, dev, pid)
    run()
    alert = next(a for a in _alerts(client, dev, pid)["items"] if a["kind"] == "metric")
    client.post(f"/v1/alerts/{alert['id']}/actions", json={"action": "acknowledge"}, headers=dev.h)
    assert client.delete(f"/v1/projects/{pid}/alert-rules/{rule['id']}", headers=dev.h).json() == {"deleted": True}
    full = client.get(f"/v1/alerts/{alert['id']}", headers=dev.h).json()
    assert full["state"] == "resolved" and full["history"][-1]["note"] == "rule deleted"


# ---- 3. a test alert ------------------------------------------------------------------------------------

def test_a_test_alert_is_info_marked_as_a_test_and_resolves_after_delivery(client, dev, run, receiver):
    hook, _ = _channels(client, dev, receiver)
    # A channel that only takes critical alerts still receives its test.
    crit = client.post(f"/v1/tenants/{dev.tenant_id}/notification-channels", headers=dev.h,
                       json={"kind": "webhook", "target": receiver.url + "/critical", "min_severity": "critical"}).json()
    for ch in (hook, crit):
        a = client.post(f"/v1/tenants/{dev.tenant_id}/notification-channels/{ch['id']}:test", headers=dev.h).json()
        run()
        full = client.get(f"/v1/alerts/{a['alert_id']}", headers=dev.h).json()
        assert full["kind"] == "test" and full["test"] and full["severity"] == "info"
        assert full["state"] == "resolved" and full["resolved_at"], full
        assert [d["state"] for d in full["deliveries"]] == ["delivered"]
    assert [r["json"]["alert"]["severity"] for r in receiver.on("/critical")] == ["info"]
    listed = client.get(f"/v1/tenants/{dev.tenant_id}/alerts", headers=dev.h).json()
    assert listed["totals"] == {"open": 0, "acknowledged": 0, "resolved": 0} and listed["tests"] == 2


def test_a_test_alert_that_cannot_be_delivered_resolves_too(client, dev, run, receiver):
    hook, _ = _channels(client, dev, receiver)
    receiver.fail_next = 100
    a = client.post(f"/v1/tenants/{dev.tenant_id}/notification-channels/{hook['id']}:test", headers=dev.h).json()
    # One pass per attempt, each past the longest retry wait, so every attempt is used up.
    for _ in range(notify.MAX_ATTEMPTS + 1):
        run()
        clock.advance(notify.BACKOFF_S * 2 ** notify.MAX_ATTEMPTS)
    full = client.get(f"/v1/alerts/{a['alert_id']}", headers=dev.h).json()
    assert full["deliveries"][0]["state"] == "failed" and full["state"] == "resolved"


# ---- 4. automatic operations ------------------------------------------------------------------------------

def test_automatic_pause_and_resume_can_be_hidden_and_are_counted(client, dev, run):
    pid, _ = dev.create_project(run=run)
    clock.advance(3600)
    run()  # idle: the controller pauses the endpoint
    ops = client.get(f"/v1/projects/{pid}/operations", headers=dev.h).json()
    auto = [o for o in ops["items"] if o["automatic"]]
    assert auto and {o["type"] for o in auto} <= {"resource.suspend", "resource.resume"}
    assert ops["automatic_hidden"] == 0
    # Resumed by a person: not automatic, so never hidden.
    ep = next(r for r in dev.resources(pid) if r["kind"] == "endpoint")
    assert client.post(f"/v1/projects/{pid}/resources/{ep['id']}:resume", headers=dev.h).status_code == 202
    run()
    shown = client.get(f"/v1/projects/{pid}/operations", params={"automatic": "false"}, headers=dev.h).json()
    assert shown["automatic_hidden"] == len(auto)
    assert not [o for o in shown["items"] if o["automatic"]]
    assert "resource.resume" in {o["type"] for o in shown["items"]} and "project.create" in {
        o["type"] for o in shown["items"]}


# ---- 5-7. the console's pure helpers, run in Node -------------------------------------------------------

def _js_function(src: str, name: str) -> str:
    """The text of `function name(...) {...}` in app.js (balanced braces)."""
    start = src.index(f"function {name}(")
    i, depth = src.index("{", start), 0
    for j in range(i, len(src)):
        depth += {"{": 1, "}": -1}.get(src[j], 0)
        if depth == 0:
            return src[start:j + 1]
    raise AssertionError(name)


def _node(code: str):
    node = shutil.which("node")
    if not node:
        pytest.skip("needs node")
    out = subprocess.run([node, "-e", code], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


def test_chart_ticks_never_repeat_and_are_integers_for_counts():
    src = APP_JS.read_text()
    fns = "\n".join(_js_function(src, n) for n in ("fmtNum", "niceStep", "niceTicks"))
    cases = [[0, True], [1, True], [2, True], [3, True], [4, True], [7, True], [13, True], [999, True],
             [0.3, False], [0.04, False], [1.7, False], [42.5, False], [12345, False]]
    got = _node(fns + f"\nconsole.log(JSON.stringify({json.dumps(cases)}.map(function (c) {{"
                      "const t = niceTicks(c[0], c[1]); return {top: c[0], max: t.max, ticks: t.ticks,"
                      " labels: t.ticks.map(function (v) { return fmtNum(v, t.digits); })}; })));")
    for g, (top, integral) in zip(got, cases):
        assert g["ticks"][0] == 0 and g["max"] >= max(top, 1) and g["max"] == g["ticks"][-1], g
        assert 2 <= len(g["ticks"]) <= 5, g
        assert len(set(g["labels"])) == len(g["labels"]), g  # 0, 0, 1, 1, 1 was the bug
        if integral:
            assert all(float(v).is_integer() for v in g["ticks"]), g
    assert next(g for g in got if g["top"] == 1)["labels"] == ["0", "1"]
    assert next(g for g in got if g["top"] == 3)["labels"] == ["0", "1", "2", "3"]


def test_the_header_says_the_database_is_sleeping_not_paused():
    src = APP_JS.read_text()
    fn = _js_function(src, "projectStateInfo")
    got = _node(fn + "\nconsole.log(JSON.stringify([projectStateInfo('suspended', false), "
                "projectStateInfo('suspended', true), projectStateInfo('ready', false), projectStateInfo('ready', true)]));")
    assert got[0] == {"label": "Database sleeping", "title": "Wakes on the next request", "kind": "info"}
    assert got[1]["label"] == "Database sleeping · Analytics active" and got[1]["title"] == "Wakes on the next request"
    assert got[2] is None and got[3] is None  # other states: the usual badge


def test_rest_storage_and_auth_are_built_in_on_the_engines_page():
    src = APP_JS.read_text()
    m = re.search(r"const BUILT_IN_ENGINES = (\{.*?\});", src, re.S)
    assert m, "BUILT_IN_ENGINES"
    built = _node("console.log(JSON.stringify(" + m.group(1) + "));")
    assert set(built) == {"data_api", "storage", "auth"} and all(v for v in built.values())
    assert "Built in — always on" in src
