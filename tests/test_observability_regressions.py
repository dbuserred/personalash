"""Observability and alerting regressions: each test failed before its fix.

  * a resolved alert's email says it resolved (with the time and the value at recovery);
  * deleting a project retires its alert rules and resolves their open alerts;
  * a sharded controller's notifications aren't starved by another cell's backlog;
  * latency percentiles stay within the published tolerance (12.5% + 0.5 ms);
  * OTLP log export doesn't skip entries that commit out of id order (Postgres);
  * an SMTP outage keeps notifications pending long enough for CPNotificationsStuck to fire;
  * csvlog times in a non-UTC log_timezone are converted, ambiguous zones refused;
  * a bad month on the availability report is a client error, not a 500;
  * Prometheus rules use exported metrics and labels, and `count(...) < N` alerts fire with no series.
"""
import dataclasses
import email
import re
import socket
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from control_plane import clock
from tests.conftest import DATABASE_URL
from tests.servers import Receiver, Smtp

ROOT = Path(__file__).resolve().parents[1]


def _closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture
def receiver():
    r = Receiver()
    yield r
    r.close()


@pytest.fixture
def smtp():
    s = Smtp()
    yield s
    s.close()


@pytest.fixture
def dead_smtp():
    """An SMTP relay that is down: nothing listens on its port."""
    return _closed_port()


@pytest.fixture
def settings(settings, request):
    extra = {"allow_private_webhooks": True}
    if "smtp" in request.fixturenames:
        extra.update(smtp_host="127.0.0.1", smtp_port=request.getfixturevalue("smtp").port)
    elif "dead_smtp" in request.fixturenames:
        extra.update(smtp_host="127.0.0.1", smtp_port=request.getfixturevalue("dead_smtp"))
    return dataclasses.replace(settings, **extra)


def _mail_channel(client, dev):
    dev.verify(client.app.state.platform)
    r = client.post(f"/v1/tenants/{dev.tenant_id}/notification-channels", headers=dev.h,
                    json={"kind": "email", "target": "oncall@example.com"})
    assert r.status_code == 201, r.text


def _subject(m):
    return email.message_from_string(m["data"])["Subject"]


# 1. The recovery ("resolved") email was indistinguishable from the "raised" one.
def test_bh2_resolved_email_says_resolved(client, dev, run, smtp):
    _mail_channel(client, dev)
    pid, _ = dev.create_project(run=run)
    client.post(f"/v1/projects/{pid}/alert-rules", headers=dev.h, json={
        "name": "busy", "metric": "current_cu", "comparator": ">", "threshold": 0.5})
    run()
    client.post(f"/v1/projects/{pid}:suspend", headers=dev.h)
    run()
    mails = [m for m in smtp.messages if "metric" in m["data"]]
    assert len(mails) == 2, [_subject(m) for m in mails]  # raised + resolved
    raised, resolved = _subject(mails[0]), _subject(mails[1])
    assert "resolved" in resolved.lower() or "recovered" in resolved.lower(), (raised, resolved)
    assert "resolved" not in raised.lower()
    body = email.message_from_string(mails[1]["data"]).get_payload(decode=True).decode()
    assert "Resolved:" in body and "Value at recovery:" in body, body
    assert "Action required" not in body


# 2. A rule on a deleted project left its alert open forever.
def test_bh2_deleting_project_resolves_its_rule_alerts(client, dev, run):
    pid, _ = dev.create_project(run=run)
    r = client.post(f"/v1/projects/{pid}/alert-rules", headers=dev.h, json={
        "name": "always", "metric": "current_cu", "comparator": ">=", "threshold": 0})
    assert r.status_code == 201, r.text
    run()
    open_ = [a for a in client.get(f"/v1/tenants/{dev.tenant_id}/alerts", headers=dev.h).json()["items"]
             if a["kind"] == "metric"]
    assert len(open_) == 1 and open_[0]["state"] == "open"
    d = client.delete(f"/v1/projects/{pid}", headers=dev.headers(key=uuid.uuid4().hex))
    assert d.status_code == 202, d.text
    run()
    clock.advance(3600)
    run()
    body = client.get(f"/v1/tenants/{dev.tenant_id}/alerts", headers=dev.h).json()
    metric = [a for a in body["items"] if a["kind"] == "metric"]
    assert metric[0]["state"] == "resolved", (metric[0]["state"], body["totals"])


def test_bh2_rule_of_an_already_deleted_project_has_its_alerts_resolved(client, dev, run, platform):
    """A project deleted before the fix: its rule is still live and its alert open. The next
    evaluation retires the rule and resolves the alert."""
    from control_plane.models import Alert, AlertRule, Project
    from control_plane.notify import evaluate_rules

    pid, _ = dev.create_project(run=run)
    client.post(f"/v1/projects/{pid}/alert-rules", headers=dev.h, json={
        "name": "always", "metric": "current_cu", "comparator": ">=", "threshold": 0})
    run()
    with platform.sessions() as db:
        db.get(Project, pid).deleted_at = clock.now()  # as the old finalize step left it
        db.commit()
        evaluate_rules(db)
        db.commit()
        rule = db.query(AlertRule).filter_by(project_id=pid).one()
        assert rule.deleted_at is not None
        alerts = db.query(Alert).filter(Alert.project_id == pid, Alert.kind == "metric").all()
        assert alerts and all(a.state == "resolved" for a in alerts)
        assert alerts[0].history[-1].get("note") == "project deleted"


# 3. A controller replica that owns a cell delivered nothing when 100 other-cell notifications were due first.
def test_bh2_tenant_filter_applied_before_limit(platform):
    from control_plane.models import Notification

    old = clock.now() - timedelta(minutes=10)
    with platform.sessions() as db:
        for i in range(100):
            db.add(Notification(tenant_id="tnt_other", alert_id=f"alr_x{i}", channel_id="nch_x", event="raised",
                                next_attempt_at=old, created_at=old + timedelta(seconds=i)))
        mine = Notification(tenant_id="tnt_mine", alert_id="alr_mine", channel_id="nch_gone", event="raised",
                            next_attempt_at=old, created_at=old + timedelta(minutes=5))
        db.add(mine)
        db.commit()
        mid = mine.id
        platform.notifier.deliver_due(db, platform.vault, tenant_filter=lambda t: t == "tnt_mine")
        db.commit()
        # Its alert and channel don't exist, so if it was looked at at all it becomes "failed".
        assert db.get(Notification, mid).state == "failed", "this cell's notification was never considered"
        # ... and the other cell's were left alone.
        assert db.query(Notification).filter_by(tenant_id="tnt_other", state="pending").count() == 100


# 4. Percentiles drifted a whole bucket (up to 25%), beyond the published 12.5% tolerance.
def test_bh2_percentile_within_published_tolerance():
    from control_plane.series import TOLERANCE, bucket, percentile

    exact = 84.8  # every request took 84.8 ms
    hist = {str(bucket(exact)): 100}
    for q in (0.5, 0.95, 0.99):
        got = percentile(hist, q)
        tol = TOLERANCE["relative"] * exact + TOLERANCE["absolute_ms"]
        assert abs(got - exact) <= tol, (q, got, exact, tol)


def test_bh2_percentile_tolerance_holds_across_every_bucket():
    from control_plane.series import TOLERANCE, bounds, bucket, percentile

    for i in range(0, 60):
        lo, hi = bounds(i)
        for exact in (lo + (hi - lo) * f for f in (0.001, 0.25, 0.5, 0.75, 1.0)):
            if exact <= 0 or bucket(exact) != i:
                continue
            tol = TOLERANCE["relative"] * exact + TOLERANCE["absolute_ms"]
            for q in (0.5, 0.95, 0.99):
                assert abs(percentile({str(i): 7}, q) - exact) <= tol, (i, exact, q)
                assert abs(percentile({str(i): 7}, q, exact) - exact) <= tol, (i, exact, q)


# 4b. ... which made a p95 rule fire although no request was slower than its threshold.
def test_bh2_p95_rule_does_not_fire_when_every_request_is_under_threshold(client, dev, run, platform):
    from control_plane.models import AlertRule
    from control_plane.notify import metric_value
    from control_plane.series import record

    pid, _ = dev.create_project(run=run)
    with platform.sessions() as db:
        record(db, tenant_id=dev.tenant_id, project_id=pid, metric="strata.requests", latencies_ms=[85.0] * 200)
        db.commit()
        rule = AlertRule(tenant_id=dev.tenant_id, project_id=pid, name="slow", metric="p95_latency_ms",
                         comparator=">", threshold=100.0)
        v = metric_value(db, rule)
    assert v <= 100.0, f"p95 reported {v} ms while every request took 85 ms"


# 5. OTLP log export lost rows that committed out of id order (needs Postgres: concurrent sessions).
@pytest.mark.skipif(not DATABASE_URL, reason="needs Postgres")
def test_bh2_otlp_log_export_loses_nothing_when_commits_interleave(client, dev, run, receiver, platform):
    from control_plane.models import Project
    from control_plane.observability import log

    pid, _ = dev.create_project(run=run)
    dev.verify(platform)
    exp = client.post(f"/v1/projects/{pid}/telemetry-exports", headers=dev.h,
                      json={"endpoint": receiver.url, "signals": ["logs"]}).json()
    client.post(f"/v1/projects/{pid}/telemetry-exports/{exp['id']}:flush", headers=dev.h)

    a = platform.sessions()
    b = platform.sessions()
    region = a.get(Project, pid).region
    # Writer A (e.g. one API process's log flush) takes the lower id but commits later.
    log(a, tenant_id=dev.tenant_id, project_id=pid, region=region, service="x", message="slow-writer-entry")
    a.flush()
    log(b, tenant_id=dev.tenant_id, project_id=pid, region=region, service="x", message="fast-writer-entry")
    b.commit()
    client.post(f"/v1/projects/{pid}/telemetry-exports/{exp['id']}:flush", headers=dev.h)
    a.commit()
    a.close(), b.close()
    for _ in range(3):
        client.post(f"/v1/projects/{pid}/telemetry-exports/{exp['id']}:flush", headers=dev.h)
    exported = [r["body"]["stringValue"] for req in receiver.on("/v1/logs") for rl in req["json"]["resourceLogs"]
                for sl in rl["scopeLogs"] for r in sl["logRecords"]]
    assert "fast-writer-entry" in exported
    assert "slow-writer-entry" in exported, "a committed log entry was never exported"
    ids = [a["value"]["intValue"] for req in receiver.on("/v1/logs") for rl in req["json"]["resourceLogs"]
           for sl in rl["scopeLogs"] for r in sl["logRecords"] for a in r["attributes"] if a["key"] == "cp.log_id"]
    assert len(ids) == len(set(ids)), "an entry was exported twice"


def test_bh2_otlp_log_export_settles_and_sends_nothing_twice(client, dev, run, receiver, platform):
    """The re-scan window is bounded: once entries are older than the settle time the floor moves
    past them and the set of sent ids empties; nothing is ever sent twice."""
    from control_plane.models import Project, TelemetryExport
    from control_plane.observability import log

    pid, _ = dev.create_project(run=run)
    dev.verify(platform)
    exp = client.post(f"/v1/projects/{pid}/telemetry-exports", headers=dev.h,
                      json={"endpoint": receiver.url, "signals": ["logs"]}).json()
    flush = f"/v1/projects/{pid}/telemetry-exports/{exp['id']}:flush"
    with platform.sessions() as db:
        region = db.get(Project, pid).region
        for i in range(5):
            log(db, tenant_id=dev.tenant_id, project_id=pid, region=region, service="x", message=f"entry-{i}")
        db.commit()
    client.post(flush, headers=dev.h)
    client.post(flush, headers=dev.h)
    with platform.sessions() as db:
        wm = db.get(TelemetryExport, exp["id"]).watermarks
        assert wm["logs_recent"], wm  # still within the settle window
    clock.advance(platform.settings.telemetry_log_settle_s + 1)
    client.post(flush, headers=dev.h)
    with platform.sessions() as db:
        wm = db.get(TelemetryExport, exp["id"]).watermarks
        assert wm["logs_recent"] == [] and wm["logs_floor"] == wm["logs"], wm
    ids = [a["value"]["intValue"] for req in receiver.on("/v1/logs") for rl in req["json"]["resourceLogs"]
           for sl in rl["scopeLogs"] for r in sl["logRecords"] for a in r["attributes"] if a["key"] == "cp.log_id"]
    assert len(ids) == len(set(ids)) and len(ids) >= 5


# 6. An SMTP outage dropped every alert email before CPNotificationsStuck could fire.
def test_bh2_smtp_outage_is_visible_to_cpnotificationsstuck(client, dev, run, platform, dead_smtp):
    from control_plane.metrics import collect

    dev.verify(platform)
    ch = client.post(f"/v1/tenants/{dev.tenant_id}/notification-channels", headers=dev.h,
                     json={"kind": "email", "target": "oncall@example.com"})
    assert ch.status_code == 201, ch.text
    a = client.post(f"/v1/tenants/{dev.tenant_id}/notification-channels/{ch.json()['id']}:test", headers=dev.h)
    assert a.status_code == 202, a.text
    worst = 0.0
    for _ in range(40):  # 20 minutes of controller passes, relay down throughout
        run()
        m = re.search(r"^cp_notification_oldest_pending_age_seconds (\S+)$", collect(platform), re.M)
        worst = max(worst, float(m.group(1)))
        clock.advance(30)
    d = client.get(f"/v1/alerts/{a.json()['alert_id']}", headers=dev.h).json()["deliveries"][0]
    # CPNotificationsStuck: max(cp_notification_oldest_pending_age_seconds) > 900 for 10m.
    assert worst > 900, (f"oldest pending age peaked at {worst:.0f}s; the notification was given up as "
                         f"{d['state']} after {d['attempts']} attempts ({d['last_error']}), so the alert never fires")


def test_bh2_failed_alert_emails_are_exported_for_cpnotificationsfailing(client, dev, run, platform, dead_smtp):
    """Once an email is given up, cp_notifications_failed_recent{kind="email"} says so (the series
    CPNotificationsFailing watches), and it is there, at 0, before any failure."""
    from control_plane.metrics import collect

    def failed_emails():
        m = re.search(r'^cp_notifications_failed_recent\{kind="email"\} (\S+)$', collect(platform), re.M)
        return float(m.group(1))

    dev.verify(platform)
    ch = client.post(f"/v1/tenants/{dev.tenant_id}/notification-channels", headers=dev.h,
                     json={"kind": "email", "target": "oncall@example.com"})
    assert failed_emails() == 0
    client.post(f"/v1/tenants/{dev.tenant_id}/notification-channels/{ch.json()['id']}:test", headers=dev.h)
    for _ in range(80):  # 40 minutes: past the last attempt
        run()
        clock.advance(30)
    assert failed_emails() == 1
    clock.advance(16 * 60)
    assert failed_emails() == 0  # only the last 15 minutes


# 7. ship-logs from a Postgres whose log_timezone isn't UTC filed entries at the wrong time.
def test_bh2_logship_non_utc_log_time():
    from control_plane.logship import parse

    line = ('2026-11-22 10:00:01.123 CET,"u","b_0123456789abcdef0123",42,"10.0.0.1:5000",abc.1,3,"INSERT",'
            '2026-11-22 09:59:00 CET,3/7,0,ERROR,23505,"boom",,,,,,"",,,"psql","client backend",,0\n')
    e = parse(line)[0]
    at = clock.as_utc(datetime.fromisoformat(e["at"]))  # what /v1/dataplane/logs stores
    assert at == datetime(2026, 11, 22, 9, 0, 1, 123000, tzinfo=timezone.utc), e["at"]


def test_bh2_logship_numeric_offsets_and_ambiguous_zones():
    from control_plane.logship import UnknownLogTimezone, log_time

    assert log_time("2026-11-22 10:00:01.123 +03") == datetime(2026, 11, 22, 7, 0, 1, 123000, tzinfo=timezone.utc)
    assert log_time("2026-11-22 10:00:01.000 -0330") == datetime(2026, 11, 22, 13, 30, 1, tzinfo=timezone.utc)
    assert log_time("2026-07-01 12:00:00.000 CEST") == datetime(2026, 7, 1, 10, 0, tzinfo=timezone.utc)
    assert log_time("2026-07-01 12:00:00.000 UTC") == datetime(2026, 7, 1, 12, 0, tzinfo=timezone.utc)
    with pytest.raises(UnknownLogTimezone, match="log_timezone = 'UTC'"):
        log_time("2026-07-01 12:00:00.000 CST")  # US Central or China: refused, not guessed


# 8. An invalid month on the availability report was a 500; it is a 422 like the rest of the API.
def test_bh2_availability_bad_month_is_400(app, admin):
    from fastapi.testclient import TestClient

    with TestClient(app, raise_server_exceptions=False) as c:
        for month in ("2026-13", "2026-00", "2026-1", "nope", "0000-01"):
            r = c.get("/v1/platform/availability", params={"month": month}, headers=admin)
            assert r.status_code == 422, (month, r.status_code, r.text[:200])
            assert r.json()["error"]["code"] == "invalid_request", r.text
        assert c.get("/v1/platform/availability", params={"month": "2026-12"}, headers=admin).status_code == 200


# 9. Prometheus rules vs what control_plane/metrics.py exports (static: promtool runs the scenarios in CI).
RULES = sorted((ROOT / "deploy/monitoring/rules").glob("*.yaml"))


def _rules():
    for f in RULES:
        for g in yaml.safe_load(f.read_text())["groups"]:
            for r in g["rules"]:
                yield r


def _exported_labels():
    src = (ROOT / "control_plane/metrics.py").read_text()
    out = {}
    for m in re.finditer(r'out\.metric\(\s*"(cp_[a-z_]+)"(.*?)\)\n', src, re.S):
        labels = set(re.findall(r",\s*([a-z_]+)=", m.group(2))) | set(re.findall(r'\{"([a-z_]+)":', m.group(2)))
        out.setdefault(m.group(1), set()).update(labels)
    return out


def test_bh2_rule_metric_names_and_labels_exist():
    exported = _exported_labels()
    for r in _rules():
        for name, matchers in re.findall(r"\b(cp_[a-z_]+)\b(\{[^}]*\})?", r["expr"]):
            assert name in exported or name in ("cp_drill_last_pass_timestamp_seconds",
                                                 "cp_restore_drill_last_success_timestamp"), name
            for label in re.findall(r"([a-z_]+)\s*=~?", matchers or ""):
                assert label in exported.get(name, set()), (r.get("alert") or r.get("record"), name, label)


def test_bh2_count_threshold_alerts_fire_with_no_series():
    """`count(sel) < N` with no matching series evaluates to nothing; it needs an absent() arm."""
    offenders = []
    for r in _rules():
        if "alert" not in r:
            continue
        for sel in re.findall(r"count\(\s*([a-z_:]+(?:\{[^}]*\})?)[^)]*\)\s*<\s*\d+", r["expr"]):
            name = re.match(r"[a-z_:]+", sel).group(0)
            if f"absent({name}" not in r["expr"].replace(" ", ""):
                offenders.append((r["alert"], sel))
    assert not offenders, offenders


def test_bh2_empty_case_scenarios_exist_for_the_fixed_alerts():
    """promtool (CI) checks the alerts that used to stay silent with no series, and the new one."""
    scenarios = yaml.safe_load((ROOT / "deploy/monitoring/tests/scenarios.yaml").read_text())

    def fired_without(alert, metric):
        return any(alert in (sc.get("fires") or {}) and not any(k.startswith(metric) for k in sc["series"])
                   for sc in scenarios)

    assert fired_without("EngineInstancesNotReady", "kube_pod_status_ready")
    assert fired_without("CPRecoveryDrillsStale", "cp_drill_last_pass_timestamp_seconds")
    assert any(sc.get("series", {}).get('kube_pod_status_ready{namespace="cp",pod="engine-1",condition="true"}')
               == "0x10" and "EngineInstancesNotReady" in (sc.get("fires") or {}) and
               all(v == "0x10" for v in sc["series"].values()) for sc in scenarios)
    assert any("CPNotificationsFailing" in (sc.get("fires") or {}) for sc in scenarios)
