"""Alert delivery (OBS-04), OpenTelemetry export (OBS-05) and compliance reports (CMP-06)."""
import base64
import dataclasses
import hashlib
import hmac
import json

import pytest

from control_plane import clock
from control_plane.config import Settings
from tests.conftest import auth
from tests.servers import Receiver, Smtp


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
def settings(settings, smtp):
    """Email through the local relay; webhooks and collectors may be on localhost here."""
    return dataclasses.replace(settings, smtp_host="127.0.0.1", smtp_port=smtp.port, allow_private_webhooks=True)


def _channels(client, dev, receiver):
    dev.verify(client.app.state.platform)
    hook = client.post(f"/v1/tenants/{dev.tenant_id}/notification-channels", headers=dev.h,
                       json={"kind": "webhook", "target": receiver.url + "/alerts"})
    mail = client.post(f"/v1/tenants/{dev.tenant_id}/notification-channels", headers=dev.h,
                       json={"kind": "email", "target": "oncall@example.com"})
    assert hook.status_code == mail.status_code == 201, (hook.text, mail.text)
    assert hook.json()["signing_secret"].startswith("whsec_") and "signing_secret" not in mail.json()
    return hook.json(), mail.json()


def _verify(req, secret):
    expected = "sha256=" + hmac.new(secret.encode(), req["headers"]["x-cp-timestamp"].encode() + b"." + req["raw"],
                                    hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, req["headers"]["x-cp-signature"])


# ---- OBS-04 ---------------------------------------------------------------------------------------------

def test_threshold_alert_and_cap_alert_reach_webhook_and_email_in_time(client, dev, run, receiver, smtp):
    """OBS-04 acceptance: a threshold alert and a cap alert each reach the configured destination
    within the published time."""
    hook, _ = _channels(client, dev, receiver)
    target = client.get("/v1/alerting").json()["delivery_target_s"]
    pid, _ = dev.create_project(run=run)
    client.patch(f"/v1/projects/{pid}", json={"idle_window_s": 10 ** 6}, headers=dev.h)
    rule = client.post(f"/v1/projects/{pid}/alert-rules", headers=dev.h, json={
        "name": "compute in use", "metric": "current_cu", "comparator": ">", "threshold": 0.5,
        "severity": "warning"})
    assert rule.status_code == 201, rule.text
    run()

    metric = [r for r in receiver.on("/alerts") if r["json"]["alert"]["kind"] == "metric"]
    assert len(metric) == 1 and _verify(metric[0], hook["signing_secret"])
    body = metric[0]["json"]
    assert body["event"] == "alert.raised" and body["alert"]["project_id"] == pid
    assert "current_cu" in body["alert"]["reason"]
    mails = [m for m in smtp.messages if "metric" in m["data"]]
    assert mails and mails[0]["to"] == ["oncall@example.com"]

    # Cap alert at 80% of the free plan's compute cap.
    clock.advance(0.85 * 50 * 3600)
    run()
    cap = [r for r in receiver.on("/alerts") if r["json"]["alert"]["kind"] == "cap"]
    assert cap and "80%" in cap[0]["json"]["alert"]["reason"]
    assert any("[WARNING] cap:" in m["data"] for m in smtp.messages)
    for a in client.get(f"/v1/tenants/{dev.tenant_id}/alerts", headers=dev.h).json()["items"]:
        full = client.get(f"/v1/alerts/{a['id']}", headers=dev.h).json()
        delivered = [d for d in full["deliveries"] if d["state"] == "delivered"]
        assert len(delivered) == 2 and all(d["latency_s"] <= target for d in delivered), full
    # Repeated passes do not deliver again.
    n = len(receiver.requests)
    run()
    assert len(receiver.requests) == n


def test_failed_deployment_alert_lifecycle_and_full_read_back(client, dev, run, platform, receiver):
    """OBS-04 acceptance: an alert raised by a failed deployment can be acknowledged, assigned, resolved
    and read back in full afterwards."""
    _channels(client, dev, receiver)
    pid, _ = dev.create_project(run=run)
    platform.registry.get("auth").fail_next[pid] = "boom"
    client.post(f"/v1/projects/{pid}/services", json={"service": "auth"}, headers=dev.h)
    run()
    alert = next(a for a in client.get(f"/v1/tenants/{dev.tenant_id}/alerts", headers=dev.h).json()["items"]
                 if a["kind"] == "deployment_failed")
    for body in ({"action": "acknowledge"}, {"action": "assign", "assignee_id": dev.user_id},
                 {"action": "resolve", "note": "fixed the config"}):
        assert client.post(f"/v1/alerts/{alert['id']}/actions", json=body, headers=dev.h).status_code == 200
    full = client.get(f"/v1/alerts/{alert['id']}", headers=dev.h).json()
    assert full["state"] == "resolved" and full["assignee_id"] == dev.user_id and full["action_required"]
    events = [h["event"] for h in full["history"]]
    assert events[0] == "raised" and events[-3:] == ["acknowledge", "assign", "resolve"]
    assert events.count("notified") == 2 and {d["state"] for d in full["deliveries"]} == {"delivered"}
    assert full["history"][-1]["note"] == "fixed the config"


def test_failed_deliveries_are_retried_with_backoff_and_recorded(client, dev, run, receiver):
    hook, _ = _channels(client, dev, receiver)
    receiver.fail_next = 2
    a = client.post(f"/v1/tenants/{dev.tenant_id}/notification-channels/{hook['id']}:test", headers=dev.h).json()
    run()
    d = [x for x in client.get(f"/v1/alerts/{a['alert_id']}", headers=dev.h).json()["deliveries"]
         if x["channel_id"] == hook["id"]][0]
    assert d["state"] == "pending" and d["attempts"] == 1 and "503" in d["last_error"]
    clock.advance(16)
    run()
    clock.advance(31)
    run()
    d = [x for x in client.get(f"/v1/alerts/{a['alert_id']}", headers=dev.h).json()["deliveries"]
         if x["channel_id"] == hook["id"]][0]
    assert d["state"] == "delivered" and d["attempts"] == 3 and d["last_error"] is None


def test_metric_alert_clears_when_the_metric_recovers(client, dev, run, receiver):
    _channels(client, dev, receiver)
    pid, _ = dev.create_project(run=run)
    client.post(f"/v1/projects/{pid}/alert-rules", headers=dev.h, json={
        "name": "busy", "metric": "current_cu", "comparator": ">", "threshold": 0.5})
    run()
    client.post(f"/v1/projects/{pid}:suspend", headers=dev.h)
    run()
    rule = client.get(f"/v1/projects/{pid}/alert-rules", headers=dev.h).json()["items"][0]
    assert rule["state"] == "ok" and rule["last_value"] == 0
    metric = [a for a in client.get(f"/v1/tenants/{dev.tenant_id}/alerts", headers=dev.h).json()["items"]
              if a["kind"] == "metric"]
    assert metric[0]["state"] == "resolved" and metric[0]["history"][-1]["event"] in ("cleared", "notified")
    assert [r["json"]["event"] for r in receiver.on("/alerts")] == ["alert.raised", "alert.resolved"]


def test_incidents_alert_every_affected_tenant(client, signup, run, admin, receiver):
    a, b = signup(region="us-east-1"), signup(region="us-west-2")
    _channels(client, a, receiver)
    a.create_project(run=run)
    b.create_project(run=run, region="us-west-2")
    out = client.post("/v1/platform/incidents", json={"region": "us-east-1", "title": "elevated latency"},
                      headers=admin).json()
    assert out["projects_alerted"] == 1
    run()
    assert [r["json"]["alert"]["kind"] for r in receiver.on("/alerts")] == ["incident"]
    assert not [x for x in client.get(f"/v1/tenants/{b.tenant_id}/alerts", headers=b.h).json()["items"]
                if x["kind"] == "incident"]


def test_channels_need_an_administrator_and_a_safe_target(client, dev):
    from control_plane.notify import validate_target
    from control_plane import errors

    member = client.post(f"/v1/tenants/{dev.tenant_id}/members", headers=dev.h,
                         json={"email": "m@example.com", "name": "M", "role": "member"}).json()
    assert client.post(f"/v1/tenants/{dev.tenant_id}/notification-channels", headers=auth(member["token"]),
                       json={"kind": "email", "target": "x@example.com"}).status_code == 403
    assert client.post(f"/v1/tenants/{dev.tenant_id}/notification-channels", headers=dev.h,
                       json={"kind": "email", "target": "not-an-address"}).status_code == 422
    strict = Settings()
    for url in ("http://example.com/hook", "https://127.0.0.1/hook", "https://10.0.0.5/x", "https://169.254.169.254/"):
        with pytest.raises(errors.InvalidRequest):
            validate_target("webhook", url, strict)


# ---- OBS-05 ---------------------------------------------------------------------------------------------

def _attrs(item):
    out = {}
    for a in item.get("attributes", []):
        v = a["value"]
        out[a["key"]] = next(iter(v.values()))
    return out


def test_telemetry_exports_to_an_otlp_collector_and_matches_the_console(client, dev, run, receiver):
    """OBS-05 acceptance: export a project's telemetry to an external collector and match it with the
    console view."""
    pid, _ = dev.create_project(run=run)
    client.get(f"/v1/projects/{pid}/resources/res_00000000000000000000", headers=dev.h)  # a 404 in the logs
    dev.verify(client.app.state.platform)
    exp = client.post(f"/v1/projects/{pid}/telemetry-exports", headers=dev.h, json={
        "endpoint": receiver.url, "headers": {"x-api-key": "collector-secret"}})
    assert exp.status_code == 201, exp.text
    assert "collector-secret" not in exp.text and exp.json()["protocol"] == "otlp/http+json"
    out = client.post(f"/v1/projects/{pid}/telemetry-exports/{exp.json()['id']}:flush", headers=dev.h).json()
    assert out["sent"]["logs"] and out["sent"]["spans"] and out["sent"]["metrics"]
    assert all(r["headers"]["x-api-key"] == "collector-secret" for r in receiver.requests)

    # Logs: the same entries the console shows.
    exported = [rec for req in receiver.on("/v1/logs") for rl in req["json"]["resourceLogs"]
                for sl in rl["scopeLogs"] for rec in sl["logRecords"]]
    res_attrs = _attrs(receiver.on("/v1/logs")[0]["json"]["resourceLogs"][0]["resource"])
    assert res_attrs["cp.project_id"] == pid and res_attrs["service.name"] == "control-plane"
    console = client.get(f"/v1/projects/{pid}/logs", headers=dev.h, params={"limit": 1000}).json()["items"]
    exported_msgs = sorted(r["body"]["stringValue"] for r in exported)
    console_msgs = sorted(e["message"] for e in console if e["at"] <= max(
        e2["at"] for e2 in console))  # the console may show the flush request itself, logged after export
    assert set(exported_msgs) <= set(console_msgs) and len(exported_msgs) >= len(console_msgs) - 2
    assert any(r["severityText"] == "WARN" and "-> 404" in r["body"]["stringValue"] for r in exported)

    # Metrics: the console's values.
    metrics = {m["name"]: m for req in receiver.on("/v1/metrics") for rm in req["json"]["resourceMetrics"]
               for sm in rm["scopeMetrics"] for m in sm["metrics"]}
    view = client.get(f"/v1/projects/{pid}/metrics", headers=dev.h).json()
    cu = {_attrs(p)["cp.resource_id"]: p["asDouble"] for p in metrics["cp.resource.current_cu"]["gauge"]["dataPoints"]}
    assert cu == {r["id"]: r["current_cu"] for r in view["resources"]}
    usage = {(_attrs(p)["cp.service"], _attrs(p)["cp.unit"]): p["asDouble"]
             for p in metrics["cp.usage.quantity"]["sum"]["dataPoints"]}
    assert usage == {(line["service"], line["unit"]): line["quantity"] for line in view["usage"]["lines"]}

    # Traces: one span per finished operation.
    spans = [s for req in receiver.on("/v1/traces") for rs in req["json"]["resourceSpans"]
             for ss in rs["scopeSpans"] for s in ss["spans"]]
    ops = client.get(f"/v1/projects/{pid}/operations", headers=dev.h).json()["items"]
    assert sorted(s["name"] for s in spans) == sorted(o["type"] for o in ops if o["finished_at"])
    assert all(len(s["traceId"]) == 32 and len(s["spanId"]) == 16 for s in spans)

    # Nothing is exported twice.
    before = len(exported)
    run()
    again = [rec for req in receiver.on("/v1/logs") for rl in req["json"]["resourceLogs"]
             for sl in rl["scopeLogs"] for rec in sl["logRecords"]]
    ids = [_attrs(r)["cp.log_id"] for r in again]
    assert len(ids) == len(set(ids)) and len(again) >= before


def test_collector_outage_delays_export_and_loses_nothing(client, dev, run, receiver):
    pid, _ = dev.create_project(run=run)
    dev.verify(client.app.state.platform)
    exp = client.post(f"/v1/projects/{pid}/telemetry-exports", headers=dev.h,
                      json={"endpoint": receiver.url, "signals": ["logs"]}).json()
    receiver.fail_next = 100
    run()
    listed = client.get(f"/v1/projects/{pid}/telemetry-exports", headers=dev.h).json()["items"][0]
    assert "503" in listed["last_error"] and not receiver.on("/v1/logs")
    receiver.fail_next = 0
    client.post(f"/v1/projects/{pid}/telemetry-exports/{exp['id']}:flush", headers=dev.h)
    exported = {r["body"]["stringValue"] for req in receiver.on("/v1/logs") for rl in req["json"]["resourceLogs"]
                for sl in rl["scopeLogs"] for r in sl["logRecords"]}
    assert "project is ready: Postgres is query-ready" in exported


def test_telemetry_export_needs_an_owner(client, dev, run, receiver):
    pid, _ = dev.create_project(run=run)
    si = client.post(f"/v1/projects/{pid}/service-identities", json={"name": "ci"}, headers=dev.h).json()
    r = client.post(f"/v1/projects/{pid}/telemetry-exports", headers=auth(si["token"]),
                    json={"endpoint": receiver.url})
    assert r.status_code == 403


# ---- CMP-06 ---------------------------------------------------------------------------------------------

def test_administrator_downloads_latest_report_and_own_audit_export(client, signup, run, admin):
    """CMP-06 acceptance: an administrator downloads the latest report and a filtered audit export for
    their tenant only."""
    a, b = signup(), signup()
    a.create_project(run=run)
    b.create_project(run=run)
    old = b"%PDF-1.7 soc2 2025"
    new = b"%PDF-1.7 soc2 2026"
    for content, period in ((old, "2024-10-01/2025-09-30"), (new, "2025-10-01/2026-09-30")):
        r = client.post("/v1/platform/compliance/reports", headers=admin, json={
            "framework": "soc2", "title": "SOC 2 Type II", "period": period, "filename": "soc2.pdf",
            "content_base64": base64.b64encode(content).decode()})
        assert r.status_code == 201
    assert client.post("/v1/platform/compliance/reports", headers=a.h, json={
        "framework": "soc2", "title": "x", "period": "x", "filename": "x.pdf",
        "content_base64": ""}).status_code == 403

    listed = client.get(f"/v1/tenants/{a.tenant_id}/compliance/reports", headers=a.h).json()["items"]
    soc2 = [x for x in listed if x["framework"] == "soc2"]
    assert len(soc2) == 1 and soc2[0]["period"] == "2025-10-01/2026-09-30"
    got = client.get(f"/v1/tenants/{a.tenant_id}/compliance/reports/{soc2[0]['id']}/download", headers=a.h)
    assert got.content == new and got.headers["x-content-sha256"] == hashlib.sha256(new).hexdigest()
    controls = client.get(f"/v1/tenants/{a.tenant_id}/compliance/reports/controls/download", headers=a.h).json()
    assert controls["controls"] and controls["for_tenant"] == a.tenant_id

    export = client.get(f"/v1/tenants/{a.tenant_id}/audit/export", headers=a.h,
                        params={"action": "project.create"})
    rows = [json.loads(line) for line in export.text.splitlines()]
    assert rows and {r["tenant_id"] for r in rows} == {a.tenant_id} and {r["action"] for r in rows} == \
        {"project.create"}
    assert client.get(f"/v1/tenants/{b.tenant_id}/audit/export", headers=a.h).status_code == 404
    assert client.get(f"/v1/tenants/{b.tenant_id}/compliance/reports", headers=a.h).status_code == 404
    downloads = client.get(f"/v1/tenants/{a.tenant_id}/audit", headers=a.h,
                           params={"action": "compliance.report.download"}).json()["items"]
    assert len(downloads) == 2


def test_reports_need_a_tenant_administrator(client, dev):
    member = client.post(f"/v1/tenants/{dev.tenant_id}/members", headers=dev.h,
                         json={"email": "m@example.com", "name": "M", "role": "member"}).json()
    assert client.get(f"/v1/tenants/{dev.tenant_id}/compliance/reports",
                      headers=auth(member["token"])).status_code == 403
