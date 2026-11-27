"""Alert integrations: Slack, Microsoft Teams, ServiceNow, Freshservice and Jira Service Management
(control_plane/integrations.py), delivered through the alert pipeline (control_plane/notify.py).

No real network: tests/vendors.py stands in for every vendor, and a router sends the platform's
calls to the vendors' hosts there (still https-only and private-address-free on the platform side).
"""
import base64
import dataclasses
import logging
import socket

import pytest
from sqlalchemy import select

from control_plane import clock, errors, integrations, notify, outbound
from control_plane.config import Settings
from tests.conftest import auth
from tests.vendors import FakeVendors

PUBLIC = "https://strata.example.com"
SLACK_URL = "https://hooks.slack.com/services/T0000AAAA/B0000BBBB/abcdefSECRETslack123"
BOT_TOKEN = "xoxb-1111-2222-SECRETbottoken"
TEAMS_URL = ("https://prod-12.westus.logic.azure.com:443/workflows/abc123/triggers/manual/paths/invoke"
             "?api-version=2016-06-01&sp=%2Ftriggers%2Fmanual%2Frun&sv=1.0&sig=SECRETteamsSig")
CHANNELS = {
    "slack": {"secrets": {"url": SLACK_URL}},
    "slack_bot": {"config": {"channel": "C0123ABCD"}, "secrets": {"token": BOT_TOKEN}},
    "teams": {"secrets": {"url": TEAMS_URL}},
    "servicenow": {"config": {"instance": "acme", "username": "strata.integration"},
                   "secrets": {"password": "SECRETsnPassword"}},
    "freshservice": {"config": {"domain": "https://acme.freshservice.com/", "requester_email": "ops@example.com"},
                     "secrets": {"api_key": "SECRETfsApiKey"}},
    "jira": {"config": {"site": "acme.atlassian.net", "email": "bot@example.com", "project_key": "ops",
                        "issue_type": "[System] Incident"}, "secrets": {"api_token": "SECRETjiraToken"}},
}
SECRETS = ["abcdefSECRETslack123", "SECRETbottoken", "SECRETteamsSig", "SECRETsnPassword", "SECRETfsApiKey",
           "SECRETjiraToken"]


@pytest.fixture
def settings(settings):
    return dataclasses.replace(settings, public_url=PUBLIC)


@pytest.fixture
def vendors(monkeypatch):
    v = FakeVendors()
    monkeypatch.setattr(outbound, "request", v.route(outbound.request))
    yield v
    v.close()


@pytest.fixture
def owner(dev, platform):
    return dev.verify(platform)


def add(client, dev, kind, **extra):
    r = client.post(f"/v1/tenants/{dev.tenant_id}/notification-channels", headers=dev.h,
                    json={"kind": kind, **CHANNELS[kind], **extra})
    assert r.status_code == 201, r.text
    return r.json()


def fire(platform, dev, *, project_id=None, severity="critical", reason="replication lag is 40s"):
    from control_plane.observability import raise_alert

    with platform.sessions() as db:
        a = raise_alert(db, tenant_id=dev.tenant_id, kind="incident", severity=severity, reason=reason,
                        action_required="Check the replica.", project_id=project_id)
        db.commit()
        return a.id


def act(client, dev, alert_id, action, **kw):
    r = client.post(f"/v1/alerts/{alert_id}/actions", json={"action": action, **kw}, headers=dev.h)
    assert r.status_code == 200, r.text


def alert(client, dev, alert_id):
    return client.get(f"/v1/alerts/{alert_id}", headers=dev.h).json()


def deliveries(client, dev, alert_id, channel_id):
    return [d for d in alert(client, dev, alert_id)["deliveries"] if d["channel_id"] == channel_id]


def basic(user, password):
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


def _busy_rule(client, dev, run):
    pid, _ = dev.create_project(run=run)
    client.patch(f"/v1/projects/{pid}", json={"idle_window_s": 10 ** 6}, headers=dev.h)
    r = client.post(f"/v1/projects/{pid}/alert-rules", headers=dev.h, json={
        "name": "compute busy", "metric": "current_cu", "comparator": ">", "threshold": 0, "severity": "warning"})
    assert r.status_code == 201, r.text
    return pid


# ---- message shapes ---------------------------------------------------------------------------------

def test_slack_webhook_posts_block_kit_when_a_rule_fires_and_when_it_recovers(client, owner, run, vendors):
    ch = add(client, owner, "slack")
    assert ch["target"] == "hooks.slack.com/services/T0000AAAA/B0000BBBB/****" and ch["credentials_stored"]
    pid = _busy_rule(client, owner, run)
    run()
    (raised,) = vendors.on("slack")
    assert raised["host"] == "hooks.slack.com" and raised["path"] == "/services/T0000AAAA/B0000BBBB/abcdefSECRETslack123"
    msg = raised["json"]
    blocks = msg["blocks"]
    assert msg["text"].startswith("[WARNING] compute busy")
    assert blocks[0] == {"type": "header", "text": {"type": "plain_text", "text": "[WARNING] compute busy",
                                                    "emoji": False}}
    fields = {f["text"].split("\n")[0].strip("*"): f["text"].split("\n", 1)[1]
              for f in next(b for b in blocks if b.get("fields"))["fields"]}
    assert fields["Severity"] == "Warning" and pid in fields["Project"]
    assert fields["Threshold"] == "&gt; 0" and fields["Value"].endswith("(current_cu)") and "UTC" in fields["Started"]
    button = next(b for b in blocks if b["type"] == "actions")["elements"][0]
    assert button["url"] == f"{PUBLIC}/dashboard/org/{owner.tenant_id}/project/{pid}/alerts"

    client.post(f"/v1/projects/{pid}:suspend", headers=owner.h)
    run()
    resolved = vendors.on("slack")[1]["json"]
    assert resolved["blocks"][0]["text"]["text"] == "Resolved: compute busy"
    fields = [f["text"] for f in next(b for b in resolved["blocks"] if b.get("fields"))["fields"]]
    assert any(f.startswith("*Value at recovery*\n0 ") for f in fields) and any(f.startswith("*Resolved*") for f in fields)
    run()
    assert len(vendors.on("slack")) == 2


def test_slack_bot_posts_with_the_token_and_replies_in_the_alerts_thread(client, owner, run, platform, vendors):
    add(client, owner, "slack_bot")
    aid = fire(platform, owner)
    run()
    (first,) = vendors.on("slack_bot")
    assert first["path"] == "/api/chat.postMessage" and first["headers"]["authorization"] == f"Bearer {BOT_TOKEN}"
    assert first["json"]["channel"] == "C0123ABCD" and first["json"]["blocks"][0]["type"] == "header"
    assert "thread_ts" not in first["json"]
    act(client, owner, aid, "resolve", note="replica caught up")
    run()
    second = vendors.on("slack_bot")[1]["json"]
    assert second["thread_ts"] == "1700000000.000001" and second["reply_broadcast"] is True
    assert second["blocks"][0]["text"]["text"].startswith("Resolved:")
    # Slack answers 200 with ok=false on errors: that is a failed attempt, with Slack's reason.
    vendors.slack_error = "channel_not_found"
    aid2 = fire(platform, owner, reason="another")
    run()
    (d,) = [x for x in alert(client, owner, aid2)["deliveries"]]
    assert d["state"] == "pending" and "channel_not_found" in d["last_error"] and d["last_status"] == 200


def test_teams_posts_an_adaptive_card(client, owner, run, platform, vendors):
    ch = add(client, owner, "teams")
    assert ch["target"] == "prod-12.westus.logic.azure.com/…"
    add(client, owner, "teams", secrets={"url": "https://acme.webhook.office.com/webhookb2/a1@b2/IncomingWebhook/c3/d4"})
    add(client, owner, "teams", secrets={"url": "https://default0a1b.2c.environment.api.powerplatform.com:443/"
                                                "powerautomate/automations/direct/workflows/x/triggers/manual/paths/"
                                                "invoke?api-version=1&sig=SECRETteamsSig"})
    aid = fire(platform, owner, severity="warning")
    run()
    reqs = vendors.on("teams")
    assert {r["host"] for r in reqs} == {"prod-12.westus.logic.azure.com", "acme.webhook.office.com",
                                         "default0a1b.2c.environment.api.powerplatform.com"}
    wf = next(r for r in reqs if r["host"].endswith("logic.azure.com"))
    assert wf["query"]["sig"] == "SECRETteamsSig" and wf["path"] == "/workflows/abc123/triggers/manual/paths/invoke"
    body = wf["json"]
    assert body["type"] == "message"
    (att,) = body["attachments"]
    assert att["contentType"] == "application/vnd.microsoft.card.adaptive"
    card = att["content"]
    assert card["type"] == "AdaptiveCard" and card["version"] == "1.4"
    assert card["body"][0]["text"] == "[WARNING] Platform incident" and card["body"][0]["color"] == "Warning"
    assert card["body"][1]["text"] == "replication lag is 40s"
    facts = {f["title"]: f["value"] for f in next(b for b in card["body"] if b["type"] == "FactSet")["facts"]}
    assert facts["Severity"] == "Warning" and "Started" in facts
    assert card["actions"] == [{"type": "Action.OpenUrl", "title": "Open in Strata",
                                "url": f"{PUBLIC}/dashboard/org/{owner.tenant_id}"}]
    act(client, owner, aid, "resolve")
    run()
    last = vendors.on("teams")[-1]["json"]["attachments"][0]["content"]
    assert last["body"][0]["color"] == "Good" and last["body"][0]["text"].startswith("Resolved:")


# ---- tickets ----------------------------------------------------------------------------------------

def _created(vendors, kind):
    return {"servicenow": vendors.incidents, "freshservice": vendors.tickets, "jira": vendors.issues}[kind]


def _check_open(kind, req, aid):
    cid = f"strata-{aid}"
    b = req["json"]
    if kind == "servicenow":
        assert req["path"] == "/api/now/table/incident" and req["host"] == "acme.service-now.com"
        assert req["headers"]["authorization"] == basic("strata.integration", "SECRETsnPassword")
        assert b["urgency"] == b["impact"] == "1" and b["correlation_id"] == cid
        assert b["short_description"] == "[CRITICAL] Platform incident" and "replication lag" in b["description"]
    elif kind == "freshservice":
        assert req["path"] == "/api/v2/tickets" and req["host"] == "acme.freshservice.com"
        assert req["headers"]["authorization"] == basic("SECRETfsApiKey", "X")
        assert b["priority"] == 4 and b["status"] == 2 and b["email"] == "ops@example.com" and cid in b["tags"]
    else:
        assert req["path"] == "/rest/api/3/issue" and req["host"] == "acme.atlassian.net"
        assert req["headers"]["authorization"] == basic("bot@example.com", "SECRETjiraToken")
        f = b["fields"]
        assert f["project"] == {"key": "OPS"} and f["issuetype"] == {"name": "[System] Incident"}
        assert cid in f["labels"] and f["description"]["type"] == "doc"


def _check_resolved(kind, vendors, ticket):
    if kind == "servicenow":
        assert ticket["state"] == "6" and ticket["close_code"] == "Solution provided" and ticket["close_notes"]
        assert any("acknowledged" in n for n in ticket["notes"])
    elif kind == "freshservice":
        assert ticket["status"] == 4 and any("acknowledged" in n for n in ticket["notes"])
    else:
        assert ticket["status"] == "Resolved"
        assert any("acknowledged" in c["content"][0]["content"][0]["text"] for c in ticket["comments"])


@pytest.mark.parametrize("kind", ["servicenow", "freshservice", "jira"])
def test_ticket_opens_once_gets_notes_and_resolves_with_the_alert(kind, client, owner, run, platform, vendors):
    ch = add(client, owner, kind)
    assert ch["ticketing"] and "password" not in ch["config"] and ch["config"]["instance"].startswith("acme.")
    aid = fire(platform, owner)
    run()
    run()
    created = _created(vendors, kind)
    assert len(created) == 1
    _check_open(kind, next(r for r in vendors.on(kind, "POST")), aid)
    (t,) = alert(client, owner, aid)["tickets"]
    assert t["state"] == "open" and t["channel_id"] == ch["id"] and t["correlation_id"] == f"strata-{aid}"
    assert t["url"].startswith("https://acme.") and t["key"]
    listed = next(a for a in client.get(f"/v1/tenants/{owner.tenant_id}/alerts", headers=owner.h).json()["items"]
                  if a["id"] == aid)
    assert listed["tickets"][0]["url"] == t["url"]

    act(client, owner, aid, "acknowledge", note="looking")
    run()
    act(client, owner, aid, "resolve")
    run()
    assert len(created) == 1
    _check_resolved(kind, vendors, next(iter(created.values())))
    full = alert(client, owner, aid)
    assert full["tickets"][0]["state"] == "resolved"
    assert {d["event"]: d["state"] for d in full["deliveries"]} == {"raised": "delivered", "acknowledged": "delivered",
                                                                    "resolved": "delivered"}
    n = len(vendors.requests)
    run()
    assert len(vendors.requests) == n


@pytest.mark.parametrize("kind", ["servicenow", "jira"])
def test_a_lost_create_response_does_not_open_a_second_ticket(kind, client, owner, run, platform, vendors):
    ch = add(client, owner, kind)
    vendors.fail_after_create = True
    aid = fire(platform, owner)
    run()
    (d,) = deliveries(client, owner, aid, ch["id"])
    assert d["state"] == "pending" and d["last_status"] == 503 and "503" in d["last_error"]
    clock.advance(notify.BACKOFF_S + 1)
    run()
    assert len(_created(vendors, kind)) == 1  # found by its correlation id, not created again
    (d,) = deliveries(client, owner, aid, ch["id"])
    assert d["state"] == "delivered" and d["attempts"] == 2
    assert alert(client, owner, aid)["tickets"][0]["external_id"] in (
        list(vendors.incidents) + list(vendors.issues))


def test_send_test_reaches_only_that_channel_and_a_test_ticket_is_resolved(client, owner, run, vendors):
    slack, sn = add(client, owner, "slack"), add(client, owner, "servicenow")
    r = client.post(f"/v1/tenants/{owner.tenant_id}/notification-channels/{slack['id']}:test", headers=owner.h)
    assert r.status_code == 202
    run()
    assert len(vendors.on("slack")) == 1 and not vendors.on("servicenow")
    r = client.post(f"/v1/tenants/{owner.tenant_id}/notification-channels/{sn['id']}:test", headers=owner.h)
    run()
    assert len(vendors.on("slack")) == 1
    (inc,) = vendors.incidents.values()
    # A test is severity info (and resolves itself once delivered).
    assert inc["short_description"] == "[INFO] Test alert" and inc["state"] == "6"
    full = alert(client, owner, r.json()["alert_id"])
    assert full["state"] == "resolved" and full["tickets"][0]["state"] == "resolved"


# ---- hosts and SSRF -----------------------------------------------------------------------------------

@pytest.mark.parametrize("kind,config,secrets", [
    ("servicenow", {"instance": "https://evil.example.com", "username": "u"}, {"password": "p"}),
    ("servicenow", {"instance": "acme.service-now.com.evil.com", "username": "u"}, {"password": "p"}),
    ("servicenow", {"instance": "https://169.254.169.254", "username": "u"}, {"password": "p"}),
    ("servicenow", {"instance": "10.0.0.5", "username": "u"}, {"password": "p"}),
    ("servicenow", {"instance": "http://acme.service-now.com", "username": "u"}, {"password": "p"}),
    ("servicenow", {"instance": "https://acme.service-now.com:8443", "username": "u"}, {"password": "p"}),
    ("servicenow", {"instance": "https://u:p@acme.service-now.com", "username": "u"}, {"password": "p"}),
    ("servicenow", {"instance": "a.b.service-now.com", "username": "u"}, {"password": "p"}),
    ("freshservice", {"domain": "acme.freshdesk.com", "requester_email": "a@example.com"}, {"api_key": "k"}),
    ("jira", {"site": "acme.atlassian.net.example.org", "email": "a@example.com", "project_key": "OPS",
              "issue_type": "Task"}, {"api_token": "t"}),
    ("slack", {}, {"url": "https://hooks.slack.com.evil.com/services/T1/B1/x"}),
    ("slack", {}, {"url": "https://example.com/services/T1/B1/x"}),
    ("slack", {}, {"url": "http://hooks.slack.com/services/T1/B1/x"}),
    ("teams", {}, {"url": "https://logic.azure.com.evil.com/workflows/x"}),
    ("teams", {}, {"url": "https://169.254.169.254/latest/meta-data"}),
    ("slack_bot", {"channel": "C0123ABCD"}, {"token": "xoxp-user-token-not-a-bot"}),
])
def test_only_the_vendors_own_hosts_are_accepted(kind, config, secrets, client, owner):
    r = client.post(f"/v1/tenants/{owner.tenant_id}/notification-channels", headers=owner.h,
                    json={"kind": kind, "config": config, "secrets": secrets})
    assert r.status_code == 422, r.text
    with pytest.raises(errors.InvalidRequest):
        integrations.configure(kind, config, secrets)


def test_instance_names_normalise_to_the_vendor_domain():
    assert integrations.instance_host("ACME", ".service-now.com", "x", "y") == "acme.service-now.com"
    assert integrations.instance_host("https://acme.service-now.com/now/nav/ui", ".service-now.com", "x", "y") == \
        "acme.service-now.com"
    assert integrations.instance_host("acme.atlassian.net.", ".atlassian.net", "x", "y") == "acme.atlassian.net"


@pytest.mark.parametrize("address", ["10.0.0.5", "169.254.169.254", "127.0.0.1"])
def test_a_vendor_name_that_resolves_to_a_private_address_is_refused(address, client, owner, run, platform, vendors,
                                                                    monkeypatch):
    real = socket.getaddrinfo

    def fake(host, *a, **kw):
        if host == "internal.service-now.com":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 443))]
        return real(host, *a, **kw)

    monkeypatch.setattr(socket, "getaddrinfo", fake)
    vendors.passthrough.add("internal.service-now.com")  # the real outbound check, not the test router
    ch = add(client, owner, "servicenow", config={"instance": "internal", "username": "u"})
    aid = fire(platform, owner)
    run()
    (d,) = deliveries(client, owner, aid, ch["id"])
    assert d["state"] == "pending" and "not public" in d["last_error"] and d["last_status"] is None
    assert not vendors.requests


# ---- secrets ------------------------------------------------------------------------------------------

def test_credentials_are_write_only_and_never_logged_or_audited(client, owner, run, platform, vendors, caplog):
    caplog.set_level(logging.DEBUG)
    made = [add(client, owner, kind) for kind in CHANNELS]
    for out in made:
        assert "secrets" not in out and not any(s in str(out) for s in SECRETS)
    listed = client.get(f"/v1/tenants/{owner.tenant_id}/notification-channels", headers=owner.h)
    assert listed.status_code == 200 and len(listed.json()["items"]) == len(CHANNELS)
    assert not any(s in listed.text for s in SECRETS)
    sn = next(c for c in listed.json()["items"] if c["kind"] == "servicenow")
    assert sn["config"] == {"instance": "acme.service-now.com", "auth": "basic", "username": "strata.integration",
                            "close_code": "Solution provided"} and sn["credentials_stored"] is True
    vendors.fail["jira"] = [503]
    aid = fire(platform, owner)
    run()
    act(client, owner, aid, "resolve")
    run()
    full = client.get(f"/v1/alerts/{aid}", headers=owner.h)
    audit = client.get(f"/v1/tenants/{owner.tenant_id}/audit", headers=owner.h)
    assert full.status_code == audit.status_code == 200
    for text in (full.text, audit.text, caplog.text):
        assert not any(s in text for s in SECRETS)
        assert not any(base64.b64encode(f"{u}:{p}".encode()).decode() in text for u, p in
                       (("strata.integration", "SECRETsnPassword"), ("SECRETfsApiKey", "X")))
    # Nowhere in the metadata store in plaintext (the vault holds them encrypted).
    from control_plane.db import Base

    with platform.sessions() as db:
        for table in Base.metadata.sorted_tables:
            dump = str(db.execute(select(table)).all())
            assert not any(s in dump for s in SECRETS), table.name
    # Removing a channel removes its credentials.
    for c in made:
        assert client.delete(f"/v1/tenants/{owner.tenant_id}/notification-channels/{c['id']}",
                             headers=owner.h).status_code == 200
    from control_plane.models import Secret

    with platform.sessions() as db:
        assert all(s.deleted_at is not None for s in db.scalars(
            select(Secret).where(Secret.tenant_id == owner.tenant_id, Secret.name.like("alert-channel-%"))))


# ---- failures, retries and rate limits ------------------------------------------------------------------

def test_failures_are_recorded_and_never_stop_rules_or_other_channels(client, owner, run, platform, vendors,
                                                                      monkeypatch):
    sn, slack, teams = add(client, owner, "servicenow"), add(client, owner, "slack"), add(client, owner, "teams")
    vendors.fail["servicenow"] = [500] * 50

    def broken(self, d):
        raise RuntimeError("provider bug")

    monkeypatch.setattr(integrations.Teams, "deliver", broken)
    pid = _busy_rule(client, owner, run)
    run()
    rule = client.get(f"/v1/projects/{pid}/alert-rules", headers=owner.h).json()["items"][0]
    assert rule["state"] == "firing" and rule["last_evaluated_at"]
    aid = next(a["id"] for a in client.get(f"/v1/tenants/{owner.tenant_id}/alerts", headers=owner.h).json()["items"]
               if a["kind"] == "metric")
    by = {d["channel_id"]: d for d in alert(client, owner, aid)["deliveries"]}
    assert by[slack["id"]]["state"] == "delivered" and by[slack["id"]]["last_status"] == 200
    assert by[sn["id"]]["state"] == "pending" and by[sn["id"]]["last_status"] == 500
    assert by[sn["id"]]["last_error"] == "IntegrationError: ServiceNow answered 500 (the service is unavailable)"
    assert by[teams["id"]]["last_error"] == "RuntimeError: provider bug"
    assert by[sn["id"]]["channel_kind"] == "servicenow"
    for i in range(notify.MAX_ATTEMPTS):
        clock.advance(notify.BACKOFF_S * 2 ** i + 1)
        run()
    by = {d["channel_id"]: d for d in alert(client, owner, aid)["deliveries"]}
    assert by[sn["id"]]["state"] == "failed" and by[sn["id"]]["attempts"] == notify.MAX_ATTEMPTS
    # Rules kept being evaluated throughout, and the recovery still reaches the working channel.
    client.post(f"/v1/projects/{pid}:suspend", headers=owner.h)
    run()
    assert client.get(f"/v1/projects/{pid}/alert-rules", headers=owner.h).json()["items"][0]["state"] == "ok"
    assert len(vendors.on("slack")) == 2
    # The ticket was never opened, so there is nothing to resolve: skipped, not failed.
    resolved = [d for d in alert(client, owner, aid)["deliveries"] if d["channel_id"] == sn["id"]
                and d["event"] == "resolved"]
    assert resolved[0]["state"] == "skipped"


def test_each_channel_is_rate_limited(client, owner, run, platform, vendors, monkeypatch):
    monkeypatch.setattr(notify, "RATE_PER_MIN", 2)
    ch = add(client, owner, "slack")
    ids = [fire(platform, owner, reason=f"alert {i}") for i in range(4)]
    run()
    assert len(vendors.on("slack")) == 2
    waiting = [d for i in ids for d in deliveries(client, owner, i, ch["id"]) if d["state"] == "pending"]
    assert len(waiting) == 2 and all("rate limited" in d["last_error"] and d["attempts"] == 0 for d in waiting)
    clock.advance(61)
    run()
    assert len(vendors.on("slack")) == 4


# ---- access ---------------------------------------------------------------------------------------------

def test_only_the_organizations_owners_manage_integrations(client, owner, signup, platform, run, vendors):
    ch = add(client, owner, "servicenow")
    base = f"/v1/tenants/{owner.tenant_id}/notification-channels"
    member = client.post(f"/v1/tenants/{owner.tenant_id}/members", headers=owner.h,
                         json={"email": "m@example.com", "name": "M", "role": "member"}).json()
    mh = auth(member["token"])
    body = {"kind": "slack", **CHANNELS["slack"]}
    assert client.post(base, headers=mh, json=body).status_code == 403
    assert client.get(base, headers=mh).status_code == 403
    assert client.post(f"{base}/{ch['id']}:test", headers=mh).status_code == 403
    assert client.delete(f"{base}/{ch['id']}", headers=mh).status_code == 403

    other = signup().verify(platform)
    for r in (client.post(base, headers=other.h, json=body), client.get(base, headers=other.h),
              client.post(f"{base}/{ch['id']}:test", headers=other.h),
              client.delete(f"{base}/{ch['id']}", headers=other.h)):
        assert r.status_code in (403, 404), r.text
    # Nor can the other organization use its own path to reach this channel.
    assert client.post(f"/v1/tenants/{other.tenant_id}/notification-channels/{ch['id']}:test",
                       headers=other.h).status_code == 404
    assert client.delete(f"/v1/tenants/{other.tenant_id}/notification-channels/{ch['id']}",
                         headers=other.h).status_code == 404
    aid = fire(platform, owner)
    run()
    assert client.get(f"/v1/alerts/{aid}", headers=other.h).status_code == 404
    assert client.get(base, headers=owner.h).json()["items"][0]["id"] == ch["id"]


def test_unverified_organizations_cannot_add_integrations(client, dev):
    r = client.post(f"/v1/tenants/{dev.tenant_id}/notification-channels", headers=dev.h,
                    json={"kind": "slack", **CHANNELS["slack"]})
    assert r.status_code in (403, 409, 422), r.text


def test_alerting_metadata_lists_the_new_kinds(client):
    meta = client.get("/v1/alerting").json()
    assert set(meta["channels"]) >= {"slack", "slack_bot", "teams", "servicenow", "freshservice", "jira"}
    assert meta["rate_limit_per_channel_per_min"] == notify.RATE_PER_MIN


def test_strict_settings_never_let_vendor_calls_reach_private_addresses():
    """Even where tenants' webhooks may use private addresses (local development), vendor calls
    don't: integrations always call outbound with allow_private False."""
    import inspect

    assert Settings().allow_private_webhooks is False
    src = inspect.getsource(integrations.http)
    assert "allow_private=False" in src
