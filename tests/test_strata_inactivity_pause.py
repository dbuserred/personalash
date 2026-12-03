"""Inactive Free projects are paused (control_plane/strata/inactivity.py, docs/strata.md "Inactive Free
projects"): what counts as activity and how cheaply it is recorded, the warning email and banner,
the pause as a durable operation with a backup kept for download, a paused project refusing (and
never waking for) the data plane, direct connections and scheduled work, restore within the window,
the reminder, the window's end (databases dropped, download only), Pro organizations, permissions,
transfers, and scans that run on two controllers at once. With the test clock; the engine may be
simulated (the data plane's own answers then need CP_TEST_MERCURY_URL)."""
import dataclasses
import re
import threading
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from control_plane import clock, create_app
from control_plane.models import (AuditEvent, Backup, Operation, Project, Resource, StrataProjectActivity,
                                  Tenant)
from control_plane.strata import inactivity as I
from tests.conftest import MERCURY_URL
from tests.test_strata import account, org, run

needs_pg = pytest.mark.skipif(not MERCURY_URL, reason="needs a real Postgres engine (CP_TEST_MERCURY_URL)")
DAY = 86400
PW = "correct horse"
PUBLIC = "https://strata.example"


# ---- set-up -------------------------------------------------------------------------------------------------

@pytest.fixture
def sent(monkeypatch):
    """Every email handed to the relay (Mailpit's role on staging)."""
    import control_plane.mail as mail

    out = []
    monkeypatch.setattr(mail, "send", lambda settings, msg: out.append(msg))
    return out


@pytest.fixture
def isettings(settings, tmp_path):
    # Mail is "captured" (as on staging), so show-links mode also returns links in replies; a file
    # database, so a second app (a second pod) shares it.
    url = settings.database_url if settings.database_url != "sqlite://" else f"sqlite:///{tmp_path / 'cp.db'}"
    return dataclasses.replace(settings, database_url=url, strata_show_links=True, smtp_host="relay.test",
                               mail_mode="capture", public_url=PUBLIC)


@pytest.fixture
def sapp(isettings, sent):
    return create_app(isettings)


@pytest.fixture
def sc(sapp):
    with TestClient(sapp) as c:
        yield c


def _project(sc, sapp, *, plan="free", name="Acme Labs", email="dev@example.com", project="todo-app"):
    s = account(sc, email)
    o, t, h = org(sc, s, name, plan)
    run(sapp, 5)
    r = sc.post("/v1/projects", json={"workspace_id": t["workspace_id"], "name": project}, headers=h)
    assert r.status_code == 202, r.text
    pid = r.json()["operation"]["project_id"]
    run(sapp)
    assert sc.get(f"/v1/projects/{pid}", headers=h).json()["state"] == "ready"
    api = sc.get(f"/strata/v1/projects/{pid}/api", headers=h).json()
    return {"pid": pid, "oid": o["id"], "h": h, "s": s, "email": email, "ws": t["workspace_id"], "api": api}


@pytest.fixture
def proj(sc, sapp):
    return _project(sc, sapp)


def fresh(sc, p):
    """Sign in again and take a new org token (sessions last 7 days, org tokens an hour)."""
    r = sc.post("/strata/v1/signin", json={"email": p["email"], "password": PW})
    assert r.status_code == 200, r.text
    p["s"] = {"Authorization": f"Bearer {r.json()['session']}"}
    t = sc.post(f"/strata/v1/orgs/{p['oid']}/token", headers=p["s"]).json()
    p["h"] = {"Authorization": f"Bearer {t['token']}"}
    return p


def row(app, pid) -> StrataProjectActivity | None:
    with app.state.platform.sessions() as db:
        r = db.get(StrataProjectActivity, pid)
        if r is not None:
            db.expunge(r)
        return r


def scan(app) -> int:
    return I.scan(app.state.platform)


def ops(app, pid, type_):
    with app.state.platform.sessions() as db:
        return list(db.scalars(select(Operation).where(Operation.project_id == pid, Operation.type == type_)
                               .order_by(Operation.created_at)))


def endpoint(app, pid) -> Resource:
    with app.state.platform.sessions() as db:
        return db.scalars(select(Resource).where(Resource.project_id == pid, Resource.name == "main-rw",
                                                 Resource.kind == "endpoint")).one()


def mails(sent, kind_words):
    return [m for m in sent if kind_words in m["Subject"]]


def settle(sapp):
    """Let the controller put idle compute to sleep (scale to zero), as it would within minutes, so a
    jump of days doesn't meter days of running compute."""
    clock.advance(3600)
    run(sapp, 3)


def warn(sc, sapp, p):
    """Inactive for the warning period: the scan warns."""
    settle(sapp)
    clock.advance(7 * DAY)
    assert scan(sapp) >= 1
    assert row(sapp, p["pid"]).state == "warned"


def pause(sc, sapp, p):
    """Warned, then still inactive at the pause date: paused, through project.pause."""
    warn(sc, sapp, p)
    settle(sapp)
    clock.advance(3 * DAY)
    scan(sapp)
    assert row(sapp, p["pid"]).state == "pausing"
    run(sapp, 10)
    scan(sapp)  # the "paused" email
    assert row(sapp, p["pid"]).state == "paused"
    return fresh(sc, p)


def make_member(sc, sapp, p, email, role):
    from tests.test_strata_team import join

    s = join(sc, p["s"], p["oid"], email, role)
    t = sc.post(f"/strata/v1/orgs/{p['oid']}/token", headers=s).json()
    return {"Authorization": f"Bearer {t['token']}"}


# ---- activity ---------------------------------------------------------------------------------------------

def test_what_counts_as_activity_and_how_it_is_recorded(sc, sapp, proj):
    """Activity: a person's or app's management action, a direct connection (connection layer and
    gateway), a console action. Not: GETs (looking), the banner itself, controller passes (backups,
    sweeps), requests refused before a credential was accepted, the platform's own identities. Writes
    are throttled per project and process (once per 5 minutes) and only move the clock forward."""
    p, pid = proj, proj["pid"]
    scan(sapp)  # the project gets its clock
    t0 = row(sapp, pid).last_activity_at
    clock.advance(301)
    # Looking at it isn't activity.
    for path in (f"/v1/projects/{pid}", f"/strata/v1/projects/{pid}/inactivity", f"/strata/v1/projects/{pid}/api",
                 f"/v1/projects/{pid}/operations", f"/v1/projects/{pid}/backups"):
        assert sc.get(path, headers=p["h"]).status_code == 200, path
    # Nor are the platform's own passes: sweeps, automatic backups, scale to zero, gateway sync.
    run(sapp, 5)
    # Nor a data-plane request without a valid key, nor one refused before authentication.
    sc.get(f"/p/{pid}/rest/v1/todos", headers={"apikey": "not-a-key"})
    sc.get(f"/p/{pid}/rest/v1/todos")
    # Nor a refused management call (another organization's token).
    other = _project(sc, sapp, name="Other Org", email="other@example.com", project="other-app")
    assert sc.post(f"/v1/projects/{pid}/backups", json={"resource_id": "x"}, headers=other["h"]).status_code == 404
    assert row(sapp, pid).last_activity_at == t0
    # A person's management action is.
    db_res = sc.get(f"/v1/projects/{pid}/resources", params={"kind": "branch"}, headers=p["h"]).json()["items"][0]
    clock.advance(301)
    at = clock.now()
    r = sc.post(f"/v1/projects/{pid}/backups", json={"resource_id": db_res["id"]}, headers=p["h"])
    assert r.status_code == 202, r.text
    got = row(sapp, pid)
    assert got.last_activity_at >= at and got.last_source == "management"
    # Throttled: the same process writes the clock at most every 5 minutes per project.
    clock.advance(60)
    sc.post(f"/strata/v1/projects/{pid}/api:rotate", headers=p["h"])
    assert row(sapp, pid).last_activity_at == got.last_activity_at
    clock.advance(300)
    at2 = clock.now()
    assert sc.post(f"/strata/v1/projects/{pid}/api:rotate", headers=p["h"]).status_code == 200
    got2 = row(sapp, pid)
    assert got2.last_activity_at >= at2 and got2.last_source == "console"
    # A direct connection through the connection layer is activity (source postgres) ...
    ep = endpoint(sapp, pid)
    cred = sc.post(f"/v1/projects/{pid}/resources/{ep.id}/credentials:reveal", headers=p["h"]).json()
    clock.advance(301)
    at3 = clock.now()
    r = sc.post("/v1/dataplane/connect", json={"endpoint_id": ep.id, "user": cred["user"], "password": cred["password"]})
    assert r.status_code in (200, 202), r.text
    assert row(sapp, pid).last_activity_at >= at3 and row(sapp, pid).last_source == "postgres"
    # ... and so is one through the data-plane gateway (handed over at the next sync).
    run(sapp, 3)
    clock.advance(301)
    at4 = clock.now()
    sapp.state.platform.gateway.connect(ep.id, cred["user"], cred["password"])
    sapp.state.controller.run_once()
    assert row(sapp, pid).last_activity_at >= at4
    # The clock never goes back: an older moment changes nothing.
    with sapp.state.platform.sessions() as db:
        assert I.record(db, pid, "rest", at4 - timedelta(days=1)) is False
        db.commit()
    assert row(sapp, pid).last_activity_at >= at4


@needs_pg
def test_data_plane_requests_with_a_valid_key_are_activity(sc, sapp, proj):
    p, pid = proj, proj["pid"]
    base = "/" + p["api"]["url"].split("://", 1)[1].split("/", 1)[1]
    scan(sapp)
    clock.advance(301)
    at = clock.now()
    r = sc.post(f"{base}/pg/v1/query", json={"query": "select 1"}, headers={"apikey": p["api"]["service_role_key"]})
    assert r.status_code == 200, r.text
    got = row(sapp, pid)
    assert got.last_activity_at >= at and got.last_source == "sql"
    clock.advance(301)
    at = clock.now()
    assert sc.get(f"{base}/rest/v1/", headers={"apikey": p["api"]["anon_key"]}).status_code == 200
    got = row(sapp, pid)
    assert got.last_activity_at >= at and got.last_source == "rest"


def test_terminal_commands_are_activity(sc, sapp, proj):
    p, pid = proj, proj["pid"]
    scan(sapp)
    clock.advance(301)
    at = clock.now()
    r = sc.post(f"/strata/v1/projects/{pid}/terminal/exec", json={"line": "help"}, headers=p["h"])
    assert r.status_code == 200, r.text
    assert row(sapp, pid).last_activity_at >= at and row(sapp, pid).last_source == "terminal"


# ---- warning ------------------------------------------------------------------------------------------------

def test_one_warning_email_and_banner_then_activity_clears_it(sc, sapp, sent, proj):
    p, pid = proj, proj["pid"]
    scan(sapp)
    clock.advance(6 * DAY)
    assert scan(sapp) == 0 and row(sapp, pid).state == "active"  # not yet
    clock.advance(1 * DAY + 3600)
    n0 = len(sent)
    scan(sapp)
    r = row(sapp, pid)
    assert r.state == "warned" and r.pause_at >= r.warned_at + timedelta(days=3) - timedelta(seconds=1)
    warnings = mails(sent[n0:], "will be paused on")
    assert len(warnings) == 1 and warnings[0]["To"] == p["email"]
    # Once: further scans send nothing more.
    scan(sapp)
    scan(sapp)
    assert len(mails(sent, "will be paused on")) == 1
    # The banner reads the same state.
    fresh(sc, p)
    v = sc.get(f"/strata/v1/projects/{pid}/inactivity", headers=p["h"]).json()
    assert v["state"] == "warned" and v["eligible"] and v["pause_at"] == r.pause_at.isoformat()
    assert v["notices"][0]["kind"] == "warning" and v["notices"][0]["recipients"] == 1
    assert "text" in v["notices"][0]  # mail only captured here (show-links mode): the text is shown too
    pv = sc.get(f"/v1/projects/{pid}", headers=p["h"]).json()["auto_pause"]
    assert pv["state"] == "warned" and pv["warned_at"] and pv["pause_at"] and pv["last_activity_at"]
    # Any activity clears it.
    br = sc.get(f"/v1/projects/{pid}/resources", params={"kind": "branch"}, headers=p["h"]).json()["items"][0]
    assert sc.post(f"/v1/projects/{pid}/backups", json={"resource_id": br["id"]}, headers=p["h"]).status_code == 202
    r = row(sapp, pid)
    assert r.state == "active" and r.warned_at is None and r.pause_at is None
    assert sc.get(f"/strata/v1/projects/{pid}/inactivity", headers=p["h"]).json()["state"] == "active"
    # Inactive again: a new period, a new warning.
    clock.advance(7 * DAY + 3600)
    scan(sapp)
    assert row(sapp, pid).state == "warned" and len(mails(sent, "will be paused on")) == 2


def test_email_contents_and_no_secrets(sc, sapp, sent, proj):
    p, pid = proj, proj["pid"]
    secrets_ = [p["api"]["anon_key"], p["api"]["service_role_key"], p["s"]["Authorization"][7:],
                p["h"]["Authorization"][7:], PW]
    pause(sc, sapp, p)
    clock.advance(336 * DAY)
    scan(sapp)  # the reminder
    clock.advance(30 * DAY)
    scan(sapp)  # the window's end
    kinds = {"will be paused on": "warning", "was paused": "paused", "Restore your paused": "reminder",
             "can no longer be restored": "expired"}
    got = {}
    for m in sent:
        for words, kind in kinds.items():
            if words in m["Subject"]:
                got.setdefault(kind, []).append(m)
    assert {k: len(v) for k, v in got.items()} == {"warning": 1, "paused": 1, "reminder": 1, "expired": 1}
    for kind, (m,) in got.items():
        body = m.get_content()
        assert "Strata" in m["Subject"] and "todo-app" in m["Subject"]
        assert pid in body and "Acme Labs" in body and "todo-app" in body
        assert f"{PUBLIC}/dashboard/org/{p['oid']}/project/{pid}" in body
        for secret in secrets_:
            assert secret not in body and secret not in m["Subject"]
        assert not re.search(r"eyJ[\w-]{10,}\.", body)  # no JWT of any kind
    w = got["warning"][0].get_content()
    assert "will be paused on" in w and "What pausing means" in w and "To keep it active, use it" in w
    assert "Pro projects are never paused" in w and "within 365 days" in w
    assert "Restore it by" in got["paused"][0].get_content()
    assert "can be restored until" in got["reminder"][0].get_content()
    assert "download" in got["expired"][0].get_content()


def test_owners_and_admins_get_the_emails_developers_dont(sc, sapp, sent, proj):
    p = proj
    make_member(sc, sapp, p, "admin@example.com", "admin")
    make_member(sc, sapp, p, "devel@example.com", "developer")
    make_member(sc, sapp, p, "viewer@example.com", "read_only")
    n0 = len(sent)
    warn(sc, sapp, p)
    assert sorted(m["To"] for m in mails(sent[n0:], "will be paused on")) == ["admin@example.com", p["email"]]


# ---- pausing --------------------------------------------------------------------------------------------------

def test_pause_at_the_pause_date_through_an_audited_operation_with_a_backup(sc, sapp, sent, proj):
    p, pid = proj, proj["pid"]
    warn(sc, sapp, p)
    clock.advance(2 * DAY)
    scan(sapp)
    assert row(sapp, pid).state == "warned"  # not before the date the email named
    clock.advance(1 * DAY + 3700)
    scan(sapp)
    r = row(sapp, pid)
    assert r.state == "pausing" and r.cycle == 1
    (op,) = ops(sapp, pid, "project.pause")
    assert op.trigger == "schedule" and op.idempotency_key == f"autopause:{pid}:1"
    run(sapp, 10)
    op = ops(sapp, pid, "project.pause")[0]
    assert op.state == "succeeded" and [s["name"] for s in op.steps] == ["check", "backup", "suspend", "finish"]
    r = row(sapp, pid)
    assert r.state == "paused" and r.restore_until - r.paused_at == timedelta(days=365)
    # Visible in Operations (not hidden as automatic), and audited.
    fresh(sc, p)
    listed = sc.get(f"/v1/projects/{pid}/operations", params={"type": "project.pause", "automatic": "false"},
                    headers=p["h"]).json()["items"]
    assert [o["id"] for o in listed] == [op.id] and listed[0]["state"] == "succeeded"
    with sapp.state.platform.sessions() as db:
        acts = {a.action for a in db.scalars(select(AuditEvent).where(AuditEvent.project_id == pid))}
        assert {"project.inactivity_warning", "project.pause", "project.paused"} <= acts
        # The backup, kept (no expiry) for download.
        (b,) = [db.get(Backup, x) for x in r.backup_ids]
        assert b.kind == "pause" and b.state == "ready" and b.expires_at is None and b.operation_id == op.id
        proj_ = db.get(Project, pid)
        assert proj_.state == "suspended" and proj_.state_reason == I.PAUSED_REASON
    assert endpoint(sapp, pid).state == "suspended"
    # The "paused" email, once, with the deadline.
    scan(sapp)
    (m,) = mails(sent, "was paused")
    assert r.restore_until.strftime("%d %B %Y") in m.get_content()
    # The view says so.
    v = sc.get(f"/v1/projects/{pid}", headers=p["h"]).json()
    assert v["auto_pause"]["state"] == "paused" and v["auto_pause"]["restorable"] is True
    assert v["auto_pause"]["paused_at"] and v["auto_pause"]["restore_until"]
    assert v["auto_pause"]["backups"][0]["id"] == b.id and v["auto_pause"]["backups"][0]["branch"] == "main"
    assert v["suspension"]["resumes_on_next_connection"] is False and v["suspension"]["paused_for_inactivity"]


def test_a_paused_project_refuses_the_data_plane_and_never_wakes(sc, sapp, proj):
    p, pid = proj, proj["pid"]
    ep = endpoint(sapp, pid)
    cred = sc.post(f"/v1/projects/{pid}/resources/{ep.id}/credentials:reveal", headers=p["h"]).json()
    run(sapp, 2)  # the gateway knows the endpoint
    pause(sc, sapp, p)
    before = len(ops(sapp, pid, "resource.resume")) + len(ops(sapp, pid, "project.resume"))
    key = {"apikey": p["api"]["service_role_key"]}
    for method, path in (("GET", "/rest/v1/todos"), ("POST", "/pg/v1/query"), ("GET", "/storage/v1/bucket"),
                         ("POST", "/auth/v1/token?grant_type=password"), ("GET", "/auth/v1/user")):
        r = sc.request(method, f"/p/{pid}{path}", headers=key, json={})
        assert r.status_code == 409, (path, r.status_code, r.text)
        body = r.json()
        assert body["error"]["code"] == "project_paused" and body["message"] == "project paused: restore it from the dashboard"
        assert body["error"]["details"]["restorable"] is True
    # Direct connections: the connection layer and the gateway refuse too, and nothing wakes.
    r = sc.post("/v1/dataplane/connect", json={"endpoint_id": ep.id, "user": cred["user"], "password": cred["password"]})
    assert r.status_code == 409 and r.json()["error"]["code"] == "project_paused"
    sapp.state.controller.run_once()  # the gateway learns the endpoint is paused
    from control_plane import errors

    with pytest.raises(errors.ProjectPaused):
        sapp.state.platform.gateway.connect(ep.id, cred["user"], cred["password"])
    # Resuming it the usual ways is refused, with the way back.
    r = sc.post(f"/v1/projects/{pid}:resume", headers=p["h"])
    assert r.status_code == 409 and r.json()["error"]["code"] == "project_paused" and ":restore" in r.json()["error"]["next_step"]
    assert sc.post(f"/v1/projects/{pid}/resources/{ep.id}:resume", headers=p["h"]).status_code == 409
    run(sapp, 5)
    assert endpoint(sapp, pid).state == "suspended"
    assert len(ops(sapp, pid, "resource.resume")) + len(ops(sapp, pid, "project.resume")) == before
    # Refused requests aren't activity.
    assert row(sapp, pid).state == "paused"


def test_scheduled_work_is_skipped_while_paused(sc, sapp, proj):
    from control_plane.models import StrataDashboard

    p, pid = proj, proj["pid"]
    d = sc.post(f"/strata/v1/projects/{pid}/dashboards", json={
        "title": "Sales", "refresh": "hourly",
        "widgets": [{"title": "n", "query": "select 1 as n", "chart": "number"}]}, headers=p["h"])
    assert d.status_code == 201, d.text
    did = d.json()["id"]
    pause(sc, sapp, p)
    with sapp.state.platform.sessions() as db:
        x = db.get(StrataDashboard, did)
        x.next_refresh_at, x.lease_owner, x.lease_until = clock.now(), None, None
        db.commit()
    assert sapp.state.controller.refresh_dashboards() == 0
    with sapp.state.platform.sessions() as db:
        x = db.get(StrataDashboard, did)
        assert x.last_status == "paused" and "paused for inactivity" in x.last_note
    # Nothing woke the project, and the clock didn't move.
    assert endpoint(sapp, pid).state == "suspended" and row(sapp, pid).state == "paused"


# ---- restoring ----------------------------------------------------------------------------------------------

def test_restore_within_the_window_resets_the_clock(sc, sapp, proj):
    p, pid = proj, proj["pid"]
    pause(sc, sapp, p)
    clock.advance(100 * DAY)
    fresh(sc, p)
    r = sc.post(f"/strata/v1/projects/{pid}:restore", headers=p["h"])
    assert r.status_code == 202, r.text
    op_id = r.json()["operation"]["id"]
    assert r.json()["operation"]["type"] == "project.restore"
    # Asked twice while it runs: the same operation.
    again = sc.post(f"/strata/v1/projects/{pid}:restore", headers=p["h"])
    assert again.status_code == 200 and again.json()["operation"]["id"] == op_id
    run(sapp, 10)
    got = row(sapp, pid)
    assert got.state == "active" and got.restored_at is not None and got.last_source == "restore"
    assert (clock.now() - got.last_activity_at) < timedelta(minutes=5)
    with sapp.state.platform.sessions() as db:
        assert db.get(Operation, op_id).state == "succeeded"
        assert db.get(Project, pid).state == "ready"
        # The pre-pause backup now follows the plan's retention.
        b = db.scalars(select(Backup).where(Backup.project_id == pid, Backup.kind == "pause")).one()
        assert b.expires_at is not None
        assert db.scalars(select(AuditEvent).where(AuditEvent.project_id == pid,
                                                   AuditEvent.action == "project.restored")).first() is not None
    assert endpoint(sapp, pid).state == "ready"
    v = sc.get(f"/strata/v1/projects/{pid}/inactivity", headers=p["h"]).json()
    assert v["state"] == "active" and v["backups"] == []
    # The data plane is the project's own again (on a simulated engine: "simulated", not "paused").
    r = sc.get(f"/p/{pid}/rest/v1/todos", headers={"apikey": p["api"]["service_role_key"]})
    assert r.status_code != 409
    assert sc.post(f"/strata/v1/projects/{pid}:restore", headers=p["h"]).status_code == 409  # not paused


def test_who_may_restore(sc, sapp, proj):
    """Restore is an editor's action, like resuming a project: owners, administrators and developers;
    a read-only member can't (403), nor another organization (404)."""
    p, pid = proj, proj["pid"]
    viewer = make_member(sc, sapp, p, "viewer@example.com", "read_only")
    pause(sc, sapp, p)
    from tests.test_strata_team import org_token

    r = sc.post("/strata/v1/signin", json={"email": "viewer@example.com", "password": PW})
    viewer = {"Authorization": "Bearer " + org_token(sc, {"Authorization": f"Bearer {r.json()['session']}"},
                                                     p["oid"])["token"]}
    assert sc.post(f"/strata/v1/projects/{pid}:restore", headers=viewer).status_code == 403
    assert sc.get(f"/strata/v1/projects/{pid}/inactivity", headers=viewer).json()["state"] == "paused"
    other = _project(sc, sapp, name="Other Org", email="other@example.com", project="other-app")
    assert sc.post(f"/strata/v1/projects/{pid}:restore", headers=other["h"]).status_code == 404
    assert row(sapp, pid).state == "paused"
    devel = make_member(sc, sapp, p, "devel@example.com", "developer")
    r = sc.post(f"/strata/v1/projects/{pid}:restore", headers=devel)
    assert r.status_code == 202, r.text
    run(sapp, 10)
    assert row(sapp, pid).state == "active"


def test_reminder_then_the_window_ends_restore_refused_download_kept(sc, sapp, sent, proj):
    p, pid = proj, proj["pid"]
    pause(sc, sapp, p)
    b_id = row(sapp, pid).backup_ids[0]
    clock.advance(330 * DAY)
    scan(sapp)
    assert mails(sent, "Restore your paused") == []  # not yet: 30 days before the deadline
    clock.advance(6 * DAY)
    scan(sapp)
    scan(sapp)
    assert len(mails(sent, "Restore your paused")) == 1 and row(sapp, pid).reminded_at is not None
    clock.advance(30 * DAY)
    fresh(sc, p)
    # Past the deadline: refused even before the scan has marked it.
    r = sc.post(f"/strata/v1/projects/{pid}:restore", headers=p["h"])
    assert r.status_code == 409 and r.json()["error"]["code"] == "restore_window_ended"
    assert r.json()["error"]["details"]["backups"] == [b_id]
    scan(sapp)
    assert row(sapp, pid).state == "expired"
    (drop,) = ops(sapp, pid, "project.drop_paused_data")
    run(sapp, 5)
    with sapp.state.platform.sessions() as db:
        assert db.get(Operation, drop.id).state == "succeeded"
        live = db.scalars(select(Resource).where(Resource.project_id == pid, Resource.deleted_at.is_(None))).all()
        assert [x for x in live if x.service == "mercury"] == []  # the databases are gone
        b = db.get(Backup, b_id)
        assert b.state == "ready" and b.deleted_at is None and b.expires_at is None  # the backup stays
        assert db.get(Project, pid).state_reason == I.EXPIRED_REASON
    v = sc.get(f"/strata/v1/projects/{pid}/inactivity", headers=p["h"]).json()
    assert v["state"] == "expired" and v["restorable"] is False and v["backups"][0]["id"] == b_id
    assert sc.post(f"/strata/v1/projects/{pid}:restore", headers=p["h"]).status_code == 409
    r = sc.get(f"/p/{pid}/rest/v1/todos", headers={"apikey": p["api"]["service_role_key"]})
    assert r.status_code == 409 and "can no longer be restored" in r.json()["message"]
    # Download: editors, audited, as every backup download; a read-only member can't.
    d = sc.get(f"/v1/projects/{pid}/backups/{b_id}/download", headers=p["h"])
    assert d.status_code == 200 and len(d.content) > 0
    viewer = make_member(sc, sapp, p, "viewer@example.com", "read_only")
    assert sc.get(f"/v1/projects/{pid}/backups/{b_id}/download", headers=viewer).status_code == 403
    with sapp.state.platform.sessions() as db:
        assert db.scalars(select(AuditEvent).where(AuditEvent.project_id == pid,
                                                   AuditEvent.action == "backup.download")).first() is not None
    # The automatic sweeps don't prune it, however long it is kept.
    clock.advance(400 * DAY)
    run(sapp, 2)
    with sapp.state.platform.sessions() as db:
        assert db.get(Backup, b_id).deleted_at is None
    # Deleting the project still works; its backup then follows the plan's retention.
    fresh(sc, p)
    assert sc.delete(f"/v1/projects/{pid}", headers=p["h"]).status_code == 202
    run(sapp, 5)
    with sapp.state.platform.sessions() as db:
        assert db.get(Project, pid).deleted_at is not None
        assert db.get(Backup, b_id).expires_at is not None


def test_deleting_a_paused_project_works(sc, sapp, proj):
    p, pid = proj, proj["pid"]
    pause(sc, sapp, p)
    assert sc.delete(f"/v1/projects/{pid}", headers=p["h"]).status_code == 202
    run(sapp, 5)
    with sapp.state.platform.sessions() as db:
        assert db.get(Project, pid).deleted_at is not None
    assert scan(sapp) == 0


# ---- Pro, manual pause, transfer --------------------------------------------------------------------------------

def test_pro_projects_are_never_paused(sc, sapp, sent):
    p = _project(sc, sapp, plan="pro")
    pid = p["pid"]
    clock.advance(60 * DAY)
    for _ in range(3):
        scan(sapp)
    assert row(sapp, pid) is None or row(sapp, pid).state == "active"
    assert mails(sent, "paused") == [] and ops(sapp, pid, "project.pause") == []
    fresh(sc, p)
    v = sc.get(f"/v1/projects/{pid}", headers=p["h"]).json()["auto_pause"]
    assert v["eligible"] is False and "never paused" in v["reason"]


def test_upgrading_to_pro_withdraws_a_warning_and_keeps_a_paused_project_restorable(sc, sapp, sent, proj):
    p, pid = proj, proj["pid"]
    warn(sc, sapp, p)

    def plan(name, paid):
        with sapp.state.platform.sessions() as db:
            t = db.get(Tenant, p["oid"])
            t.plan, t.paid_opt_in = name, paid
            db.commit()

    plan("payg", True)
    scan(sapp)
    assert row(sapp, pid).state == "active"
    clock.advance(30 * DAY)
    scan(sapp)
    assert row(sapp, pid).state == "active" and ops(sapp, pid, "project.pause") == []
    # Back on Free: warned and paused again; upgrading then means no deadline.
    plan("free", False)
    scan(sapp)
    assert row(sapp, pid).state == "warned"  # inactive for 40 days: warned at once, paused 3 days later
    settle(sapp)
    clock.advance(3 * DAY)
    scan(sapp)
    run(sapp, 10)
    assert row(sapp, pid).state == "paused"
    plan("payg", True)
    clock.advance(400 * DAY)
    scan(sapp)
    assert row(sapp, pid).state == "paused" and mails(sent, "can no longer be restored") == []
    fresh(sc, p)
    v = sc.get(f"/strata/v1/projects/{pid}/inactivity", headers=p["h"]).json()
    assert v["restorable"] is True and v.get("restore_until") is None
    assert sc.post(f"/strata/v1/projects/{pid}:restore", headers=p["h"]).status_code == 202
    run(sapp, 10)
    assert row(sapp, pid).state == "active"


def test_a_manual_pause_still_sleeps_and_wakes(sc, sapp, proj):
    """Settings' Pause project is scale to zero, as before: the next request wakes it. It isn't an
    auto-pause, and the scan leaves it alone."""
    p, pid = proj, proj["pid"]
    assert sc.post(f"/v1/projects/{pid}:suspend", headers=p["h"]).status_code == 202
    run(sapp, 5)
    v = sc.get(f"/v1/projects/{pid}", headers=p["h"]).json()
    assert v["state"] == "suspended" and v["suspension"]["resumes_on_next_connection"] is True
    assert v["auto_pause"]["state"] == "active" and v["auto_pause"]["paused_by"] is None
    r = sc.get(f"/p/{pid}/rest/v1/todos", headers={"apikey": p["api"]["service_role_key"]})
    assert r.status_code != 409
    assert sc.post(f"/v1/projects/{pid}:resume", headers=p["h"]).status_code == 202


def test_a_paused_project_cant_be_transferred(sc, sapp, proj):
    p, pid = proj, proj["pid"]
    pause(sc, sapp, p)
    r = sc.post(f"/v1/projects/{pid}:transfer", json={"workspace_id": p["ws"]}, headers=p["h"])
    assert r.status_code == 409 and r.json()["error"]["code"] == "project_paused" and "restore it first" in r.text
    other = _project(sc, sapp, name="Other Org", email="other@example.com", project="other-app")
    r = sc.post(f"/v1/projects/{pid}/transfers", json={"to_tenant": other["oid"]}, headers=p["h"])
    assert r.status_code == 409 and r.json()["error"]["code"] == "project_paused"
    with sapp.state.platform.sessions() as db:
        assert db.get(Project, pid).tenant_id == p["oid"]


def test_an_offer_made_before_the_pause_cant_be_accepted_after_it(sc, sapp, proj):
    p, pid = proj, proj["pid"]
    other = _project(sc, sapp, name="Other Org", email="other@example.com", project="other-app")
    warn(sc, sapp, p)
    fresh(sc, p)
    # Offering is a change, so it is activity: the warning goes, and the project is paused later.
    x = sc.post(f"/v1/projects/{pid}/transfers", json={"to_tenant": other["oid"]}, headers=p["h"])
    assert x.status_code == 201, x.text
    assert row(sapp, pid).state == "active"
    with sapp.state.platform.sessions() as db:  # ... unless nobody uses it again before the offer is taken
        r_ = db.get(StrataProjectActivity, pid)
        r_.last_activity_at -= timedelta(days=10)
        db.commit()
    scan(sapp)
    clock.advance(3 * DAY + 60)
    scan(sapp)
    run(sapp, 10)
    assert row(sapp, pid).state == "paused"
    fresh(sc, other)
    r = sc.post(f"/v1/transfers/{x.json()['id']}:accept", json={"workspace_id": other["ws"]}, headers=other["h"])
    assert r.status_code == 409 and r.json()["error"]["code"] == "project_paused"


# ---- two controllers --------------------------------------------------------------------------------------------

def test_scans_on_two_pods_warn_pause_and_mail_once(isettings, sent, sc, sapp, proj):
    """Two control planes on one store run every scan step: each step is claimed by one of them."""
    pid = proj["pid"]
    other = create_app(isettings)
    pods = [sapp, other]

    def both():
        errs = []

        def go(a):
            try:
                scan(a)
            except Exception as exc:  # noqa: BLE001
                errs.append(exc)
        ts = [threading.Thread(target=go, args=(a,)) for a in pods]
        [t.start() for t in ts]
        [t.join(60) for t in ts]
        for a in pods:  # and once more each, one after the other
            scan(a)
        assert not errs

    clock.advance(7 * DAY + 3600)
    both()
    assert len(mails(sent, "will be paused on")) == 1
    clock.advance(3 * DAY + 60)
    both()
    assert len(ops(sapp, pid, "project.pause")) == 1
    run(sapp, 5)
    other.state.controller.run_until_idle(50)
    both()
    assert row(sapp, pid).state == "paused" and len(mails(sent, "was paused")) == 1
    clock.advance(336 * DAY)
    both()
    assert len(mails(sent, "Restore your paused")) == 1
    clock.advance(30 * DAY)
    both()
    assert len(ops(sapp, pid, "project.drop_paused_data")) == 1 and len(mails(sent, "can no longer be restored")) == 1
    # Activity recorded by both pods only moves the clock forward.
    with sapp.state.platform.sessions() as db:
        last = db.get(StrataProjectActivity, pid).last_activity_at
    with other.state.platform.sessions() as db:
        I.record(db, pid, "rest", last - timedelta(hours=1))
        db.commit()
    assert row(sapp, pid).last_activity_at == last


def test_a_failed_pause_goes_back_to_warned_and_is_retried_later(sc, sapp, proj, monkeypatch):
    from control_plane import errors, workflows

    p, pid = proj, proj["pid"]

    real, fail = workflows.take_backup, [True]

    def flaky(w, b):
        if fail[0]:
            raise errors.PermanentStepError("the backup store is unavailable", "dependency")
        return real(w, b)

    monkeypatch.setattr(workflows, "take_backup", flaky)
    warn(sc, sapp, p)
    clock.advance(3 * DAY + 60)
    scan(sapp)
    run(sapp, 5)
    r = row(sapp, pid)
    assert ops(sapp, pid, "project.pause")[0].state == "failed"
    assert r.state == "warned" and "pausing failed" in r.last_error and r.pause_at > clock.now()
    assert endpoint(sapp, pid).state != "deleted"
    fail[0] = False
    clock.advance(DAY + 60)
    scan(sapp)
    run(sapp, 10)
    assert row(sapp, pid).state == "paused" and len(ops(sapp, pid, "project.pause")) == 2
