"""Strata's Vercel integration (control_plane/strata/vercel): installing it on a Vercel team for an
organization, linking Strata projects to Vercel projects, the environment variables Strata keeps
there (and keeps up to date when keys rotate or the public URL changes), unlinking, uninstalling,
the webhook, and the threat-model rows TM-VERCEL-1..9 (docs/threat-model.md), one regression each.

No real network: tests/fake_vercel.py stands in for api.vercel.com, and a router sends the
platform's calls there (still https-only and private-address-free on the platform side)."""
import base64
import dataclasses
import hashlib
import hmac
import json
import logging
import uuid
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from control_plane import clock, create_app, errors, outbound
from control_plane.models import (
    AuditEvent,
    Operation,
    Secret,
    StrataVercelInstallation,
    StrataVercelLink,
)
from tests.fake_vercel import FakeVercel
from tests.test_strata import needs_pg
from tests.test_strata_github import account, drop_databases, org, run

CLIENT_ID, CLIENT_SECRET, SLUG = "oac_testclient123", "SECRETvercelclient-0123456789", "strata-test"
PUBLIC = "https://strata.example.com"
REDIRECT = f"{PUBLIC}/dashboard/vercel/callback"
TEAM, TEAM2 = "team_acme123", "team_other456"


@pytest.fixture
def vf(monkeypatch):
    f = FakeVercel(CLIENT_ID, CLIENT_SECRET, REDIRECT)
    f.add_team(TEAM, "Acme Inc", "acme")
    f.add_team(TEAM2, "Other Co", "other")
    monkeypatch.setattr(outbound, "request", f.route(outbound.request))
    yield f
    f.close()


def make_app(settings, **kw):
    return create_app(dataclasses.replace(
        settings, strata_show_links=True, public_url=PUBLIC, vercel_client_id=CLIENT_ID,
        vercel_client_secret=CLIENT_SECRET, vercel_integration_slug=SLUG, **kw))


@pytest.fixture
def vapp(settings):
    return make_app(settings)


@pytest.fixture
def c(vapp):
    with TestClient(vapp) as client:
        yield client
        drop_databases(vapp)


def q(url):
    return {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}


class World:
    """An owner with an organization and a project."""

    def __init__(self, c, app, vf, *, email="owner@example.com"):
        self.c, self.app, self.vf = c, app, vf
        self.s = account(c, email)
        self.org, self.h = org(c, self.s)
        self.oid = self.org["id"]
        run(app, 3)
        self.ws = c.post(f"/strata/v1/orgs/{self.oid}/token", headers=self.s).json()["workspace_id"]
        self.pid = self.project("shop")

    def project(self, name):
        r = self.c.post("/v1/projects", json={"workspace_id": self.ws, "name": name},
                        headers={**self.h, "Idempotency-Key": uuid.uuid4().hex})
        assert r.status_code == 202, r.text
        pid = r.json()["project"]["id"]
        run(self.app)
        return pid

    def install(self, team=TEAM, *, from_redirect=True, expect=200):
        r = self.c.post(f"/strata/v1/orgs/{self.oid}/vercel:install", headers=self.h)
        assert r.status_code == 200, r.text
        url = r.json()["install_url"]
        assert url.startswith(f"https://vercel.com/integrations/{SLUG}/new?")
        state = q(url)["state"]
        cfg, code = self.vf.install(team)
        r = self.c.post("/strata/v1/vercel/callback", headers=self.s, json={
            "state": state, "state_from_redirect": from_redirect, "code": code, "configuration_id": cfg,
            "team_id": team, "next": "https://vercel.com/acme/~/integrations"})
        assert r.status_code == expect, r.text
        return r.json(), cfg

    def projects(self, inst_id, search=None):
        r = self.c.get(f"/strata/v1/orgs/{self.oid}/vercel/installations/{inst_id}/projects",
                       params={"search": search} if search else None, headers=self.h)
        assert r.status_code == 200, r.text
        return r.json()["items"]

    def link(self, inst_id, vercel_ids, expect=202, pid=None, **opts):
        r = self.c.post(f"/strata/v1/projects/{pid or self.pid}/vercel/links", headers=self.h,
                        json={"installation_id": inst_id, "projects": [{"id": v} for v in vercel_ids], **opts})
        assert r.status_code == expect, r.text
        return r.json()

    def state(self, pid=None):
        return self.c.get(f"/strata/v1/projects/{pid or self.pid}/vercel", headers=self.h).json()

    def api(self, pid=None):
        return self.c.get(f"/strata/v1/projects/{pid or self.pid}/api", headers=self.h).json()


def ops(app, type_):
    with app.state.platform.sessions() as db:
        return list(db.scalars(select(Operation).where(Operation.type == type_).order_by(Operation.created_at)))


def deliver(c, event, *, secret=CLIENT_SECRET, raw=None):
    body = raw if raw is not None else json.dumps(event).encode()
    sig = hmac.new(secret.encode(), body, hashlib.sha1).hexdigest()
    return c.post("/strata/v1/vercel/webhook", content=body,
                  headers={"x-vercel-signature": sig, "Content-Type": "application/json"})


def claims(jwt: str) -> dict:
    return json.loads(base64.urlsafe_b64decode(jwt.split(".")[1] + "=="))


def installed(w, team=TEAM):
    out, cfg = w.install(team)
    assert out["status"] == "installed"
    return out["installation"]["id"], cfg


# ---- configuration --------------------------------------------------------------------------------------------

def test_hidden_when_not_configured(settings, vf):
    app = create_app(dataclasses.replace(settings, public_url=PUBLIC, strata_show_links=True))
    with TestClient(app) as c:
        assert c.get("/strata/v1/vercel/config").json() == {"configured": False, "slug": None}
        s = account(c)
        o, h = org(c, s)
        assert c.get(f"/strata/v1/orgs/{o['id']}/vercel", headers=h).json()["configured"] is False
        r = c.post(f"/strata/v1/orgs/{o['id']}/vercel:install", headers=h)
        assert r.status_code in (400, 501) and "isn't set up" in r.text
        assert deliver(c, {"id": "evt_1", "type": "project.removed"}).status_code == 404
    assert not vf.requests
    # The client secret is never in the settings' repr (and so in no log of them).
    assert CLIENT_SECRET not in repr(dataclasses.replace(settings, vercel_client_secret=CLIENT_SECRET))


# ---- installing (TM-VERCEL-1) -------------------------------------------------------------------------------------

def test_install_flow_exchanges_the_code_once_and_names_the_team(c, vapp, vf):
    w = World(c, vapp, vf)
    out, cfg = w.install()
    assert out["status"] == "installed" and out["organization_id"] == w.oid
    assert out["next"] == "https://vercel.com/acme/~/integrations"
    inst = out["installation"]
    assert inst["team_name"] == "Acme Inc" and inst["configuration_id"] == cfg and inst["status"] == "active"
    ex = [r for r in vf.requests if r["path"] == "/v2/oauth/access_token"]
    assert len(ex) == 1 and ex[0]["json"]["redirect_uri"] == REDIRECT and ex[0]["json"]["client_id"] == CLIENT_ID
    listed = c.get(f"/strata/v1/orgs/{w.oid}/vercel", headers=w.h).json()
    assert [i["team_name"] for i in listed["installations"]] == ["Acme Inc"]
    # Write-only: the token is in the secret store, and in no reply.
    token = next(iter(vf.tokens))
    assert token not in json.dumps(listed) and token not in json.dumps(out)
    with vapp.state.platform.sessions() as db:
        row = db.get(StrataVercelInstallation, inst["id"])
        assert row.secret_ref and token not in json.dumps({k: str(v) for k, v in vars(row).items()})


def test_tm_vercel_1_install_state_is_single_use_bound_and_expires(c, vapp, vf):
    w = World(c, vapp, vf)
    r = c.post(f"/strata/v1/orgs/{w.oid}/vercel:install", headers=w.h)
    state = q(r.json()["install_url"])["state"]
    cfg, code = vf.install(TEAM)
    body = {"state": state, "state_from_redirect": True, "code": code, "configuration_id": cfg, "team_id": TEAM}
    # Someone else's session can't use it.
    other = account(c, "mallory@example.com")
    assert c.post("/strata/v1/vercel/callback", headers=other, json=body).status_code == 401
    # A made-up state is refused, and so is a state with a configuration Vercel didn't install.
    assert c.post("/strata/v1/vercel/callback", headers=w.s, json={**body, "state": "x" * 43}).status_code == 401
    # Used once...
    assert c.post("/strata/v1/vercel/callback", headers=w.s, json=body).status_code == 200
    # ...never twice.
    cfg2, code2 = vf.install(TEAM)
    r = c.post("/strata/v1/vercel/callback", headers=w.s, json={**body, "code": code2, "configuration_id": cfg2})
    assert r.status_code == 401
    # Ten minutes.
    r = c.post(f"/strata/v1/orgs/{w.oid}/vercel:install", headers=w.h)
    late = q(r.json()["install_url"])["state"]
    clock.advance(11 * 60)
    r = c.post("/strata/v1/vercel/callback", headers=w.s, json={**body, "state": late, "code": code2,
                                                                 "configuration_id": cfg2})
    assert r.status_code == 401, r.text
    # A code for one configuration presented as another's is refused after the exchange.
    clock.reset()
    r = c.post(f"/strata/v1/orgs/{w.oid}/vercel:install", headers=w.h)
    st = q(r.json()["install_url"])["state"]
    _, code3 = vf.install(TEAM)
    r = c.post("/strata/v1/vercel/callback", headers=w.s, json={**body, "state": st, "code": code3,
                                                                 "configuration_id": cfg})
    assert r.status_code == 401 and "doesn't match" in r.text


def test_install_without_state_from_vercel_waits_for_confirmation(c, vapp, vf):
    w = World(c, vapp, vf)
    vf.add_project("web", TEAM)
    out, _ = w.install(from_redirect=False)
    assert out["status"] == "confirm" and out["installation"]["team_name"] == "Acme Inc"
    iid = out["installation"]["id"]
    # Nothing can be linked through it until the owner confirms the team.
    assert c.get(f"/strata/v1/orgs/{w.oid}/vercel/installations/{iid}/projects", headers=w.h).status_code == 409
    r = c.post(f"/strata/v1/orgs/{w.oid}/vercel/installations/{iid}:confirm", headers=w.h)
    assert r.status_code == 200 and r.json()["status"] == "active"
    assert [p["name"] for p in w.projects(iid)] == ["web"]


# ---- who may (TM-VERCEL-2) -----------------------------------------------------------------------------------------

def test_tm_vercel_2_only_signed_in_owners_install_and_link(c, vapp, vf):
    w = World(c, vapp, vf)
    iid, _ = installed(w)
    vp = vf.add_project("web", TEAM)
    # A developer of the organization (a /v1 identity, not a signed-in owner) can't.
    r = c.post(f"/v1/tenants/{w.oid}/members", headers=w.h, json={"name": "dev", "email": "dev2@example.com",
                                                                  "role": "member"})
    assert r.status_code == 201, r.text
    dev = {"Authorization": f"Bearer {r.json()['token']}"}
    assert c.post(f"/strata/v1/orgs/{w.oid}/vercel:install", headers=dev).status_code == 403
    assert c.get(f"/strata/v1/orgs/{w.oid}/vercel/installations/{iid}/projects", headers=dev).status_code == 403
    assert c.delete(f"/strata/v1/orgs/{w.oid}/vercel/installations/{iid}", headers=dev).status_code == 403
    r = c.post(f"/strata/v1/projects/{w.pid}/vercel/links", headers=dev,
               json={"installation_id": iid, "projects": [{"id": vp}]})
    assert r.status_code in (403, 404)
    # An identity bound to an environment can't either, even an editor of the project.
    r = c.post(f"/v1/projects/{w.pid}/environments", headers={**w.h, "Idempotency-Key": uuid.uuid4().hex},
               json={"name": "development", "tier": "development"})
    assert r.status_code == 202, r.text
    run(vapp)
    si = c.post(f"/v1/projects/{w.pid}/service-identities", headers=w.h,
                json={"name": "ci", "role": "editor", "environment": "development"})
    assert si.status_code in (200, 201), si.text
    env = {"Authorization": f"Bearer {si.json()['token']}"}
    r = c.post(f"/strata/v1/projects/{w.pid}/vercel/links", headers=env,
               json={"installation_id": iid, "projects": [{"id": vp}]})
    assert r.status_code == 403
    assert c.post(f"/strata/v1/orgs/{w.oid}/vercel:install", headers=env).status_code in (403, 404)
    with vapp.state.platform.sessions() as db:
        assert not db.scalars(select(StrataVercelLink)).all()
        denied = db.scalars(select(AuditEvent).where(AuditEvent.decision == "deny",
                                                     AuditEvent.action.like("strata.vercel.%"))).all()
        assert denied


# ---- projects and environment variables ----------------------------------------------------------------------------

def test_project_list_search_and_pagination(c, vapp, vf):
    w = World(c, vapp, vf)
    iid, _ = installed(w)
    for i in range(60):
        vf.add_project(f"app-{i:02d}", TEAM)
    vf.add_project("not-theirs", TEAM2)
    names = [p["name"] for p in w.projects(iid)]
    assert len(names) == 50 and "not-theirs" not in names  # one page of the installation's team
    assert [p["name"] for p in w.projects(iid, "app-5")] == [f"app-5{i}" for i in range(10)]
    reqs = [r for r in vf.requests if r["path"] == "/v10/projects"]
    assert all(r["query"]["teamId"] == TEAM for r in reqs)
    assert reqs[-1]["query"]["search"] == "app-5"


def test_link_writes_the_env_vars_with_the_documented_shape(c, vapp, vf):
    w = World(c, vapp, vf)
    iid, cfg = installed(w)
    a, b = vf.add_project("web", TEAM), vf.add_project("admin", TEAM)
    out = w.link(iid, [a, b])  # several Vercel projects, one Strata project
    assert len(out["links"]) == 2 and out["operation_id"]
    run(vapp)
    api = w.api()
    for vp in (a, b):
        got = {e["key"]: e for e in vf.env[vp]}
        assert set(got) == {"NEXT_PUBLIC_STRATA_URL", "STRATA_URL", "NEXT_PUBLIC_STRATA_ANON_KEY", "STRATA_ANON_KEY"}
        assert got["STRATA_URL"]["value"] == api["url"] == f"{PUBLIC}/p/{w.pid}"
        assert all(e["type"] == "encrypted" and e["target"] == ["production", "preview", "development"]
                   and e["configurationId"] == cfg for e in got.values())
        assert claims(got["STRATA_ANON_KEY"]["value"])["role"] == "anon"
        assert claims(got["STRATA_ANON_KEY"]["value"])["ref"] == w.pid
    posts = [r for r in vf.requests if r["method"] == "POST" and r["path"].endswith("/env")]
    assert all(r["query"] == {"teamId": TEAM, "upsert": "true"} and isinstance(r["json"], list) for r in posts)
    st = w.state()
    assert [l["status"] for l in st["links"]] == ["synced", "synced"]
    assert not any("service_role" in k.lower() for l in st["links"] for k in l["keys"])
    assert [o.state for o in ops(vapp, "strata.vercel.sync")] == ["succeeded"]


def test_tm_vercel_4_service_role_and_database_url_are_opt_in_sensitive_and_audited(c, vapp, vf):
    w = World(c, vapp, vf)
    iid, _ = installed(w)
    vp = vf.add_project("web", TEAM)
    w.link(iid, [vp], names=["strata", "supabase"], service_role=True)
    run(vapp)
    got = {e["key"]: e for e in vf.env[vp]}
    api = w.api()
    assert got["NEXT_PUBLIC_SUPABASE_URL"]["value"] == api["url"]
    assert got["NEXT_PUBLIC_SUPABASE_ANON_KEY"]["type"] == "encrypted"
    for k in ("STRATA_SERVICE_ROLE_KEY", "SUPABASE_SERVICE_ROLE_KEY"):
        assert got[k]["type"] == "sensitive" and got[k]["target"] == ["production", "preview"]
        assert claims(got[k]["value"])["role"] == "service_role"
    # Never a public (browser) name for a secret.
    assert not [k for k, e in got.items() if k.startswith("NEXT_PUBLIC_") and e["type"] == "sensitive"]
    assert not [k for k in got if k.startswith("NEXT_PUBLIC_") and ("SERVICE" in k or "DATABASE" in k)]
    with vapp.state.platform.sessions() as db:
        ev = db.scalars(select(AuditEvent).where(AuditEvent.action == "credentials.reveal",
                                                 AuditEvent.project_id == w.pid)).all()
        assert any("vercel" in str(e.details.get("what", "")).lower() and "service-role" in e.details["what"] for e in ev)
        link = db.scalars(select(AuditEvent).where(AuditEvent.action == "strata.vercel.link")).one()
        assert link.details["service_role"] is True
    # Only development targeted: refused for secrets.
    vp2 = vf.add_project("dev-only", TEAM)
    r = w.link(iid, [vp2], expect=422, targets=["development"], service_role=True)
    assert "production and preview" in json.dumps(r)


def test_git_branch_mapping_uses_preview_and_git_branch(c, vapp, vf):
    w = World(c, vapp, vf)
    iid, _ = installed(w)
    vp = vf.add_project("web", TEAM)
    w.link(iid, [vp], git_branch="feature/login", targets=["production", "preview"])
    run(vapp)
    assert {(e["key"], tuple(e["target"]), e["gitBranch"]) for e in vf.env[vp]} == {
        (k, ("preview",), "feature/login") for k in ("NEXT_PUBLIC_STRATA_URL", "STRATA_URL",
                                                    "NEXT_PUBLIC_STRATA_ANON_KEY", "STRATA_ANON_KEY")}
    # A Strata branch must exist.
    r = w.link(iid, [vp], expect=404, git_branch="pr-123", strata_branch="pr-123")
    assert "no branch" in json.dumps(r)


# ---- keeping them up to date (TM-VERCEL-9) ------------------------------------------------------------------------------

def test_tm_vercel_9_rotation_resyncs_every_linked_project(c, vapp, vf):
    w = World(c, vapp, vf)
    iid, _ = installed(w)
    a, b = vf.add_project("web", TEAM), vf.add_project("admin", TEAM)
    w.link(iid, [a, b], service_role=True)
    run(vapp)
    old = {vp: {e["key"]: e["value"] for e in vf.env[vp]} for vp in (a, b)}
    ids = {vp: sorted(e["id"] for e in vf.env[vp]) for vp in (a, b)}
    r = c.post(f"/strata/v1/projects/{w.pid}/api:rotate", headers=w.h)
    assert r.status_code == 200
    new = r.json()
    syncs = ops(vapp, "strata.vercel.sync")
    assert len(syncs) == 2 and syncs[-1].request["reason"] == "keys rotated"
    run(vapp)
    for vp in (a, b):
        got = {e["key"]: e["value"] for e in vf.env[vp]}
        assert got["STRATA_ANON_KEY"] != old[vp]["STRATA_ANON_KEY"]
        assert claims(got["STRATA_ANON_KEY"])["gen"] == new["generation"]
        assert sorted(e["id"] for e in vf.env[vp]) == ids[vp]  # updated in place, not duplicated
    # The drift pass has nothing more to do.
    from control_plane.strata.vercel.sync import drift_pass

    assert drift_pass(vapp.state.platform, force=True) == 0


def test_public_url_change_resyncs(c, vapp, vf):
    w = World(c, vapp, vf)
    iid, _ = installed(w)
    vp = vf.add_project("web", TEAM)
    w.link(iid, [vp])
    run(vapp)
    from control_plane.strata.vercel.sync import drift_pass

    p = vapp.state.platform
    p.settings = dataclasses.replace(p.settings, public_url="https://d111.cloudfront.net")
    assert drift_pass(p, force=True) == 1
    assert drift_pass(p, force=True) == 0  # once
    run(vapp)
    got = {e["key"]: e["value"] for e in vf.env[vp]}
    assert got["NEXT_PUBLIC_STRATA_URL"] == f"https://d111.cloudfront.net/p/{w.pid}"
    assert w.state()["links"][0]["status"] == "synced"


def test_transient_vercel_failure_waits_and_retries(c, vapp, vf):
    w = World(c, vapp, vf)
    iid, _ = installed(w)
    vp = vf.add_project("web", TEAM)
    w.link(iid, [vp])
    vf.fail = [503, 503]
    run(vapp)
    assert len(vf.env[vp]) == 4
    assert [o.state for o in ops(vapp, "strata.vercel.sync")] == ["succeeded"]


# ---- never someone else's variables (TM-VERCEL-5) ---------------------------------------------------------------------

def test_tm_vercel_5_existing_variable_is_not_overwritten_and_unlink_removes_only_ours(c, vapp, vf):
    w = World(c, vapp, vf)
    iid, _ = installed(w)
    vp = vf.add_project("web", TEAM)
    theirs = vf.set_env(vp, "STRATA_URL", "https://mine.example", target=("production",))
    other = vf.set_env(vp, "STRIPE_KEY", "sk_live_x", target=("production", "preview"))
    link = w.link(iid, [vp])["links"][0]
    run(vapp)
    st = w.state()["links"][0]
    assert st["status"] == "failed" and "STRATA_URL is already set" in st["last_error"]
    got = {e["id"]: e for e in vf.env[vp]}
    assert got[theirs]["value"] == "https://mine.example"
    op = ops(vapp, "strata.vercel.sync")[0]
    assert op.state == "failed" and "STRATA_URL" in op.failure_reason
    # They remove theirs in Vercel; Retry (Operations page) finishes the job.
    vf.env[vp] = [e for e in vf.env[vp] if e["id"] != theirs]
    r = c.post(f"/v1/operations/{op.id}:retry", headers=w.h)
    assert r.status_code in (200, 202), r.text
    run(vapp)
    assert w.state()["links"][0]["status"] == "synced"
    assert {e["key"] for e in vf.env[vp]} == {"STRIPE_KEY", "STRATA_URL", "STRATA_ANON_KEY", "NEXT_PUBLIC_STRATA_URL",
                                             "NEXT_PUBLIC_STRATA_ANON_KEY"}
    # Unlinking removes the four Strata made, by ID, and nothing else.
    r = c.delete(f"/strata/v1/projects/{w.pid}/vercel/links/{link['id']}", headers=w.h)
    assert r.status_code == 202 and r.json()["operation_id"]
    run(vapp)
    assert [e["id"] for e in vf.env[vp]] == [other]
    deletes = [r for r in vf.requests if r["method"] == "DELETE" and "/env/" in r["path"]]
    assert len(deletes) == 4 and all(not r["path"].endswith(other) for r in deletes)
    assert w.state()["links"] == []


# ---- uninstalling, and the webhook (TM-VERCEL-8) ---------------------------------------------------------------------------

def test_uninstall_deletes_the_configuration_and_forgets_the_token(c, vapp, vf):
    w = World(c, vapp, vf)
    iid, cfg = installed(w)
    vp = vf.add_project("web", TEAM)
    w.link(iid, [vp])
    run(vapp)
    r = c.delete(f"/strata/v1/orgs/{w.oid}/vercel/installations/{iid}", headers=w.h)
    assert r.status_code == 200 and r.json()["removed_on_vercel"] is True
    assert cfg not in vf.configurations and vf.env[vp] == [] and not vf.tokens
    dels = [r for r in vf.requests if r["method"] == "DELETE" and r["path"].startswith("/v1/integrations/")]
    assert dels[0]["path"] == f"/v1/integrations/configuration/{cfg}" and dels[0]["query"] == {"teamId": TEAM}
    with vapp.state.platform.sessions() as db:
        inst = db.get(StrataVercelInstallation, iid)
        assert inst.status == "removed" and inst.secret_ref is None
        assert all(s.deleted_at is not None for s in db.scalars(select(Secret).where(
            Secret.name == "vercel-access-token")))
        assert db.scalars(select(StrataVercelLink)).one().status == "removed"
    assert c.get(f"/strata/v1/orgs/{w.oid}/vercel", headers=w.h).json()["installations"] == []


def test_tm_vercel_8_webhook_signature_size_and_replay(c, vapp, vf):
    w = World(c, vapp, vf)
    iid, cfg = installed(w)
    a, b = vf.add_project("web", TEAM), vf.add_project("admin", TEAM)
    w.link(iid, [a, b])
    run(vapp)
    ev = {"id": "evt_proj_1", "type": "project.removed", "createdAt": 1, "payload": {"team": {"id": TEAM},
                                                                                     "project": {"id": a}}}
    # Unsigned, wrongly signed, signed with another secret: refused before parsing.
    assert c.post("/strata/v1/vercel/webhook", content=json.dumps(ev)).status_code == 401
    assert deliver(c, ev, secret="not-the-secret").status_code == 401
    bad = c.post("/strata/v1/vercel/webhook", content=b"{not json", headers={"x-vercel-signature": "00" * 20})
    assert bad.status_code == 401
    # Too big: refused before and while reading.
    big = b"{" + b" " * (1024 ** 2 + 10) + b"}"
    assert deliver(c, None, raw=big).status_code == 413
    # Good: the link of the removed project is dropped; a replay does nothing more.
    r = deliver(c, ev)
    assert r.status_code == 200 and "1 link" in r.json()["outcome"]
    assert deliver(c, ev).json().get("duplicate") is True
    names = [l["vercel_project_name"] for l in w.state()["links"]]
    assert names == ["admin"]
    # The configuration removed on Vercel: the installation stops, its links stop syncing.
    r = deliver(c, {"id": "evt_cfg_1", "type": "integration-configuration.removed",
                    "payload": {"configuration": {"id": cfg}, "team": {"id": TEAM}}})
    assert r.status_code == 200 and "stopped" in r.json()["outcome"]
    assert [l["status"] for l in w.state()["links"]] == ["removed"]
    with vapp.state.platform.sessions() as db:
        assert db.get(StrataVercelInstallation, iid).status == "removed"
    # Another integration's configuration, or an event type we don't handle: accepted, ignored.
    assert deliver(c, {"id": "evt_x", "type": "deployment.created", "payload": {}}).json()["ignored"]
    assert "not one of ours" in deliver(c, {"id": "evt_y", "type": "integration-configuration.removed",
                                            "payload": {"configuration": {"id": "icfg_unknown"}}}).json()["outcome"]
    from control_plane.strata.vercel.routes import verify_signature

    assert not verify_signature(CLIENT_SECRET, b"x", None) and not verify_signature("", b"x", "ab")


# ---- secrets (TM-VERCEL-3) ---------------------------------------------------------------------------------------------

def test_tm_vercel_3_secrets_only_in_the_value_field_sent_to_vercel(c, vapp, vf, caplog):
    caplog.set_level(logging.DEBUG)
    w = World(c, vapp, vf)
    iid, _ = installed(w)
    vp = vf.add_project("web", TEAM)
    w.link(iid, [vp], service_role=True, names=["strata", "supabase"])
    run(vapp)
    c.post(f"/strata/v1/projects/{w.pid}/api:rotate", headers=w.h)
    run(vapp)
    api = w.api()
    service, token = api["service_role_key"], next(iter(vf.tokens))
    old_service = [e["value"] for e in vf.env[vp] if e["key"] == "STRATA_SERVICE_ROLE_KEY"]
    secrets = [service, token, CLIENT_SECRET] + old_service
    for r in vf.requests:
        hdrs = {k: v for k, v in r["headers"].items() if k != "authorization"}
        assert not any(s in json.dumps(hdrs) for s in secrets)
        assert not any(s in r["path"] + json.dumps(r["query"]) for s in secrets)
        if r["path"] == "/v2/oauth/access_token":
            continue  # the client secret goes to the token exchange, as Vercel requires
        if r["method"] == "POST" and r["path"].endswith("/env"):
            for it in r["json"]:
                assert not any(s in json.dumps({k: v for k, v in it.items() if k != "value"}) for s in secrets)
            continue
        assert not any(s in r["raw"].decode(errors="ignore") for s in secrets), r["path"]
        if r["headers"].get("authorization"):
            assert r["headers"]["authorization"] == f"Bearer {token}"
    with vapp.state.platform.sessions() as db:
        audit = json.dumps([[e.action, e.details] for e in db.scalars(select(AuditEvent))], default=str)
        opdump = json.dumps([[o.request, o.result, o.steps, o.failure_reason] for o in db.scalars(select(Operation))],
                            default=str)
        links = json.dumps([[l.env, l.options, l.last_error] for l in db.scalars(select(StrataVercelLink))],
                           default=str)
    for blob in (audit, opdump, links, caplog.text, json.dumps(w.state()),
                 json.dumps(c.get(f"/strata/v1/orgs/{w.oid}/vercel", headers=w.h).json())):
        assert not any(s in blob for s in secrets)


# ---- isolation (TM-VERCEL-7) ----------------------------------------------------------------------------------------------

def test_tm_vercel_7_one_organization_cannot_use_anothers_installation(c, vapp, vf):
    a = World(c, vapp, vf)
    iid, cfg = installed(a)
    vp = vf.add_project("web", TEAM)
    b = World(c, vapp, vf, email="bob@example.com")
    assert c.get(f"/strata/v1/orgs/{a.oid}/vercel", headers=b.h).status_code == 404
    assert c.get(f"/strata/v1/orgs/{b.oid}/vercel/installations/{iid}/projects", headers=b.h).status_code == 404
    assert c.get(f"/strata/v1/orgs/{a.oid}/vercel/installations/{iid}/projects", headers=b.h).status_code == 404
    r = c.post(f"/strata/v1/projects/{b.pid}/vercel/links", headers=b.h,
               json={"installation_id": iid, "projects": [{"id": vp}]})
    assert r.status_code == 404
    assert c.post(f"/strata/v1/projects/{a.pid}/vercel/links", headers=b.h,
                  json={"installation_id": iid, "projects": [{"id": vp}]}).status_code == 404
    assert c.delete(f"/strata/v1/orgs/{a.oid}/vercel/installations/{iid}", headers=b.h).status_code == 404
    # The same Vercel configuration can't be claimed by a second organization.
    r = c.post(f"/strata/v1/orgs/{b.oid}/vercel:install", headers=b.h)
    st = q(r.json()["install_url"])["state"]
    vf.codes["again"] = {"configuration": cfg, "team": TEAM, "user": "user_1"}
    r = c.post("/strata/v1/vercel/callback", headers=b.s, json={"state": st, "state_from_redirect": True,
                                                                "code": "again", "configuration_id": cfg,
                                                                "team_id": TEAM})
    assert r.status_code == 409
    # A Vercel project of a team the installation isn't on is refused.
    stranger = vf.add_project("theirs", TEAM2)
    r = a.link(iid, [stranger], expect=404)
    assert "can't see" in json.dumps(r)


# ---- the outbound allow-list (TM-VERCEL-6) -----------------------------------------------------------------------------------

def test_tm_vercel_6_calls_go_only_to_api_vercel_com(monkeypatch, vf):
    from control_plane.strata.vercel import client as vc

    with pytest.raises(errors.InvalidRequest):
        vc.check_id("../../v1/user")
    with pytest.raises(errors.InvalidRequest):
        vc.check_id("prj_x?teamId=evil")
    monkeypatch.setattr(vc, "API", "https://metadata.internal")
    with pytest.raises(vc.VercelError, match="not api.vercel.com"):
        vc.projects("t", None)
    assert not vf.requests


@needs_pg  # the shared URL is the real engine endpoint's; the simulated engine has none
def test_database_url_is_opt_in_and_sensitive(c, vapp, vf):
    w = World(c, vapp, vf)
    iid, _ = installed(w)
    vp = vf.add_project("web", TEAM)
    w.link(iid, [vp], names=["strata", "supabase"], database_url=True)
    run(vapp)
    got = {e["key"]: e for e in vf.env[vp]}
    assert w.state()["links"][0]["status"] == "synced", w.state()
    for k in ("STRATA_DATABASE_URL", "POSTGRES_URL"):
        assert got[k]["type"] == "sensitive" and got[k]["target"] == ["production", "preview"]
        assert got[k]["value"].startswith("postgresql://")
    assert "STRATA_SERVICE_ROLE_KEY" not in got
    with vapp.state.platform.sessions() as db:
        ev = db.scalars(select(AuditEvent).where(AuditEvent.action == "credentials.reveal",
                                                 AuditEvent.project_id == w.pid)).all()
        assert any("database-url" in str(e.details.get("what", "")) for e in ev)
