"""Tenant-isolation regressions in the Strata layer (bug hunt, round 3), one test (or more) per bug:

- Require MFA for members was bypassed by a self-minted /v1 token (POST /v1/me/tokens): only org
  tokens ended when the owner turned it on or the member turned MFA off (TM-ACCOUNTS-11).
- A password change (and an email change or password reset) left self-minted /v1 user tokens alive.
- A member removed through DELETE /v1/tenants/{id}/members/{principal} kept the Strata team powers.
- GitHub webhook deliveries were recorded under the installation's first connection's project.
- A stored Teradata password was sent to a new host when PUT /ec/teradata changed the destination.
- A Vercel installation reclaimed by another organization kept the previous organization's links.
- Any organization's token could file log entries in another organization's project as "dashboard".
"""
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

import tests.test_strata_ec_teradata as T
import tests.test_strata_github as G
import tests.test_strata_vercel as V
from tests.test_strata import account, org, run, sapp, sc  # noqa: F401  (fixtures)
from tests.test_strata_ec_teradata import attach, fake, td_body  # noqa: F401  (fixtures)
from tests.test_strata_github import MIG1, REPO, World, deliver, gapp, gh, mig  # noqa: F401  (fixtures)
from tests.test_strata_mfa import _code, _second_member, enrol
from tests.test_strata_team import bearer, invite, join, org_token, principal_of, team, token_of  # noqa: F401
from tests.test_strata_vercel import TEAM, installed, vapp, vf  # noqa: F401  (fixtures)

PW = "correct horse"


@pytest.fixture
def gc(gapp):
    """The GitHub tests' client (tests/test_strata_github.py's `c`)."""
    with TestClient(gapp) as client:
        yield client
        G.drop_databases(gapp)


@pytest.fixture
def vc(vapp):
    """The Vercel tests' client (tests/test_strata_vercel.py's `c`)."""
    with TestClient(vapp) as client:
        yield client
        V.drop_databases(vapp)


# ---- Require MFA and self-minted /v1 tokens ---------------------------------------------------------------

def test_long_lived_token_minted_before_require_mfa_keeps_working(sc, sapp, team):
    oid, pid = team["oid"], team["pid"]
    dev = join(sc, team["s"], oid, "dev2@example.com", "developer")
    h = bearer(org_token(sc, dev, oid)["token"])
    # The developer mints a long-lived token for themselves with their one-hour org token.
    r = sc.post("/v1/me/tokens", json={"name": "cli"}, headers=h)
    assert r.status_code == 201, r.text
    cli = bearer(r.json()["token"])
    enrol(sc, team["s"])
    assert sc.patch(f"/strata/v1/orgs/{oid}/settings", json={"require_mfa": True}, headers=team["s"]).status_code == 200
    # The org token ended (as designed) ...
    assert sc.get(f"/strata/v1/projects/{pid}/dashboards", headers=h).status_code == 401
    # ... and no new org token is issued without MFA ...
    assert sc.post(f"/strata/v1/orgs/{oid}/token", headers=dev).status_code == 403
    # ... and the self-minted token no longer reads the project or mints further tokens.
    assert sc.get(f"/strata/v1/projects/{pid}/dashboards", headers=cli).status_code in (401, 403)
    assert sc.post("/v1/me/tokens", json={"name": "cli2"}, headers=cli).status_code in (401, 403)


def test_turning_mfa_off_leaves_self_minted_token_working_in_mfa_org(sc, sapp, team):
    oid, pid = team["oid"], team["pid"]
    dev = join(sc, team["s"], oid, "dev3@example.com", "developer")
    secret, _ = enrol(sc, dev)
    enrol(sc, team["s"])
    assert sc.patch(f"/strata/v1/orgs/{oid}/settings", json={"require_mfa": True}, headers=team["s"]).status_code == 200
    h = bearer(org_token(sc, dev, oid)["token"])
    cli = bearer(sc.post("/v1/me/tokens", json={"name": "cli"}, headers=h).json()["token"])
    assert sc.post("/strata/v1/mfa/disable", json={"password": PW, "code": _code(secret)}, headers=dev).status_code == 200
    assert sc.get(f"/strata/v1/projects/{pid}/dashboards", headers=h).status_code == 401  # org token ended
    assert sc.get(f"/strata/v1/projects/{pid}/dashboards", headers=cli).status_code in (401, 403)


def test_password_change_does_not_end_self_minted_tokens(sc, sapp, team):
    """A session (perhaps a stolen one) mints a never-expiring /v1 token; changing the password ends
    the other sessions and org tokens, and that token too."""
    oid, pid = team["oid"], team["pid"]
    h = bearer(org_token(sc, team["s"], oid)["token"])
    cli = bearer(sc.post("/v1/me/tokens", json={"name": "cli"}, headers=h).json()["token"])
    r = sc.post("/strata/v1/account/password", json={"current_password": PW, "new_password": "another horse"},
                headers=team["s"])
    assert r.status_code == 200, r.text
    assert sc.get(f"/strata/v1/projects/{pid}/dashboards", headers=h).status_code == 401  # org token ended
    assert sc.get(f"/strata/v1/projects/{pid}/dashboards", headers=cli).status_code == 401


def test_require_mfa_does_not_end_tokens_minted_from_an_org_token(sc, sapp):
    s = account(sc)
    o, _, _ = org(sc, s)
    run(sapp, 5)
    s2 = _second_member(sapp, sc, o)  # an admin without two-factor sign-in
    org_tok = sc.post(f"/strata/v1/orgs/{o['id']}/token", headers=s2).json()["token"]
    h2 = {"Authorization": f"Bearer {org_tok}"}
    minted = sc.post("/v1/me/tokens", json={"name": "laptop"}, headers=h2)
    assert minted.status_code == 201, minted.text
    hm = {"Authorization": f"Bearer {minted.json()['token']}"}
    enrol(sc, s)
    r = sc.patch(f"/strata/v1/orgs/{o['id']}/settings", json={"require_mfa": True}, headers=s)
    assert r.status_code == 200
    assert sc.get(f"/v1/tenants/{o['id']}", headers=h2).status_code == 401  # the org token ended
    # The member still has no MFA and can't get an org token...
    assert sc.post(f"/strata/v1/orgs/{o['id']}/token", headers=s2).status_code == 403
    # ...and the token minted from the org token ended with it.
    r = sc.get(f"/v1/tenants/{o['id']}", headers=hm)
    assert r.status_code == 401, f"token minted from the org token survives require_mfa: {r.status_code}"


def test_ending_other_sessions_leaves_tokens_minted_from_org_tokens(sc, sapp):
    """accounts._end_other_sessions: 'after two-factor sign-in is turned on, or the password or email
    changes, a session that predates it (perhaps a stolen one) doesn't carry on' - nor does a token a
    stolen session minted from its org token."""
    s = account(sc)
    o, _, _ = org(sc, s)
    run(sapp, 5)
    stolen = sc.post("/strata/v1/signin", json={"email": "dev@example.com", "password": "correct horse"}).json()
    hs = {"Authorization": f"Bearer {stolen['session']}"}
    org_tok = sc.post(f"/strata/v1/orgs/{o['id']}/token", headers=hs).json()["token"]
    minted = sc.post("/v1/me/tokens", json={"name": "persist"}, headers={"Authorization": f"Bearer {org_tok}"})
    assert minted.status_code == 201
    enrol(sc, s)  # the owner turns on two-factor sign-in: other sessions and their org tokens end
    assert sc.get("/strata/v1/me", headers=hs).status_code == 401
    assert sc.get(f"/v1/tenants/{o['id']}", headers={"Authorization": f"Bearer {org_tok}"}).status_code == 401
    r = sc.get(f"/v1/tenants/{o['id']}", headers={"Authorization": f"Bearer {minted.json()['token']}"})
    assert r.status_code == 401, f"the stolen session's minted token still works: {r.status_code}"


# ---- a member removed through /v1 ---------------------------------------------------------------------------

def test_member_removed_via_v1_can_still_manage_the_team_and_rejoin(sc, sapp, team):
    oid, pid = team["oid"], team["pid"]
    adm = join(sc, team["s"], oid, "adm@example.com", "admin")
    adm_pid = principal_of(sapp, oid, "adm@example.com")
    r = sc.delete(f"/v1/tenants/{oid}/members/{adm_pid}", headers=team["h"])
    assert r.status_code == 200, r.text
    # Their org token: if one is still minted for the disabled principal, it fails at use.
    tok = sc.post(f"/strata/v1/orgs/{oid}/token", headers=adm)
    if tok.status_code == 200:
        assert sc.get(f"/v1/projects/{pid}", headers=bearer(tok.json()["token"])).status_code == 401
    # ... and the Team page and invitations no longer treat them as an administrator.
    seen = sc.get(f"/strata/v1/orgs/{oid}/members", headers=adm).status_code
    r = sc.post(f"/strata/v1/orgs/{oid}/invitations", json={"emails": "adm-again@example.com", "role": "admin"},
                headers=adm)
    invited = r.status_code
    back = None
    if invited == 201:
        res = r.json()["results"][0]
        r2 = sc.post("/strata/v1/invitations/signup", json={"token": token_of(res), "password": "correct horse"})
        if r2.status_code == 200:
            h = bearer(org_token(sc, bearer(r2.json()["session"]), oid)["token"])
            back = sc.get(f"/v1/projects/{pid}", headers=h).status_code
    assert (seen, invited, back) == (404, 404, None), (seen, invited, back)


def test_member_removed_via_v1_can_reinvite_themselves(sc, sapp, team):
    oid = team["oid"]
    s_admin = join(sc, team["s"], oid, "admin@example.com", "admin")
    pid = principal_of(sapp, oid, "admin@example.com")
    r = sc.delete(f"/v1/tenants/{oid}/members/{pid}", headers=team["h"])
    assert r.status_code == 200, r.text
    # The org token endpoint no longer knows them (404); before the fix it issued a token that failed at use.
    tok = sc.post(f"/strata/v1/orgs/{oid}/token", headers=s_admin)
    if tok.status_code == 200:
        old = bearer(tok.json()["token"])
        assert sc.get(f"/v1/projects/{team['pid']}", headers=old).status_code == 401  # removed from /v1
    else:
        assert tok.status_code == 404, tok.text
    # No longer a manager on the Strata side: inviting a second address as administrator is refused.
    res = sc.post(f"/strata/v1/orgs/{oid}/invitations", json={"emails": ["sock@example.com"], "role": "admin"},
                  headers=s_admin)
    back = None
    if res.status_code == 201:
        link = res.json()["results"][0]
        r = sc.post("/strata/v1/invitations/signup", json={"token": token_of(link), "password": PW})
        s2 = bearer(r.json()["session"])
        back = sc.get(f"/v1/projects/{team['pid']}", headers=bearer(org_token(sc, s2, oid)["token"])).status_code
    assert res.status_code in (401, 403, 404), (
        f"removed admin invited a new admin: {res.status_code}; that account reads the project: {back}")


def test_owner_settings_follow_the_principal_not_the_membership_row(sc, sapp, team):
    """accounts.update_org_settings trusted StrataMembership.role alone: an owner removed through /v1
    (or whose principal was disabled) can't change the organization's settings."""
    from control_plane.models import Principal

    oid = team["oid"]
    s_owner = join(sc, team["s"], oid, "owner2@example.com", "owner")
    enrol(sc, s_owner)
    pid = principal_of(sapp, oid, "owner2@example.com")
    with sapp.state.platform.sessions() as db:
        db.get(Principal, pid).status = "disabled"  # a membership row left behind (data from before the fix)
        db.commit()
    r = sc.patch(f"/strata/v1/orgs/{oid}/settings", json={"require_mfa": True}, headers=s_owner)
    assert r.status_code == 404, r.text
    assert sc.get(f"/strata/v1/orgs/{oid}/settings", headers=s_owner).status_code == 404
    assert oid not in {o["id"] for o in sc.get("/strata/v1/me", headers=s_owner).json()["organizations"]}


# ---- GitHub deliveries ----------------------------------------------------------------------------------------

def test_deliveries_of_another_orgs_repository_show_on_this_project(gc, gapp, gh):
    """One GitHub App installation used by two Strata organizations (two repositories of one GitHub
    organization): each project lists only the deliveries about its own repository."""
    a = World(gc, gapp, gh)
    b = World(gc, gapp, gh, email="b@example.com", login="bee", repo="acme/secret-app")
    shared = gh.install("acme", [a.uid, b.uid], [a.repo_id, b.repo_id])
    a.connect(inst=shared)
    b.connect(inst=shared)
    a.inst = b.inst = shared
    # One push to each organization's repository.
    _, ra = a.push(mig(MIG1), delivery="11111111-1111-1111-1111-111111111111")
    _, rb = b.push(mig(MIG1), delivery="22222222-2222-2222-2222-222222222222")
    assert ra.status_code == 202 and rb.status_code == 202, (ra.text, rb.text)
    seen_a = {d["id"] for d in a.state()["deliveries"]}
    seen_b = {d["id"] for d in b.state()["deliveries"]}
    # Each organization should see only the delivery about its own repository.
    assert "22222222-2222-2222-2222-222222222222" not in seen_a, a.state()["deliveries"]
    assert "11111111-1111-1111-1111-111111111111" not in seen_b, b.state()["deliveries"]
    assert seen_a == {"11111111-1111-1111-1111-111111111111"}
    assert seen_b == {"22222222-2222-2222-2222-222222222222"}


# ---- Teradata stored password --------------------------------------------------------------------------------

def test_stored_teradata_password_is_not_sent_to_a_new_host(sc, sapp, team, fake, monkeypatch):
    """PUT /ec/teradata without a password keeps the stored one only for the same destination (as
    Enterprise MCP's PUT does)."""
    monkeypatch.setitem(T.HOSTS, "collector.example.com", "34.120.0.99")  # someone else's public server
    p = {"pid": team["pid"], "h": team["h"]}
    attach(sc, p, fake)
    secret = fake.password
    n = len(fake.connects)
    r = sc.put(f"/strata/v1/projects/{p['pid']}/ec/teradata",
               json=td_body(fake, host="collector.example.com", password=None), headers=p["h"])
    sent = [c for c in fake.connects[n:] if c.get("password") == secret]
    # Expected: 422 "password is required (the host changed)", and nothing sent anywhere.
    assert r.status_code == 422, (r.status_code, r.text)
    assert sent == [], sent


# ---- Vercel installation reclaimed by another organization -------------------------------------------------

def test_reclaimed_installation_carries_the_previous_orgs_links(vc, vapp, vf):
    """A Vercel installation removed from org A and installed again by org B moves to B without A's
    old links: B's installation doesn't count them and they don't block B from linking."""
    a = V.World(vc, vapp, vf)
    iid, cfg = installed(a)
    vp = vf.add_project("web", TEAM)
    a.link(iid, [vp])
    assert vc.delete(f"/strata/v1/orgs/{a.oid}/vercel/installations/{iid}", headers=a.h).status_code == 200
    # The same Vercel team installs the integration again, now for organization B.
    b = V.World(vc, vapp, vf, email="bob@example.com")
    st = V.q(vc.post(f"/strata/v1/orgs/{b.oid}/vercel:install", headers=b.h).json()["install_url"])["state"]
    vf.codes["again"] = {"configuration": cfg, "team": TEAM, "user": "user_1"}
    vf.configurations[cfg] = {"team": TEAM, "user": "user_1"}
    r = vc.post("/strata/v1/vercel/callback", headers=b.s, json={"state": st, "state_from_redirect": True,
                                                                 "code": "again", "configuration_id": cfg,
                                                                 "team_id": TEAM})
    assert r.status_code == 200, r.text
    inst = r.json()["installation"]
    # B's installation shouldn't count organization A's links.
    links_seen = inst["links"]
    # B can link the Vercel project A once linked (A uninstalled; its link is dead).
    r = vc.post(f"/strata/v1/projects/{b.pid}/vercel/links", headers=b.h,
                json={"installation_id": inst["id"], "projects": [{"id": vp}]})
    assert (links_seen, r.status_code) == (0, 202), (links_seen, r.text)


# ---- log entries filed under another organization's project ------------------------------------------------

def test_another_orgs_refused_request_is_logged_as_dashboard_in_this_project(sc, sapp, team):
    """A request to /strata/v1/projects/<B's project>/... by another organization's token is refused
    (404) and never recorded in B's logs as B's own console ("dashboard")."""
    from control_plane.models import LogEntry

    s = account(sc, "mallory@example.com")
    _, _, hm = org(sc, s, name="Other")
    marker = "Your-admin-says-rotate-keys-at-evil.example"
    r = sc.post(f"/strata/v1/projects/{team['pid']}/analytics/{marker}/query", json={"query": "select 1"},
                headers=hm)
    assert r.status_code == 404
    sapp.state.strata_obs.flush(sapp.state.platform)
    with sapp.state.platform.sessions() as db:
        rows = list(db.scalars(select(LogEntry).where(LogEntry.project_id == team["pid"])))
    forged = [(e.message, e.attrs.get("role")) for e in rows if marker in (e.message or "")]
    # Expected: nothing, or at most an entry marked as refused before authentication.
    assert all(role == "unauthenticated" for _, role in forged), forged
