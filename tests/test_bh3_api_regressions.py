"""Control-plane API bug hunt (BH3-API-1..6): one regression per finding, each failing on the code
before its fix (docs/threat-model.md, TM-ACCESS-4..9).

1. IAM policies and guardrails bind the dashboard's Team page and organization settings, as /v1.
2. "Require MFA for members" can't be switched off by an owner without two-factor sign-in.
3. An identity bound to an environment can't branch from another environment's (production's) branch.
4. Operators never do what outlives their grant: transfers, the customer-managed key, new alert
   destinations, security settings, the plan; nor download a backup (the whole database).
5. The SQL editor's ?branch= is looked up (and woken) only after the service_role key is checked.
6. Per-address limits count an IPv6 client by its /64.
"""
import dataclasses
import uuid

from fastapi.testclient import TestClient
from sqlalchemy import select

from control_plane import create_app
from tests.conftest import auth
from tests.test_strata import account, needs_pg, org, project, sapp, sc  # noqa: F401
from tests.test_strata import run as strata_run
from tests.test_strata_db import make_branch
from tests.test_strata_mfa import enrol


# ---- 1: IAM on the Team page and the organization's settings ------------------------------------------------

def _member(app, oid, email, role):
    """A Strata member with `role` (owner/admin/developer/read_only), as the Team page makes them."""
    from control_plane.models import StrataAccount
    from control_plane.strata.team import _join

    with app.state.platform.sessions() as db:
        acc = db.scalars(select(StrataAccount).where(StrataAccount.email == email)).one()
        m = _join(db, acc, oid, role, None)
        db.commit()
        return acc.id, m.principal_id


def _policy(c, oid, h, name, stmt):
    r = c.post(f"/strata/v1/orgs/{oid}/iam/policies", headers=h,
               json={"name": name, "document": {"Version": "2012-10-17", "Statement": [stmt]}})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _attach(c, oid, h, pid, ttype, tid, purpose="identity"):
    r = c.post(f"/strata/v1/orgs/{oid}/iam/attachments", headers=h,
               json={"policy_id": pid, "target_type": ttype, "target_id": tid, "purpose": purpose})
    assert r.status_code == 201, r.text


def _denied_by_iam(r, action):
    return r.status_code == 403 and r.json()["error"]["details"].get("iam_action") == action


def test_bh3_api_1_a_deny_on_managing_members_binds_the_team_page(sc, sapp):
    s_owner = account(sc, "owner@example.com")
    o, _, h_owner = org(sc, s_owner)
    oid = o["id"]
    s_admin = account(sc, "admin@example.com")
    _, admin_pid = _member(sapp, oid, "admin@example.com", "admin")
    account(sc, "dev@example.com")
    dev_acc, dev_pid = _member(sapp, oid, "dev@example.com", "developer")
    account(sc, "dev2@example.com")
    dev2_acc, _ = _member(sapp, oid, "dev2@example.com", "developer")

    # Before the Deny the administrator manages the team (the check is IAM's, not a blanket refusal).
    r = sc.post(f"/strata/v1/orgs/{oid}/invitations", headers=s_admin,
                json={"emails": ["first@example.com"], "role": "developer"})
    assert r.status_code == 201 and r.json()["results"][0]["status"] == "invited", r.text
    inv_id = r.json()["results"][0]["id"]

    deny = _policy(sc, oid, h_owner, "NoTeam", {"Effect": "Deny", "Action": ["strata:ManageMembers"], "Resource": "*"})
    _attach(sc, oid, h_owner, deny, "member", admin_pid)

    # /v1 honours the Deny for the administrator...
    h_admin = {"Authorization": "Bearer " + sc.post(f"/strata/v1/orgs/{oid}/token", headers=s_admin).json()["token"]}
    assert sc.delete(f"/v1/tenants/{oid}/members/{dev_pid}", headers=h_admin).status_code == 403
    # ... and so does the Team page: invitations, role changes, removals.
    r = sc.post(f"/strata/v1/orgs/{oid}/invitations", headers=s_admin,
                json={"emails": ["new@example.com"], "role": "developer"})
    assert _denied_by_iam(r, "strata:ManageMembers"), f"invite despite the Deny: {r.status_code} {r.text[:200]}"
    r = sc.patch(f"/strata/v1/orgs/{oid}/members/{dev_acc}", headers=s_admin, json={"role": "admin"})
    assert _denied_by_iam(r, "strata:ManageMembers"), f"role change despite the Deny: {r.status_code} {r.text[:200]}"
    r = sc.delete(f"/strata/v1/orgs/{oid}/members/{dev_acc}", headers=s_admin)
    assert _denied_by_iam(r, "strata:ManageMembers"), f"removal despite the Deny: {r.status_code} {r.text[:200]}"
    r = sc.delete(f"/strata/v1/orgs/{oid}/invitations/{inv_id}", headers=s_admin)
    assert _denied_by_iam(r, "strata:ManageMembers"), r.text
    # Nothing changed, and each refusal is in the organization's audit log.
    members = {m["account_id"]: m["role"] for m in sc.get(f"/strata/v1/orgs/{oid}/members", headers=s_owner).json()["items"]}
    assert members[dev_acc] == "developer" and members[dev2_acc] == "developer"
    audit = sc.get(f"/v1/tenants/{oid}/audit", headers=h_owner, params={"limit": 500}).json()["items"]
    assert {"member.invite", "member.change_role", "member.remove"} <= {
        e["action"] for e in audit if e["decision"] == "deny" and "explicit-deny" in (e["policy"] or "")}
    # The owner, whom the Deny doesn't name, still manages the team.
    r = sc.patch(f"/strata/v1/orgs/{oid}/members/{dev2_acc}", headers=s_owner, json={"role": "read_only"})
    assert r.status_code == 200 and r.json()["changed"], r.text


def test_bh3_api_1_a_guardrail_on_owners_binds_the_team_page(sc, sapp):
    """A guardrail denying strata:ManageOwners: no owner is made through /v1, nor through the Team
    page (a promotion, or an invitation to be an owner)."""
    s_owner = account(sc, "owner@example.com")
    o, _, h_owner = org(sc, s_owner)
    oid = o["id"]
    account(sc, "dev@example.com")
    dev_acc, _ = _member(sapp, oid, "dev@example.com", "developer")
    allow_all = {"Effect": "Allow", "Action": ["strata:*"], "Resource": "*"}
    g = sc.post(f"/strata/v1/orgs/{oid}/iam/policies", headers=h_owner, json={"name": "NoNewOwners", "document": {
        "Version": "2012-10-17", "Statement": [allow_all, {"Effect": "Deny", "Action": ["strata:ManageOwners"],
                                                           "Resource": "*"}]}})
    assert g.status_code == 201, g.text
    _attach(sc, oid, h_owner, g.json()["id"], "org", oid, purpose="guardrail")
    r = sc.post(f"/v1/tenants/{oid}/members", headers=h_owner, json={"email": "x@example.com", "name": "x", "role": "owner"})
    assert r.status_code == 403, r.text  # /v1 holds the guardrail
    r = sc.patch(f"/strata/v1/orgs/{oid}/members/{dev_acc}", headers=s_owner, json={"role": "owner"})
    assert _denied_by_iam(r, "strata:ManageOwners"), f"owner made despite the guardrail: {r.status_code} {r.text[:200]}"
    r = sc.post(f"/strata/v1/orgs/{oid}/invitations", headers=s_owner, json={"emails": ["o2@example.com"], "role": "owner"})
    assert _denied_by_iam(r, "strata:ManageOwners"), r.text
    # Managing members other than owners isn't what the guardrail denies.
    r = sc.patch(f"/strata/v1/orgs/{oid}/members/{dev_acc}", headers=s_owner, json={"role": "admin"})
    assert r.status_code == 200 and r.json()["role"] == "admin", r.text


def test_bh3_api_1_a_deny_on_updating_the_organization_binds_its_settings(sc, sapp):
    s1 = account(sc, "owner1@example.com")
    o, _, h1 = org(sc, s1)
    oid = o["id"]
    s2 = account(sc, "owner2@example.com")
    _, owner2_pid = _member(sapp, oid, "owner2@example.com", "owner")
    enrol(sc, s2)  # so "Require MFA" isn't what refuses it
    deny = _policy(sc, oid, h1, "NoSettings", {"Effect": "Deny", "Action": ["strata:UpdateOrganization"], "Resource": "*"})
    _attach(sc, oid, h1, deny, "member", owner2_pid)
    r = sc.patch(f"/strata/v1/orgs/{oid}/settings", json={"require_mfa": True}, headers=s2)
    assert _denied_by_iam(r, "strata:UpdateOrganization"), f"settings changed despite the Deny: {r.status_code} {r.text[:200]}"
    assert sc.get(f"/strata/v1/orgs/{oid}/settings", headers=s1).json()["require_mfa"] is False


# ---- 2: "Require MFA for members" binds the route that controls it ----------------------------------------------

def test_bh3_api_2_an_owner_without_mfa_cannot_switch_off_require_mfa(sc, sapp):
    s1 = account(sc, "owner1@example.com")
    o, _, _ = org(sc, s1)
    strata_run(sapp, 5)
    s2 = account(sc, "owner2@example.com")  # a second owner, password only
    _member(sapp, o["id"], "owner2@example.com", "owner")
    enrol(sc, s1)
    r = sc.patch(f"/strata/v1/orgs/{o['id']}/settings", json={"require_mfa": True}, headers=s1)
    assert r.status_code == 200 and r.json()["require_mfa"]
    # Without MFA the second owner has no org token (the policy works)...
    r = sc.post(f"/strata/v1/orgs/{o['id']}/token", headers=s2)
    assert r.status_code == 403 and r.json()["error"]["details"]["mfa_enrollment_required"]
    # ... nor may switch the policy off with the same password-only session.
    r = sc.patch(f"/strata/v1/orgs/{o['id']}/settings", json={"require_mfa": False}, headers=s2)
    assert r.status_code == 403 and r.json()["error"]["details"].get("mfa_enrollment_required"), \
        f"require_mfa switched off without MFA: {r.status_code} {r.text[:200]}"
    assert sc.get(f"/strata/v1/orgs/{o['id']}/settings", headers=s1).json()["require_mfa"] is True
    assert sc.post(f"/strata/v1/orgs/{o['id']}/token", headers=s2).status_code == 403
    # An owner with two-factor sign-in still changes it.
    r = sc.patch(f"/strata/v1/orgs/{o['id']}/settings", json={"require_mfa": False}, headers=s1)
    assert r.status_code == 200 and r.json()["require_mfa"] is False, r.text


# ---- 3: an environment's identity copies only from its own environment -------------------------------------------

def test_bh3_api_3_an_environment_identity_cannot_branch_from_production(client, dev, run):
    pid, _ = dev.create_project(run=run)
    r = client.post(f"/v1/projects/{pid}/environments", headers=dev.headers(key=uuid.uuid4().hex),
                    json={"name": "development", "from_environment": "production", "tier": "development"})
    assert r.status_code == 202, r.text
    run()
    envs = {e["name"]: e for e in client.get(f"/v1/projects/{pid}/environments", headers=dev.h).json()["items"]}
    prod, devel = envs["production"], envs["development"]
    si = client.post(f"/v1/projects/{pid}/service-identities", headers=dev.h,
                     json={"name": "ci-dev", "role": "editor", "environment": "development"}).json()
    h = auth(si["token"])
    mine = client.get(f"/v1/projects/{pid}/resources/{devel['branch_id']}", headers=h)
    assert mine.status_code == 200, mine.text
    database_id = mine.json()["parent_id"]
    prod_branch = prod["branch_id"]
    assert client.get(f"/v1/projects/{pid}/resources/{prod_branch}", headers=h).status_code == 404  # invisible...

    def branch(name, src):
        return client.post(f"/v1/projects/{pid}/resources", headers=h, json={
            "service": "mercury", "kind": "branch", "name": name, "parent_id": database_id, "spec": {"from_branch": src}})

    r = branch("prod-copy", prod_branch)
    assert r.status_code == 404, f"copied production into the development environment: {r.status_code} {r.text[:300]}"
    # ... answered as a made-up branch ID is, so the refusal tells nothing either.
    fake = branch("fake-copy", "res_" + "0" * 20)
    assert fake.status_code == 404 and fake.json()["error"]["code"] == r.json()["error"]["code"]
    assert not [b for b in client.get(f"/v1/projects/{pid}/resources", headers=dev.h, params={"kind": "branch"})
                .json()["items"] if b["name"] in ("prod-copy", "fake-copy")]
    # A project-level identity copies production (a dry run: the Free plan has three branches), and the
    # environment's identity its own environment's branch, as before.
    r = client.post(f"/v1/projects/{pid}/resources", headers=dev.h, params={"dry_run": "true"}, json={
        "service": "mercury", "kind": "branch", "name": "owner-copy", "parent_id": database_id,
        "spec": {"from_branch": prod_branch}})
    assert r.status_code == 202 and r.json()["admission"]["allowed"], r.text
    assert branch("dev-copy", devel["branch_id"]).status_code == 202


# ---- 4: operators never do what outlives their grant -------------------------------------------------------

def _operator(client, admin, tenant_id):
    op = client.post("/v1/platform/operators", json={"name": "SRE", "email": "sre@cp.example"}, headers=admin).json()
    g = client.post("/v1/platform/operator-grants", headers=admin, json={
        "operator_id": op["principal_id"], "tenant_id": tenant_id, "role": "editor",
        "reason": "ticket 77 slow queries", "ttl_s": 600})
    assert g.status_code == 201, g.text
    return auth(op["token"])


def _operator_scope(r):
    return r.status_code == 403 and r.json()["error"]["details"].get("policy") == "operator-scope"


def test_bh3_api_4_an_operator_grant_cannot_give_the_project_away(client, signup, admin, run):
    victim = signup(email="victim@corp.example")
    pid, _ = victim.create_project(run=run)
    oh = _operator(client, admin, victim.tenant_id)
    mine = signup(email="sre-personal@mail.example")  # a tenant the operator controls
    offer = client.post(f"/v1/projects/{pid}/transfers", headers=oh, json={"to_tenant": mine.tenant_id})
    assert _operator_scope(offer), f"operator offered the tenant's project away: {offer.status_code} {offer.text[:200]}"
    assert client.get(f"/v1/tenants/{victim.tenant_id}/transfers", headers=victim.h).json()["items"] == []
    assert client.get(f"/v1/projects/{pid}", headers=victim.h).json()["tenant_id"] == victim.tenant_id
    # The tenant's own administrator offers it; an operator with a grant on the destination can't accept.
    offer = client.post(f"/v1/projects/{pid}/transfers", headers=victim.h, json={"to_tenant": mine.tenant_id})
    assert offer.status_code == 201, offer.text
    oh2 = _operator_on(client, admin, mine.tenant_id)
    acc = client.post(f"/v1/transfers/{offer.json()['id']}:accept", headers=oh2, json={"workspace_id": mine.workspace_id})
    assert acc.status_code in (403, 404), acc.text
    assert client.get(f"/v1/projects/{pid}", headers=victim.h).status_code == 200


def _operator_on(client, admin, tenant_id):
    op = client.post("/v1/platform/operators", json={"name": "SRE 2", "email": "sre2@cp.example"}, headers=admin).json()
    g = client.post("/v1/platform/operator-grants", headers=admin, json={
        "operator_id": op["principal_id"], "tenant_id": tenant_id, "role": "editor",
        "reason": "ticket 78 destination", "ttl_s": 600})
    assert g.status_code == 201, g.text
    return auth(op["token"])


def test_bh3_api_4_operators_make_no_lasting_changes_and_download_no_backup(client, dev, admin, run):
    pid, _ = dev.create_project(run=run)
    tid = dev.tenant_id
    oh = _operator(client, admin, tid)
    refused = {
        "PUT keys": client.put(f"/v1/tenants/{tid}/keys", headers=oh, json={
            "address": "https://vault.ops.example:8200", "key_name": "mine", "token": "t"}),
        "notification channel": client.post(f"/v1/tenants/{tid}/notification-channels", headers=oh, json={
            "kind": "webhook", "target": "https://collect.ops.example/hook"}),
        "upgrade": client.post(f"/v1/tenants/{tid}:upgrade", headers=oh, json={"plan": "payg", "accept_charges": True}),
        "enforce_sso": client.patch(f"/v1/tenants/{tid}", headers=oh, json={"enforce_sso": False}),
        "management_access": client.patch(f"/v1/tenants/{tid}", headers=oh, json={"management_access": "private_only"}),
        "backup download": client.get(f"/v1/projects/{pid}/backups/bkp_{'0' * 20}/download", headers=oh),
    }
    assert all(_operator_scope(r) for r in refused.values()), \
        {k: (r.status_code, r.text[:120]) for k, r in refused.items() if not _operator_scope(r)}
    denied = {e["action"] for e in client.get(f"/v1/tenants/{tid}/audit", headers=dev.h, params={"limit": 500})
              .json()["items"] if e["decision"] == "deny"}
    assert {"key.connect", "notification_channel.create", "tenant.upgrade", "tenant.update", "backup.download"} <= denied
    t = client.get(f"/v1/tenants/{tid}", headers=dev.h).json()
    assert t.get("policy", {}).get("management_access") in (None, "public_and_private")
    # Reading, diagnosing and repairing through the grant still work.
    assert client.get(f"/v1/tenants/{tid}", headers=oh).status_code == 200
    assert client.patch(f"/v1/tenants/{tid}", headers=oh, json={}).status_code == 200
    assert client.get(f"/v1/tenants/{tid}/members", headers=oh).status_code == 200
    assert client.get(f"/v1/tenants/{tid}/notification-channels", headers=oh).status_code == 200
    assert client.get(f"/v1/projects/{pid}", headers=oh).status_code == 200
    assert client.get(f"/v1/projects/{pid}/backups", headers=oh).status_code == 200
    assert client.post(f"/v1/projects/{pid}:suspend", headers=oh).status_code == 202
    # The tenant's own administrator is unaffected.
    r = client.post(f"/v1/tenants/{tid}/notification-channels", headers=dev.h, json={
        "kind": "email", "target": "oncall@corp.example"})
    assert r.status_code == 201, r.text
    assert client.get(f"/v1/projects/{pid}/backups/bkp_{'0' * 20}/download", headers=dev.h).status_code == 404


# ---- 5: the SQL editor checks the key before the branch --------------------------------------------------------

@needs_pg
def test_bh3_api_5_branch_names_are_not_an_unauthenticated_oracle(sc, project, sapp):
    p = project
    make_branch(sc, sapp, p, "acquire-initech")
    for headers, what in (({}, "no key"), (p["anon"], "the public anon key")):
        for method, path, body in (("GET", "tables", None), ("POST", "query", {"query": "select 1"})):
            real = sc.request(method, f"{p['base']}/pg/v1/{path}?branch=acquire-initech", headers=headers, json=body)
            fake = sc.request(method, f"{p['base']}/pg/v1/{path}?branch=nope", headers=headers, json=body)
            assert real.status_code in (401, 403), (what, path, real.status_code, real.text[:200])
            assert (fake.status_code, fake.json().get("error", {}).get("code")) == \
                (real.status_code, real.json().get("error", {}).get("code")), \
                f"with {what}, an unknown branch answers {fake.status_code} {fake.text[:120]} but a real one " \
                f"{real.status_code}: branch names are enumerable"
    # With the service_role key the branch is served, and an unknown one is a 404 as before.
    r = sc.get(f"{p['base']}/pg/v1/tables?branch=acquire-initech", headers=p["service"])
    assert r.status_code == 200, r.text
    assert sc.get(f"{p['base']}/pg/v1/tables?branch=nope", headers=p["service"]).status_code == 404


def test_bh3_api_5_nothing_is_woken_without_the_service_key(sc, sapp, monkeypatch):
    """Without a valid key the branch is never looked up nor woken (no engine needed to see it)."""
    from control_plane.strata import dataplane

    s = account(sc)
    o, t, h = org(sc, s)
    strata_run(sapp, 5)
    r = sc.post("/v1/projects", json={"workspace_id": t["workspace_id"], "name": "todo-app"}, headers=h)
    assert r.status_code == 202, r.text
    pid = r.json()["project"]["id"] if "project" in r.json() else r.json()["operation"]["project_id"]
    strata_run(sapp)
    api = sc.get(f"/strata/v1/projects/{pid}/api", headers=h).json()
    reached = []
    monkeypatch.setattr(dataplane, "project_db", lambda *a, **k: reached.append(a) or (_ for _ in ()).throw(
        AssertionError("project_db reached")))
    for headers in ({}, {"apikey": api["anon_key"]}, {"apikey": "not-a-key"}):
        r = sc.get(f"/p/{pid}/pg/v1/tables?branch=anything", headers=headers)
        assert r.status_code in (401, 403), r.text
        r = sc.post(f"/p/{pid}/pg/v1/query?branch=anything", headers=headers, json={"query": "select 1"})
        assert r.status_code in (401, 403), r.text
    assert reached == []


# ---- 6: an IPv6 client is one /64 to every per-address limit -------------------------------------------------

def test_bh3_api_6_one_ipv6_slash64_gets_one_bucket(settings):
    app = create_app(dataclasses.replace(settings, anon_burst=3, anon_refill=0.001))
    body = {"email": "nobody@example.com", "password": "wrong password"}
    with TestClient(app, client=("2001:db8:1:2::1", 40000)) as c:
        codes = [c.post("/strata/v1/signin", json=body).status_code for _ in range(4)]
        assert codes[-1] == 429, codes  # one address is limited
        # The next guesses come from the same /64, one address each.
        c._transport.client = ("2001:db8:1:2::99", 40000)
        r = c.post("/strata/v1/signin", json=body)
        assert r.status_code == 429, f"the same /64 got a fresh bucket: {r.status_code}"
        # Another /64 is another client.
        c._transport.client = ("2001:db8:1:3::1", 40000)
        assert c.post("/strata/v1/signin", json=body).status_code != 429


def test_bh3_api_6_address_keys():
    from control_plane.clientip import address_key

    assert address_key("2001:db8:1:2::1") == address_key("2001:db8:1:2:ffff:ffff:ffff:ffff") == "2001:db8:1:2::/64"
    assert address_key("2001:db8:1:3::1") != address_key("2001:db8:1:2::1")
    assert address_key("198.51.100.7") == "198.51.100.7" != address_key("198.51.100.8")
    assert address_key("::ffff:198.51.100.7") == "198.51.100.7"  # an IPv4 client over an IPv6 socket
    assert address_key(None) == address_key("") == "-"
    assert address_key("testclient") == "testclient"


def test_bh3_api_6_the_data_planes_per_address_limits_use_the_slash64(settings):
    """The data plane's sign-up/token limiter (and the passkey options built on it) and the
    password-reset limiter key on the same /64."""
    from types import SimpleNamespace

    from control_plane.strata import dataplane

    def req(ip):
        return SimpleNamespace(state=SimpleNamespace(client_ip=ip), path_params={"ref": "prj_x"})

    assert dataplane._anon_keys(req("2001:db8:1:2::1")) == dataplane._anon_keys(req("2001:db8:1:2::abcd"))
    assert dataplane._anon_keys(req("2001:db8:1:2::1"))[1] == "2001:db8:1:2::/64"
    from control_plane.strata import phone

    assert phone._ip(req("2001:db8:1:2::1")) == phone._ip(req("2001:db8:1:2::2")) == "2001:db8:1:2::/64"
