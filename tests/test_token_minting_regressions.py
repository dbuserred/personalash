"""Short-lived or conditional credentials turned into longer-lived ones, and workspace creation
without a tenant role (bug hunt, round 3):

- An AWS IAM sign-in session (<= 1 h, under its token context) minted a never-expiring API token
  with POST /v1/me/tokens, escaping its binding's lifetime and guardrails keyed on aws:PrincipalArn.
- Disabling an IAM trust binding (TM-IAM-8) didn't end `cpt.` tokens exchanged from its sessions.
- POST /v1/workspaces checked only the caller's kind and tenant.
"""
from tests.conftest import auth
from tests.test_strata import account, org, run, sapp, sc  # noqa: F401  (fixtures)
from tests.test_strata_iam import app, bearer, binding, c, iam, login, role_creds, sts, world  # noqa: F401
from tests.test_strata_team import join, org_token, team  # noqa: F401  (fixtures)


# ---- AWS IAM sessions ----------------------------------------------------------------------------------------

def test_iam_session_can_mint_a_never_expiring_token(c, world, sts):
    """An AWS IAM session is capped at the binding's max_session_s (<= 1 h); POST /v1/me/tokens must not
    turn it into a cp_ token with no expiry and no IAM token context (aws:PrincipalArn etc. gone)."""
    w = world
    binding(c, w, project_id=w["pid"], max_session_s=900)
    r = login(c, w["oid"], role_creds(sts))
    assert r.status_code == 200, r.text
    h = bearer(r.json()["token"])
    r = c.post("/v1/me/tokens", json={"name": "forever"}, headers=h)
    assert r.status_code == 403, f"an IAM session minted a permanent token: {r.status_code} {r.text[:200]}"


def test_disabling_a_trust_binding_does_not_end_an_exchanged_session(c, world, sts):
    """TM-IAM-8: disabling a binding 'revokes the sessions it issued', including a cpt token obtained
    from /v1/oauth/token, which can't mint a fresh permanent cp_ token either."""
    w = world
    b = binding(c, w, project_id=w["pid"])
    tok = login(c, w["oid"], role_creds(sts)).json()["token"]
    ex = c.post("/v1/oauth/token", json={"subject_token": tok, "audience": "cp-management"})
    assert ex.status_code == 200, ex.text
    cpt = ex.json()["access_token"]
    r = iam(c, w, f"/bindings/{b['id']}", "PATCH", {"enabled": False})
    assert r.status_code == 200, r.text
    assert c.get(f"/v1/projects/{w['pid']}", headers=bearer(tok)).status_code == 401
    still = c.get(f"/v1/projects/{w['pid']}", headers=bearer(cpt)).status_code
    minted = c.post("/v1/me/tokens", json={"name": "after-disable"}, headers=bearer(cpt))
    forever = None
    if minted.status_code == 201:
        forever = c.get(f"/v1/projects/{w['pid']}", headers=bearer(minted.json()["token"])).status_code
    assert still == 401 and forever is None, (
        f"after the binding was disabled: exchanged token -> {still}, minted a new token -> "
        f"{minted.status_code}, which reads the project -> {forever}")


def test_minted_token_escapes_a_guardrail_keyed_on_the_aws_principal(c, world, sts):
    """A minted token would carry no IAM token context, so a guardrail that denies this AWS role
    (Condition ArnLike aws:PrincipalArn) would no longer apply to it."""
    from tests.test_strata_iam import ROLE_ARN, attach, policy

    w = world
    binding(c, w, project_id=w["pid"])
    g = policy(c, w, "NoCiRole", {"Effect": "Allow", "Action": "strata:*", "Resource": "*"},
               {"Sid": "DenyCiRole", "Effect": "Deny", "Action": "strata:*", "Resource": "*",
                "Condition": {"ArnLike": {"aws:PrincipalArn": ROLE_ARN}}})
    attach(c, w, g, "org", w["oid"], "guardrail")
    h = bearer(login(c, w["oid"], role_creds(sts)).json()["token"])
    assert c.get(f"/v1/projects/{w['pid']}", headers=h).status_code in (403, 404)  # the guardrail holds
    minted = c.post("/v1/me/tokens", json={"name": "x"}, headers=h)
    via_minted = c.get(f"/v1/projects/{w['pid']}", headers=bearer(minted.json()["token"])).status_code \
        if minted.status_code == 201 else None
    assert minted.status_code != 201 and via_minted is None, (
        f"/v1/me/tokens -> {minted.status_code}; the minted token reads the project -> {via_minted}")


def test_an_exchanged_iam_session_keeps_its_guardrails_and_lifetime(c, world, sts):
    """The exchange carries the IAM sign-in's token context (aws:PrincipalArn) and never outlives it."""
    from tests.test_strata_iam import ROLE_ARN, attach, policy

    from control_plane import clock

    w = world
    binding(c, w, project_id=w["pid"], max_session_s=900)
    tok = login(c, w["oid"], role_creds(sts)).json()["token"]
    clock.advance(800)  # 100 s of the IAM session left, less than an exchanged token's usual lifetime
    ex = c.post("/v1/oauth/token", json={"subject_token": tok, "audience": "cp-management"})
    assert ex.status_code == 200 and ex.json()["expires_in"] <= 100, ex.text
    cpt = bearer(ex.json()["access_token"])
    assert c.get(f"/v1/projects/{w['pid']}", headers=cpt).status_code == 200
    g = policy(c, w, "NoCiRole", {"Effect": "Allow", "Action": "strata:*", "Resource": "*"},
               {"Sid": "DenyCiRole", "Effect": "Deny", "Action": "strata:*", "Resource": "*",
                "Condition": {"ArnLike": {"aws:PrincipalArn": ROLE_ARN}}})
    attach(c, w, g, "org", w["oid"], "guardrail")
    assert c.get(f"/v1/projects/{w['pid']}", headers=cpt).status_code in (403, 404)


# ---- POST /v1/workspaces ---------------------------------------------------------------------------------------

def test_read_only_member_creates_a_workspace_and_a_project(sc, sapp, team):
    oid = team["oid"]
    s = join(sc, team["s"], oid, "ro@example.com", "read_only")
    h = bearer(org_token(sc, s, oid)["token"])
    # As intended, a read-only member can't create a project in the organization's workspace...
    assert sc.post("/v1/projects", json={"workspace_id": team["ws"], "name": "nope"}, headers=h).status_code == 403
    # ...nor a workspace of their own (which would make them its owner).
    r = sc.post("/v1/workspaces", json={"name": "mine"}, headers=h)
    ws_status = r.status_code
    proj_status = None
    if ws_status == 201:
        proj_status = sc.post("/v1/projects", json={"workspace_id": r.json()["id"], "name": "mine"},
                              headers=h).status_code
    assert ws_status == 403, f"read-only member: POST /v1/workspaces -> {ws_status}, then a project there -> {proj_status}"


def test_developers_and_admins_still_create_workspaces(sc, sapp, team):
    oid = team["oid"]
    for email, role in (("dev@example.org", "developer"), ("adm@example.org", "admin")):
        h = bearer(org_token(sc, join(sc, team["s"], oid, email, role), oid)["token"])
        r = sc.post("/v1/workspaces", json={"name": f"ws-{role}"}, headers=h)
        assert r.status_code == 201, (role, r.text)


def test_agent_without_any_grant_creates_a_workspace(client, dev):
    r = client.post(f"/v1/tenants/{dev.tenant_id}/agents", json={"name": "bot"}, headers=dev.h)
    assert r.status_code == 201, r.text
    h = auth(r.json()["token"])
    assert client.get(f"/v1/workspaces/{dev.workspace_id}", headers=h).status_code == 404  # no access at all
    r = client.post("/v1/workspaces", json={"name": "agent-ws"}, headers=h)
    assert r.status_code == 403, f"a grant-less agent created a workspace it owns: {r.status_code}"


def test_a_project_scoped_delegation_does_not_create_workspaces(client, dev, run, platform):
    """A delegation limited to one project grants nothing at tenant level, workspaces included; an
    unscoped one from an administrator to an administrator agent still does."""
    from control_plane.models import RoleBinding

    pid, _ = dev.create_project(run=run)
    agent = client.post(f"/v1/tenants/{dev.tenant_id}/agents", json={"name": "bot"}, headers=dev.h).json()
    aid = agent["principal"]["id"]
    with platform.sessions() as db:  # the agent is a tenant administrator in its own right
        db.add(RoleBinding(tenant_id=dev.tenant_id, principal_id=aid, scope_type="tenant", scope_id=dev.tenant_id,
                           role="admin"))
        db.commit()

    def delegated(scopes):
        d = client.post("/v1/delegations", json={"agent_id": aid, "scopes": scopes}, headers=dev.h)
        assert d.status_code == 201, d.text
        tok = client.post("/v1/oauth/token", json={"subject_token": dev.token, "actor_token": agent["token"],
                                                   "audience": "cp-management", "delegation_id": d.json()["id"]})
        assert tok.status_code == 200, tok.text
        return auth(tok.json()["access_token"])

    assert client.post("/v1/workspaces", json={"name": "scoped"}, headers=delegated([pid])).status_code == 403
    assert client.post("/v1/workspaces", json={"name": "unscoped"}, headers=delegated([])).status_code == 201
