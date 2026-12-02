"""The world the access-rule matrix (tests/test_access_matrix.py) drives every route in: two
organizations (tenants A and B) built the same way, and every kind of caller.

Tenant A is the one probed: its callers are its owner, administrator, developer (editor), read-only
(viewer) and billing members, an agent acting under a delegation (unscoped, and scoped to one
project), a service identity bound to the project, an identity bound to one of its environments,
the project's publishable key, and its data plane's anon key, service_role key and an end user's
access token. Outside it: anonymous callers, a platform operator with and without a grant on A,
the platform administrator token, and tenant B's owner and data-plane keys (the cross-tenant
attacker). Both tenants hold the same objects, so a route's path can be filled with either one's
ids (`World.ids["a"]`, `World.ids["b"]`).

Names and e-mail addresses carry a marker per tenant (MARK["a"], MARK["b"]), so a response leaking
one tenant's data to the other is visible in its body."""
from __future__ import annotations

import dataclasses
import uuid

from control_plane import clock
from tests.conftest import ADMIN

PW = "correct horse battery"
MARK = {"a": "zqa7tenant", "b": "zqb9tenant"}


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def drive(app, rounds: int = 40) -> None:
    for _ in range(rounds):
        app.state.controller.run_until_idle(200)
        clock.advance(2)


def ok(r, *codes):
    assert r.status_code in (codes or (200, 201, 202)), (r.request.method, r.request.url.path, r.status_code, r.text)
    return r.json() if r.content else {}


def _account(c, email):
    r = ok(c.post("/strata/v1/signup", json={"email": email, "password": PW}), 202)
    token = r["delivery"]["link"].split("token=")[1]
    return ok(c.post("/strata/v1/verify", json={"token": token, "password": PW}))["session"]


def _join(c, owner_session, tenant_id, email, role):
    res = ok(c.post(f"/strata/v1/orgs/{tenant_id}/invitations", json={"emails": email, "role": role},
                    headers=bearer(owner_session)), 201)["results"][0]
    token = res["delivery"]["link"].split("token=")[1]
    return ok(c.post("/strata/v1/invitations/signup", json={"token": token, "password": PW}))["session"]


def _org_token(c, session, tenant_id):
    return ok(c.post(f"/strata/v1/orgs/{tenant_id}/token", headers=bearer(session)))["token"]


def build_tenant(c, app, tag: str) -> dict:
    """One organization with a ready project and the objects the routes take ids of. Returns the
    sessions (Strata accounts) and long-lived ids; tokens are minted later (mint_tokens)."""
    m = MARK[tag]
    t: dict = {"tag": tag}
    t["s_owner"] = _account(c, f"owner-{m}@example.com")
    o = ok(c.post("/strata/v1/orgs", json={"name": f"Org {m}", "plan": "pro"}, headers=bearer(t["s_owner"])), 201)
    t["tenant_id"] = o["id"]
    drive(app, 5)
    tok = _org_token(c, t["s_owner"], o["id"])
    h = bearer(tok)
    me = ok(c.get("/v1/whoami", headers=h))
    t["owner_principal"] = me["principal_id"]
    ws = ok(c.get("/v1/workspaces", headers=h))["items"]
    t["workspace_id"] = next(w["id"] for w in ws if w.get("is_default", True))
    r = ok(c.post("/v1/projects", json={"workspace_id": t["workspace_id"], "name": f"app-{m}"},
                  headers={**h, "Idempotency-Key": uuid.uuid4().hex}), 202)
    t["project_id"], t["project_op"] = r["project"]["id"], r["operation"]["id"]
    drive(app)
    proj = ok(c.get(f"/v1/projects/{t['project_id']}", headers=h))
    assert proj["state"] == "ready", proj
    t["publishable_key"] = proj["publishable_key"]
    # A second project in the same workspace: outside what the scoped agent, the project's service
    # identity and the environment's identity may see.
    r = ok(c.post("/v1/projects", json={"workspace_id": t["workspace_id"], "name": f"side-{m}"},
                  headers={**h, "Idempotency-Key": uuid.uuid4().hex}), 202)
    t["side_project_id"] = r["project"]["id"]
    res = ok(c.get(f"/v1/projects/{t['project_id']}/resources", headers=h))["items"]
    t["resource_id"] = next(x["id"] for x in res if x["kind"] == "database")
    t["endpoint_id"] = next((x["id"] for x in res if x["kind"] == "endpoint"), t["resource_id"])
    # Production's own resources: an identity bound to another environment never sees their ids.
    t["production_ids"] = [x["id"] for x in res if x["kind"] in ("branch", "endpoint")]
    assert t["production_ids"], res
    # Members with each Strata role (control_plane/strata/team.py), and a /v1 billing member.
    for role in ("admin", "developer", "read_only"):
        t[f"s_{role}"] = _join(c, t["s_owner"], o["id"], f"{role.replace('_', '')}-{m}@example.com", role)
    members = ok(c.get(f"/strata/v1/orgs/{o['id']}/members", headers=bearer(t["s_owner"])))["items"]
    t["account_ids"] = {x["email"].split("-")[0]: x["account_id"] for x in members}
    b = ok(c.post(f"/v1/tenants/{o['id']}/members",
                  json={"email": f"billing-{m}@example.com", "name": f"billing {m}", "role": "billing"},
                  headers=h), 201)
    t["billing_token"], t["billing_principal"] = b["token"], b["principal"]["id"]
    # An agent, editor on the organization's workspace, with two delegations from the owner.
    ag = ok(c.post(f"/v1/tenants/{o['id']}/agents", json={"name": f"agent-{m}"}, headers=h), 201)
    t["agent_token"], t["agent_id"] = ag["token"], ag["principal"]["id"]
    ok(c.post(f"/v1/workspaces/{t['workspace_id']}/grants", json={"principal_id": t["agent_id"], "role": "editor"},
              headers=h), 201)
    # Delegations need the person's own (non-expiring) credential: the owner's API token.
    t["owner_api_token"] = ok(c.post("/v1/me/tokens", json={"name": "matrix"}, headers=h), 201)["token"]
    hp = bearer(t["owner_api_token"])
    t["delegation"] = ok(c.post("/v1/delegations", json={"agent_id": t["agent_id"]}, headers=hp), 201)["id"]
    t["delegation_scoped"] = ok(c.post("/v1/delegations", json={"agent_id": t["agent_id"],
                                                                "scopes": [t["project_id"]]}, headers=hp), 201)["id"]
    # An environment, a service identity bound to the project and one bound to the environment.
    ok(c.post(f"/v1/projects/{t['project_id']}/environments", json={"name": "staging"},
              headers={**h, "Idempotency-Key": uuid.uuid4().hex}), 200, 201, 202)
    drive(app)
    t["env"] = "staging"
    ok(c.put(f"/v1/projects/{t['project_id']}/environments/staging/secrets/probe", json={"value": f"secret-{m}"},
             headers=h))
    sv = ok(c.post(f"/v1/projects/{t['project_id']}/service-identities", json={"name": f"svc-{m}"}, headers=h), 201)
    t["service_token"], t["service_principal"] = sv["token"], sv["principal"]["id"]
    ev = ok(c.post(f"/v1/projects/{t['project_id']}/service-identities",
                   json={"name": f"envsvc-{m}", "environment": "staging"}, headers=h), 201)
    t["env_token"] = ev["token"]
    t["api"] = ok(c.get(f"/strata/v1/projects/{t['project_id']}/api", headers=h))
    # Objects routes take the ids of (each named with the tenant's marker).
    p, tid = f"/strata/v1/projects/{t['project_id']}", o["id"]
    t["dashboard_id"] = ok(c.post(f"{p}/dashboards", json={"title": f"dash {m}"}, headers=h), 201)["id"]
    t["notebook_id"] = ok(c.post(f"{p}/notebooks", json={"title": f"nb {m}"}, headers=h), 201)["id"]
    t["conversation_id"] = ok(c.post(f"{p}/assistant/conversations", json={"title": f"chat {m}"}, headers=h),
                              201)["id"]
    ok(c.put(f"{p}/terminal/scripts/probe", json={"body": f"echo {m}"}, headers=h))
    ok(c.put(f"{p}/terminal/variables/PROBE", json={"value": m}, headers=h))
    # The project's OAuth server on (its sign-in, consent and token endpoints answer), with a client.
    ok(c.patch(f"{p}/oauth", json={"enabled": True, "dynamic_registration": True}, headers=h))
    t["client_id"] = ok(c.post(f"{p}/oauth/clients", json={"name": f"client {m}",
                                                           "redirect_uris": ["https://app.example.com/cb"]},
                               headers=h), 201)["client_id"]
    t["token_id"] = ok(c.post(f"{p}/agents", json={"name": f"mcp {m}"}, headers=h), 201)["id"]
    inv = ok(c.post(f"/strata/v1/orgs/{tid}/invitations", json={"emails": f"pending-{m}@example.com"},
                    headers=bearer(t["s_owner"])), 201)["results"][0]
    t["invitation_id"] = inv["invitation"]["id"] if "invitation" in inv else inv["id"]
    t["template_id"] = ok(c.post(f"/v1/tenants/{tid}/templates", json={"name": f"tpl-{m}", "spec": {}},
                                 headers=h), 201)["id"]
    t["channel_id"] = ok(c.post(f"/v1/tenants/{tid}/notification-channels",
                                json={"kind": "email", "target": f"ops-{m}@example.com"}, headers=h), 201)["id"]
    t["rule_id"] = ok(c.post(f"/v1/projects/{t['project_id']}/alert-rules",
                             json={"name": f"rule-{m}", "metric": "errors_5m", "threshold": 100}, headers=h), 201)["id"]
    return t


def link_tenants(c, a: dict, b: dict) -> dict:
    """What crosses tenants: a third tenant (C) each of A and B offers its project to, and a platform
    incident that raises an alert on every project in the region."""
    admin = bearer(ADMIN)
    slug = f"corp-{uuid.uuid4().hex[:6]}"
    cten = ok(c.post("/v1/tenants", json={"slug": slug, "name": slug, "home_region": "us-east-1", "plan": "payg",
                                         "admin_email": f"admin@{slug}.example", "admin_name": "c"},
                     headers=admin), 202)
    out = {"tenant_c": cten["tenant"]["id"]}
    region = ok(c.get(f"/v1/projects/{a['project_id']}", headers=bearer(a["owner_api_token"])))["region"]
    ok(c.post("/v1/platform/incidents", json={"region": region, "title": "matrix incident"}, headers=admin), 201)
    for t in (a, b):
        h = bearer(t["owner_api_token"])
        t["transfer_id"] = ok(c.post(f"/v1/projects/{t['project_id']}/transfers", json={"to_tenant": out["tenant_c"]},
                                     headers=h), 201)["id"]
        alerts = ok(c.get(f"/v1/tenants/{t['tenant_id']}/alerts", headers=h))["items"]
        t["alert_id"] = next(x["id"] for x in alerts if x["project_id"] == t["project_id"])
    return out


@dataclasses.dataclass
class World:
    app: object
    client: object
    tenants: dict
    callers: dict  # caller name -> headers
    ids: dict  # "a"/"b" -> {path parameter name: value}
    extra: dict


def mint_tokens(c, app, t: dict) -> dict:
    """Short-lived credentials (org tokens, exchanged agent tokens), minted on the real clock."""
    tid = t["tenant_id"]
    out = {"owner": _org_token(c, t["s_owner"], tid)}
    for role in ("admin", "developer", "read_only"):
        out[role] = _org_token(c, t[f"s_{role}"], tid)

    def exchange(dlg):
        r = ok(c.post("/v1/oauth/token", json={"subject_token": t["owner_api_token"], "actor_token": t["agent_token"],
                                              "audience": "cp-management", "delegation_id": dlg}))
        return r["access_token"]

    out["agent"], out["agent_scoped"] = exchange(t["delegation"]), exchange(t["delegation_scoped"])
    return out
