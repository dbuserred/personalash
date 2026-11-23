"""Tenancy, identity and isolation: TEN-01, TEN-02, TEN-04, TEN-06, TEN-07, CX-07."""
import pytest
import uuid

from control_plane import clock
from tests.conftest import auth


def test_signup_lands_in_private_default_workspace(client, dev):
    """TEN-04: self-serve sign-up creates a free tenant with no payment method and a default workspace."""
    t = client.get(f"/v1/tenants/{dev.tenant_id}", headers=dev.h).json()
    assert t["plan"] == "free" and t["paid_opt_in"] is False and t["state"] == "ready"
    assert set(t["onboarding_checks"].values()) == {"pass"}
    assert "No availability commitment" in t["availability_commitment"]  # HA-10
    ws = client.get("/v1/workspaces", headers=dev.h).json()["items"]
    assert [w["is_default"] for w in ws] == [True]


def test_partly_onboarded_tenant_cannot_create_and_retry_completes_once(client, run, app):
    """TEN-04: interrupting onboarding leaves a recoverable state; a retry completes once."""
    key = uuid.uuid4().hex
    body = {"email": "half@example.com", "name": "Half"}
    r1 = client.post("/v1/signup", json=body, headers={"Idempotency-Key": key})
    assert r1.status_code == 202
    d = r1.json()
    h = auth(d["token"])
    # Not run yet: the tenant is onboarding and cannot create resources.
    r = client.post("/v1/projects", json={"workspace_id": d["workspace"]["id"], "name": "p"}, headers=h)
    assert r.status_code == 409 and "onboarding" in r.json()["error"]["message"]
    # The reply was "lost": retry with the same key.
    r2 = client.post("/v1/signup", json=body, headers={"Idempotency-Key": key})
    assert r2.status_code == 200 and r2.json()["replayed"] is True
    assert r2.json()["operation"]["id"] == d["operation"]["id"]
    assert r2.json()["tenant"]["id"] == d["tenant"]["id"]
    # A replay issues no credential and revokes none: replaying someone's sign-up (their email and
    # key) must not hand over their tenant (security review SR-4).
    assert "token" not in r2.json()
    assert client.get("/v1/whoami", headers=h).status_code == 200
    run()
    assert client.get(f"/v1/tenants/{d['tenant']['id']}", headers=h).json()["state"] == "ready"
    assert client.get("/v1/tenants", headers=auth("test-admin-token")).json()["items"].__len__() == 1


def test_identically_named_projects_in_two_tenants_stay_separate(client, signup, run):
    """TEN-01, CX-07: identical names, zero disclosure across lists, reads, operations, usage, audit."""
    a, b = signup(), signup()
    pa, opa = a.create_project("shop", run=run)
    pb, opb = b.create_project("shop", run=run)
    assert pa != pb
    assert [p["id"] for p in client.get("/v1/projects", headers=a.h).json()["items"]] == [pa]
    assert [p["id"] for p in client.get("/v1/projects", headers=b.h).json()["items"]] == [pb]
    ra = a.one(pa, "endpoint")
    for path in (f"/v1/projects/{pa}", f"/v1/projects/{pa}/resources", f"/v1/projects/{pa}/resources/{ra['id']}",
                 f"/v1/operations/{opa}", f"/v1/projects/{pa}/logs", f"/v1/projects/{pa}/health",
                 f"/v1/projects/{pa}/backups", f"/v1/projects/{pa}/usage", f"/v1/tenants/{a.tenant_id}/audit"):
        r = client.get(path, headers=b.h)
        assert r.status_code == 404, (path, r.status_code)
        assert pa not in r.text and "shop" not in r.text
    # Same message for "exists elsewhere" and "does not exist" (CX-07).
    assert client.get(f"/v1/projects/{pa}", headers=b.h).json()["error"]["message"] == \
        client.get("/v1/projects/prj_" + "0" * 20, headers=b.h).json()["error"]["message"]
    # Mutations too.
    assert client.delete(f"/v1/projects/{pa}", headers=b.h).status_code == 404
    assert client.post(f"/v1/projects/{pb}/resources", headers=b.h, json={
        "service": "mercury", "kind": "endpoint", "name": "x", "parent_id": a.one(pa, "branch")["id"]}).status_code == 422
    # Usage and audit never cross.
    assert all(e["tenant_id"] == b.tenant_id for e in
               client.get(f"/v1/tenants/{b.tenant_id}/audit", headers=b.h).json()["items"])


def test_tenant_name_held_elsewhere_refused_like_any_unavailable_name(client, signup):
    """CX-07: a globally unique name held by another tenant gives the same refusal as any unavailable name."""
    signup(tenant_slug="acme")
    r = client.post("/v1/signup", json={"email": "x@y.example", "name": "X", "tenant_slug": "acme"})
    assert r.status_code == 409 and r.json()["error"]["message"] == "that name is unavailable"


def test_removed_member_loses_access_on_next_request(client, dev, run):
    """TEN-02: a revoked member loses management access within 60 s (here: the next request)."""
    pid, _ = dev.create_project(run=run)
    m = client.post(f"/v1/tenants/{dev.tenant_id}/members", json={"email": "m@x.example", "name": "M", "role": "admin"},
                    headers=dev.h).json()
    mh = auth(m["token"])
    assert client.get(f"/v1/projects/{pid}", headers=mh).status_code == 200
    client.delete(f"/v1/tenants/{dev.tenant_id}/members/{m['principal']['id']}", headers=dev.h)
    assert client.get(f"/v1/projects/{pid}", headers=mh).status_code == 401


def test_operator_access_is_time_limited_scoped_and_logged(client, dev, admin, run):
    """TEN-02: operator access expires on schedule and is audited in the tenant's log."""
    pid, _ = dev.create_project(run=run)
    op = client.post("/v1/platform/operators", json={"name": "SRE", "email": "sre@cp.example"}, headers=admin).json()
    oh = auth(op["token"])
    assert client.get(f"/v1/projects/{pid}", headers=oh).status_code == 404  # no grant, no access
    # The bootstrap admin cannot browse tenant data either.
    assert client.get(f"/v1/projects/{pid}", headers=admin).status_code == 403
    g = client.post("/v1/platform/operator-grants", headers=admin, json={
        "operator_id": op["principal_id"], "tenant_id": dev.tenant_id, "role": "viewer",
        "reason": "ticket 42 investigation", "ttl_s": 600})
    assert g.status_code == 201
    assert client.get(f"/v1/projects/{pid}", headers=oh).status_code == 200
    assert client.post(f"/v1/projects/{pid}:suspend", headers=oh).status_code == 403  # viewer only
    clock.advance(601)
    assert client.get(f"/v1/projects/{pid}", headers=oh).status_code == 404
    events = client.get(f"/v1/tenants/{dev.tenant_id}/audit", params={"action": "operator.grant"}, headers=dev.h).json()
    assert events["items"][0]["details"]["reason"] == "ticket 42 investigation"


def test_audit_records_requester_decision_resource_result(client, dev, signup, run):
    """TEN-02: audit records requester, policy decision, resource and result, including denials."""
    pid, op_id = dev.create_project(run=run)
    viewer = client.post(f"/v1/tenants/{dev.tenant_id}/members", json={"email": "v@x.example", "name": "V"},
                         headers=dev.h).json()
    client.post(f"/v1/projects/{pid}/grants", json={"principal_id": viewer["principal"]["id"], "role": "viewer"},
                headers=dev.h)
    r = client.delete(f"/v1/projects/{pid}", headers=auth(viewer["token"]))
    assert r.status_code == 403
    rows = client.get(f"/v1/tenants/{dev.tenant_id}/audit", headers=dev.h).json()["items"]
    create = next(e for e in rows if e["action"] == "project.create")
    assert create["requester_id"] == dev.user_id and create["decision"] == "allow" and create["operation_id"] == op_id
    denied = next(e for e in rows if e["action"] == "project.delete" and e["decision"] == "deny")
    assert denied["requester_id"] == viewer["principal"]["id"] and denied["policy"] == "role-bindings"
    assert denied["project_id"] == pid and denied["result"] == "denied"


def test_workspace_grants_flow_down_and_add_up(client, dev, run):
    """TEN-07: private until shared; viewer sees but cannot change; editor can; a project grant
    reaches that project only; a workspace dataset is unreadable from another workspace's project."""
    pid, _ = dev.create_project("p1", run=run)
    ds = client.post(f"/v1/workspaces/{dev.workspace_id}/resources", headers=dev.h,
                     json={"kind": "dataset", "name": "orders", "content": "id,total\n1,9"}).json()
    nb = client.post(f"/v1/workspaces/{dev.workspace_id}/resources", headers=dev.h,
                     json={"kind": "notebook", "name": "explore", "content": "select 1"})
    assert nb.status_code == 202
    run()
    ds_id = ds["resource"]["id"]
    assert ds["resource"]["project_id"] is None

    def member(email):
        m = client.post(f"/v1/tenants/{dev.tenant_id}/members", json={"email": email, "name": email},
                        headers=dev.h).json()
        return m["principal"]["id"], auth(m["token"])

    vid, vh = member("viewer@x.example")
    eid, eh = member("editor@x.example")
    pid_only, ph = member("proj@x.example")
    # Private until shared.
    assert client.get(f"/v1/workspaces/{dev.workspace_id}", headers=vh).status_code == 404
    client.post(f"/v1/workspaces/{dev.workspace_id}/grants", json={"principal_id": vid, "role": "viewer"}, headers=dev.h)
    client.post(f"/v1/workspaces/{dev.workspace_id}/grants", json={"principal_id": eid, "role": "editor"}, headers=dev.h)
    client.post(f"/v1/projects/{pid}/grants", json={"principal_id": pid_only, "role": "viewer"}, headers=dev.h)
    # Viewer sees projects and workspace resources, changes nothing.
    assert [p["id"] for p in client.get("/v1/projects", headers=vh).json()["items"]] == [pid]
    assert client.get(f"/v1/workspaces/{dev.workspace_id}/resources/{ds_id}/content", headers=vh).status_code == 200
    assert client.post(f"/v1/projects/{pid}:suspend", headers=vh).status_code == 403
    assert client.post(f"/v1/workspaces/{dev.workspace_id}/resources", headers=vh,
                       json={"kind": "sql_file", "name": "q", "content": "x"}).status_code == 403
    # Editor can change.
    assert client.post(f"/v1/workspaces/{dev.workspace_id}/resources", headers=eh,
                       json={"kind": "sql_file", "name": "q", "content": "x"}).status_code == 202
    # A project grant reaches that project and nothing else in the workspace.
    assert client.get(f"/v1/projects/{pid}", headers=ph).status_code == 200
    assert client.get(f"/v1/workspaces/{dev.workspace_id}/resources", headers=ph).status_code == 404
    # Grants add up: a narrower project grant never removes workspace access.
    client.post(f"/v1/projects/{pid}/grants", json={"principal_id": eid, "role": "viewer"}, headers=dev.h)
    assert client.post(f"/v1/projects/{pid}:suspend", headers=eh).status_code == 202
    # A project in another workspace cannot read the dataset; one in this workspace can.
    other = client.post("/v1/workspaces", json={"name": "other"}, headers=dev.h).json()
    r = client.post("/v1/projects", json={"workspace_id": other["id"], "name": "p2"}, headers=dev.h)
    run()
    p2 = r.json()["project"]["id"]
    sid_other = client.post(f"/v1/projects/{p2}/service-identities", json={"name": "svc"}, headers=dev.h).json()
    sid_same = client.post(f"/v1/projects/{pid}/service-identities", json={"name": "svc"}, headers=dev.h).json()
    path = f"/v1/workspaces/{dev.workspace_id}/resources/{ds_id}/content"
    assert client.get(path, headers=auth(sid_other["token"])).status_code == 404
    assert client.get(path, headers=auth(sid_same["token"])).json()["content"].startswith("id,total")
    # Workspace resources are metered at workspace scope.
    usage = client.get(f"/v1/tenants/{dev.tenant_id}/usage", headers=dev.h).json()
    assert any(line["unit"] == "workspace.byte_hour" for line in usage["lines"])


def test_publishable_key_cannot_do_privileged_operations(client, dev, run):
    """PRJ-03: the publishable key is safe for browsers: no management actions."""
    pid, _ = dev.create_project(run=run)
    pk = client.get(f"/v1/projects/{pid}", headers=dev.h).json()["publishable_key"]
    for method, path in (("GET", f"/v1/projects/{pid}"), ("DELETE", f"/v1/projects/{pid}"),
                         ("POST", f"/v1/projects/{pid}:suspend")):
        r = client.request(method, path, headers=auth(pk))
        assert r.status_code == 403 and "publishable" in r.json()["error"]["message"]


def test_secrets_are_references_and_rotated_credentials_stop_working(client, dev, run, platform):
    """TEN-06: secrets held in regional secret storage and referenced; rotated credentials cannot regain access."""
    pid, _ = dev.create_project(run=run)
    ep = dev.one(pid, "endpoint")
    ref = ep["outputs"]["secret_refs"]["password"]
    assert ref.startswith("secret://us-east-1/")
    creds = client.post(f"/v1/projects/{pid}/resources/{ep['id']}/credentials:reveal", headers=dev.h).json()
    old = creds["password"]
    # The value lives only in the secret store: never in the resource, its operation or the logs.
    assert old not in str(ep)
    assert old not in client.get(f"/v1/projects/{pid}/operations", headers=dev.h).text
    assert old not in client.get(f"/v1/projects/{pid}/logs", headers=dev.h).text
    connect = {"endpoint_id": ep["id"], "user": creds["user"], "password": old}
    assert client.post("/v1/dataplane/connect", json=connect).json()["status"] == "ready"
    r = client.post(f"/v1/projects/{pid}/resources/{ep['id']}:rotate-credentials", headers=dev.headers(key="rot1"))
    assert r.status_code == 202
    run()
    assert client.post("/v1/dataplane/connect", json=connect).status_code == 401
    new = client.post(f"/v1/projects/{pid}/resources/{ep['id']}/credentials:reveal", headers=dev.h).json()["password"]
    assert new != old
    assert client.post("/v1/dataplane/connect", json={**connect, "password": new}).json()["status"] == "ready"
    # The credential.rotated event started the engine's declared workflow (API-06).
    ops = client.get(f"/v1/projects/{pid}/operations", headers=dev.h).json()["items"]
    assert any(o["type"] == "adapter.workflow" and o["trigger"] == "event" and o["state"] == "succeeded" for o in ops)


def test_signing_keys_rotate_with_overlap_and_revoke(client, dev, admin, platform):
    """TEN-06: rotation keeps tokens signed by the old key valid until expiry; revocation is immediate."""
    agent = client.post(f"/v1/tenants/{dev.tenant_id}/agents", json={"name": "bot"}, headers=dev.h).json()
    tok = client.post("/v1/oauth/token", json={"subject_token": agent["token"], "audience": "cp-management"}).json()
    th = auth(tok["access_token"])
    assert client.get("/v1/whoami", headers=th).status_code == 200
    old_kid = tok["access_token"].split(".")[1]
    client.post("/v1/platform/signing-keys:rotate", headers=admin)
    assert client.get("/v1/whoami", headers=th).status_code == 200  # overlap
    client.post(f"/v1/platform/signing-keys/{old_kid}:revoke", headers=admin)
    assert client.get("/v1/whoami", headers=th).status_code == 401
    tok2 = client.post("/v1/oauth/token", json={"subject_token": agent["token"], "audience": "cp-management"}).json()
    assert client.get("/v1/whoami", headers=auth(tok2["access_token"])).status_code == 200


@pytest.mark.parametrize("email", ["dana+demo@example.com", "o'brien@example.com", "x.y_z@example.com",
                                   "++@example.com", "UPPER.Case@example.com"])
def test_signup_accepts_any_valid_email_local_part(client, email):
    """The tenant name is derived from the address; plus-addressing and punctuation must not refuse it."""
    r = client.post("/v1/signup", json={"email": email, "name": "Dana"})
    assert r.status_code == 202, r.text
    slug = r.json()["tenant"]["slug"]
    assert slug == slug.lower() and "+" not in slug and not slug.startswith("-")
