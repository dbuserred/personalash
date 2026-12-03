"""Bug hunt 3: the management API (/v1), tenant isolation and functional regressions.

Templates and PATCH can't copy another tenant's database (TM-ACCT-15), an empty tenant PATCH is
authorized like any other, alerts follow the tenant's membership rules, operators don't mint tenant
identities, /v1/dataplane/work takes the data-plane credential, the MCP server applies the tenant's
network policy and keeps each ID argument in its path segment, environment-bound identities see
only their environment in metrics and health, and two inputs that were 500s are 422s.

The database-copy tests run against the simulated engine and, with CP_TEST_MERCURY_URL, against
real Postgres (where the copy is CREATE DATABASE ... TEMPLATE).
"""
import json
import uuid

import pytest
from fastapi.testclient import TestClient

from control_plane import clock
from control_plane.adapters.mercury import db_name
from tests.conftest import ADMIN, auth


def _mercury(platform):
    return platform.registry.get("mercury")


def _write_secret(client, platform, dev, pid, ep_id):
    """Put a row "secret" = "victim-data" in the endpoint's branch database, on either backend."""
    c = client.post(f"/v1/projects/{pid}/resources/{ep_id}/credentials:reveal", headers=dev.h).json()
    m = _mercury(platform)
    if m.real:
        import psycopg

        with psycopg.connect(c["connection_uri"]) as conn:
            conn.execute("CREATE TABLE kv (k text PRIMARY KEY, v text)")
            conn.execute("INSERT INTO kv VALUES ('secret', 'victim-data')")
    else:
        m.backend.write(c["user"], c["password"], c["database"], "secret", "victim-data")


def _rows(platform, branch_id) -> dict:
    """The key/value rows in a branch's database ({} when it or the table doesn't exist)."""
    m, name = _mercury(platform), db_name(branch_id)
    if not m.real:
        return m.backend.databases.get(name, {}).get("rows", {})
    if not m.backend.database_exists(name):
        return {}
    if not m.backend._run("SELECT 1 FROM pg_catalog.pg_tables WHERE tablename = 'kv'", dbname=name, fetch=True):
        return {}
    return dict(m.backend._run("SELECT k, v FROM public.kv", dbname=name, fetch=True))


def _steal_spec(branch_id):
    return {"services": [], "resources": [
        {"service": "mercury", "kind": "branch", "name": "steal", "parent": "database:main",
         "spec": {"from_branch": branch_id}}]}


# ---- C1: a template can't name another tenant's branch -------------------------------------------------

def test_template_from_branch_copies_another_tenants_database(client, signup, run, platform):
    """A tenant template whose resource spec names a raw branch ID (not "branch:<name>") is
    accepted, and creating a project from it copies another tenant's database into the new branch."""
    victim, attacker = signup(), signup()
    vpid, _ = victim.create_project("victim", run=run)
    vmain = victim.one(vpid, "branch", "main")
    vep = victim.one(vpid, "endpoint", "main-rw")
    _write_secret(client, platform, victim, vpid, vep["id"])

    r = client.post(f"/v1/tenants/{attacker.tenant_id}/templates", headers=attacker.h,
                    json={"name": "grab", "spec": _steal_spec(vmain["id"])})
    assert r.status_code == 422, f"template naming another tenant's branch accepted: {r.status_code}"


def test_template_from_branch_cross_tenant_data_copied(client, signup, run, platform):
    """Same as above, showing the data actually crosses when the template is used."""
    victim, attacker = signup(), signup()
    vpid, _ = victim.create_project("victim", run=run)
    vmain = victim.one(vpid, "branch", "main")
    vep = victim.one(vpid, "endpoint", "main-rw")
    _write_secret(client, platform, victim, vpid, vep["id"])
    r = client.post(f"/v1/tenants/{attacker.tenant_id}/templates", headers=attacker.h,
                    json={"name": "grab", "spec": _steal_spec(vmain["id"])})
    if r.status_code != 201:
        return  # refused at publish: fixed
    r = client.post("/v1/projects", headers=attacker.headers(key=uuid.uuid4().hex),
                    json={"workspace_id": attacker.workspace_id, "name": "thief", "template": "grab"})
    assert r.status_code == 202, r.text
    run()
    apid = r.json()["project"]["id"]
    steal = [x for x in attacker.resources(apid, kind="branch") if x["name"] == "steal"]
    if steal:
        rows = _rows(platform, steal[0]["id"])
        assert "secret" not in rows, "attacker's branch holds the victim tenant's data"


def test_a_template_stored_with_a_raw_branch_id_is_refused_when_used(client, signup, run, platform):
    """A version published before the check (stored as is) can't copy anything either: the project's
    create refuses the raw ID, and the engine is never asked to copy (bring_up re-checks)."""
    from control_plane.models import Template

    victim, attacker = signup(), signup()
    vpid, _ = victim.create_project("victim", run=run)
    vmain = victim.one(vpid, "branch", "main")
    _write_secret(client, platform, victim, vpid, victim.one(vpid, "endpoint", "main-rw")["id"])
    with platform.sessions() as db:
        db.add(Template(publisher=attacker.tenant_id, name="old-grab", version=1, description="",
                        spec=_steal_spec(vmain["id"]), published_by=attacker.user_id))
        db.commit()
    r = client.post("/v1/projects", headers=attacker.headers(key=uuid.uuid4().hex),
                    json={"workspace_id": attacker.workspace_id, "name": "thief", "template": "old-grab"})
    assert r.status_code == 202, r.text
    run()
    op = attacker.op(r.json()["operation"]["id"])
    assert op["state"] == "failed" and op["failure"]["class"] == "validation", op
    for b in attacker.resources(r.json()["project"]["id"], kind="branch"):
        assert "secret" not in _rows(platform, b["id"])


def test_template_references_only_branches_it_names_under_the_same_database(client, dev, run):
    """Templates refer to their own entities by name; IDs, unknown settings and platform-set
    fields are refused. The platform's postgres-dev-branch template (branch:main) still works."""
    pid, _ = dev.create_project(run=run)
    main = dev.one(pid, "branch", "main")["id"]
    url = f"/v1/tenants/{dev.tenant_id}/templates"

    def publish(spec_for_branch, extra=()):
        res = [{"service": "mercury", "kind": "branch", "name": "b1", "parent": "database:main",
                "spec": spec_for_branch}, *extra]
        return client.post(url, headers=dev.h, json={"name": "t", "spec": {"services": [], "resources": res}})

    assert publish({"from_branch": main}).status_code == 422  # even this tenant's own ID
    assert publish({"from_branch": "branch:nope"}).status_code == 422
    assert publish({"restore_from_backup": "bkp_" + "0" * 20}).status_code == 422
    assert publish({"from_branch": "branch:main", "copy_from_database": "b_x"}).status_code == 422
    endpoint_from = [{"service": "mercury", "kind": "endpoint", "name": "e1", "parent": "branch:b1",
                      "spec": {"from_branch": "branch:main"}}]
    assert publish({}, endpoint_from).status_code == 422
    assert publish({"from_branch": "branch:main", "ttl_s": 3600}).status_code == 201
    r = dev.create_project("from-template", run=run, template="postgres-dev-branch")
    assert dev.one(r[0], "branch", "dev")["requested"]["from_branch"] == dev.one(r[0], "branch", "main")["id"]


# ---- C2: PATCH can't change what a branch is copied from -------------------------------------------------

def test_patch_branch_spec_from_branch_to_another_tenants_branch(client, signup, run, platform, monkeypatch):
    """POST /resources checks from_branch is a live branch of the same database, PATCH doesn't.
    A branch whose create failed is patched to from_branch=<another tenant's branch> and its
    create retried: the new database is copied from the other tenant's."""
    victim, attacker = signup(), signup()
    vpid, _ = victim.create_project("victim", run=run)
    vmain = victim.one(vpid, "branch", "main")
    vep = victim.one(vpid, "endpoint", "main-rw")
    _write_secret(client, platform, victim, vpid, vep["id"])
    m = _mercury(platform)

    apid, _ = attacker.create_project("thief", run=run)
    adb = attacker.one(apid, "database", "main")
    real = m._branch
    monkeypatch.setattr(m, "_branch", lambda req: (_ for _ in ()).throw(RuntimeError("engine hiccup"))
                        if req.action == "create" else real(req))
    r = client.post(f"/v1/projects/{apid}/resources", headers=attacker.h, json={
        "service": "mercury", "kind": "branch", "name": "b2", "parent_id": adb["id"], "spec": {}})
    assert r.status_code == 202, r.text
    create_op, bid = r.json()["operation"]["id"], r.json()["resource"]["id"]
    for _ in range(5):
        run()
        clock.advance(10)
    assert attacker.op(create_op)["state"] == "failed"
    monkeypatch.setattr(m, "_branch", real)
    p = client.patch(f"/v1/projects/{apid}/resources/{bid}", headers=attacker.h,
                     json={"spec": {"from_branch": vmain["id"]}})
    if p.status_code == 202:
        client.post(f"/v1/operations/{create_op}:retry", headers=attacker.h)
        run()
    rows = _rows(platform, bid)
    assert p.status_code == 422 and "secret" not in rows, (p.status_code, rows)


def test_a_retried_create_rechecks_a_from_branch_changed_behind_the_api(client, signup, run, platform, monkeypatch):
    """Whatever stored the spec, the engine copies only a live branch of the same database: a create
    retried after from_branch was changed in the store fails as a validation error and copies nothing."""
    from control_plane.models import Resource

    victim, attacker = signup(), signup()
    vpid, _ = victim.create_project("victim", run=run)
    vmain = victim.one(vpid, "branch", "main")
    _write_secret(client, platform, victim, vpid, victim.one(vpid, "endpoint", "main-rw")["id"])
    m = _mercury(platform)
    apid, _ = attacker.create_project("thief", run=run)
    real = m._branch
    monkeypatch.setattr(m, "_branch", lambda req: (_ for _ in ()).throw(RuntimeError("engine hiccup"))
                        if req.action == "create" else real(req))
    r = client.post(f"/v1/projects/{apid}/resources", headers=attacker.h, json={
        "service": "mercury", "kind": "branch", "name": "b2", "parent_id": attacker.one(apid, "database")["id"],
        "spec": {}})
    create_op, bid = r.json()["operation"]["id"], r.json()["resource"]["id"]
    for _ in range(5):
        run()
        clock.advance(10)
    monkeypatch.setattr(m, "_branch", real)
    with platform.sessions() as db:
        db.get(Resource, bid).spec = {"from_branch": vmain["id"]}
        db.commit()
    assert client.post(f"/v1/operations/{create_op}:retry", headers=attacker.h).status_code in (200, 202)
    run()
    op = attacker.op(create_op)
    assert op["state"] == "failed" and op["failure"]["class"] == "validation", op
    assert "secret" not in _rows(platform, bid)


def test_patch_keeps_create_only_fields_and_post_refuses_platform_set_ones(client, dev, run):
    pid, _ = dev.create_project(run=run)
    main = dev.one(pid, "branch", "main")
    db_ = dev.one(pid, "database")
    r = client.post(f"/v1/projects/{pid}/resources", headers=dev.h, json={
        "service": "mercury", "kind": "branch", "name": "dev", "parent_id": db_["id"],
        "spec": {"from_branch": main["id"], "ttl_s": 3600}})
    assert r.status_code == 202, r.text
    run()
    bid = r.json()["resource"]["id"]
    # Re-sending the same value (a full spec) is fine; another branch, even this tenant's, isn't.
    same = client.patch(f"/v1/projects/{pid}/resources/{bid}", headers=dev.h,
                        json={"spec": {"from_branch": main["id"], "ttl_s": 7200}})
    assert same.status_code == 202, same.text
    run()
    other = client.patch(f"/v1/projects/{pid}/resources/{bid}", headers=dev.h, json={"spec": {"from_branch": bid}})
    assert other.status_code == 422
    gone = client.patch(f"/v1/projects/{pid}/resources/{bid}", headers=dev.h,
                        json={"spec": {"restore_from_backup": "bkp_" + "0" * 20}})
    assert gone.status_code == 422
    post = client.post(f"/v1/projects/{pid}/resources", headers=dev.h, json={
        "service": "mercury", "kind": "branch", "name": "fake", "parent_id": db_["id"],
        "spec": {"restore_from_backup": "bkp_" + "0" * 20}})
    assert post.status_code == 422


# ---- H1: an empty tenant PATCH is authorized like any other ----------------------------------------------

def test_patch_tenant_with_empty_body_reads_another_tenant(client, signup):
    """PATCH /v1/tenants/{id} with no fields skips every authorization check and returns the
    tenant's full view (name, slug, policy, plan) to any authenticated caller of any tenant."""
    victim, attacker = signup(), signup()
    r = client.patch(f"/v1/tenants/{victim.tenant_id}", headers=attacker.h, json={})
    assert r.status_code == 404, f"{r.status_code} {r.text[:200]}"


def test_empty_tenant_patch_needs_a_tenant_admin_and_writes_nothing_for_strangers(client, signup, run, admin):
    victim, attacker = signup(), signup()
    pid, _ = victim.create_project(run=run)
    pk = client.get(f"/v1/projects/{pid}", headers=victim.h).json()["publishable_key"]
    assert client.patch(f"/v1/tenants/{victim.tenant_id}", headers=auth(pk), json={}).status_code == 403
    # A stranger asking for a platform field learns nothing either.
    assert client.patch(f"/v1/tenants/{victim.tenant_id}", headers=attacker.h,
                        json={"plan": "payg"}).status_code == 404
    assert client.patch(f"/v1/tenants/{victim.tenant_id}", headers=victim.h, json={}).status_code == 200
    assert client.patch(f"/v1/tenants/{victim.tenant_id}", headers=admin, json={}).status_code == 200
    rows = client.get(f"/v1/tenants/{victim.tenant_id}/audit", params={"action": "tenant.update"},
                      headers=victim.h).json()["items"]
    assert {e["requester_id"] for e in rows if e["decision"] == "allow"} <= {victim.user_id, "platform:admin"}


# ---- H2, L2: alerts follow the tenant's membership rules -------------------------------------------------

def _tenant_alert(client, dev, run):
    ch = client.post(f"/v1/tenants/{dev.tenant_id}/notification-channels", headers=dev.h,
                     json={"kind": "email", "target": "oncall-secret@corp.example"})
    assert ch.status_code == 201, ch.text
    t = client.post(f"/v1/tenants/{dev.tenant_id}/notification-channels/{ch.json()['id']}:test", headers=dev.h)
    assert t.status_code == 202, t.text
    run()
    return t.json()["alert_id"]


def test_publishable_key_lists_and_reads_tenant_alerts(client, dev, run):
    """A publishable key ships inside client apps; authorize() refuses it every privileged
    operation and _tenant_member refuses it members/limits/budgets, but the alert list and the
    alert record (with each delivery's channel target) answer it."""
    pid, _ = dev.create_project(run=run)
    alert_id = _tenant_alert(client, dev, run)
    pk = client.get(f"/v1/projects/{pid}", headers=dev.h).json()["publishable_key"]
    lst = client.get(f"/v1/tenants/{dev.tenant_id}/alerts", headers=auth(pk))
    one = client.get(f"/v1/alerts/{alert_id}", headers=auth(pk))
    assert lst.status_code in (403, 404) and one.status_code in (403, 404), \
        (lst.status_code, [a["id"] for a in lst.json().get("items", [])], one.status_code,
         [(d.get("channel_target")) for d in one.json().get("deliveries", [])])


def test_project_service_identity_reads_tenant_alerts(client, dev, run):
    """A service identity bound to one project (no tenant role) reads the tenant's alerts and
    the channel targets they were delivered to."""
    pid, _ = dev.create_project(run=run)
    alert_id = _tenant_alert(client, dev, run)
    si = client.post(f"/v1/projects/{pid}/service-identities", headers=dev.h,
                     json={"name": "ci", "role": "viewer"}).json()
    one = client.get(f"/v1/alerts/{alert_id}", headers=auth(si["token"]))
    assert one.status_code in (403, 404), [d.get("channel_target") for d in one.json().get("deliveries", [])]


def test_project_service_identity_lists_its_project_alerts_only(client, dev, run):
    pid, _ = dev.create_project(run=run)
    tenant_alert = _tenant_alert(client, dev, run)
    ch = client.post(f"/v1/tenants/{dev.tenant_id}/notification-channels", headers=dev.h,
                     json={"kind": "email", "target": "proj@corp.example", "project_id": pid}).json()
    project_alert = client.post(f"/v1/tenants/{dev.tenant_id}/notification-channels/{ch['id']}:test",
                                headers=dev.h).json()["alert_id"]
    run()
    si = client.post(f"/v1/projects/{pid}/service-identities", headers=dev.h,
                     json={"name": "ci", "role": "viewer"}).json()
    ids = {a["id"] for a in client.get(f"/v1/tenants/{dev.tenant_id}/alerts", headers=auth(si["token"])).json()["items"]}
    assert project_alert in ids and tenant_alert not in ids
    mine = {a["id"] for a in client.get(f"/v1/tenants/{dev.tenant_id}/alerts", headers=dev.h).json()["items"]}
    assert {project_alert, tenant_alert} <= mine


def test_project_viewer_sees_channel_targets_hidden_from_non_admins(client, dev, run):
    """GET /notification-channels needs a tenant administrator; GET /alerts/{id} hands any viewer
    of the alert's project the target of every channel it was delivered to."""
    pid, _ = dev.create_project(run=run)
    ch = client.post(f"/v1/tenants/{dev.tenant_id}/notification-channels", headers=dev.h,
                     json={"kind": "email", "target": "pager-escalation@corp.example", "project_id": pid}).json()
    alert_id = client.post(f"/v1/tenants/{dev.tenant_id}/notification-channels/{ch['id']}:test",
                           headers=dev.h).json()["alert_id"]
    run()
    v = client.post(f"/v1/tenants/{dev.tenant_id}/members", headers=dev.h,
                    json={"email": "viewer@corp.example", "name": "V"}).json()
    client.post(f"/v1/projects/{pid}/grants", headers=dev.h, json={"principal_id": v["principal"]["id"], "role": "viewer"})
    vh = auth(v["token"])
    assert client.get(f"/v1/tenants/{dev.tenant_id}/notification-channels", headers=vh).status_code == 403
    targets = [d.get("channel_target") for d in client.get(f"/v1/alerts/{alert_id}", headers=vh).json()["deliveries"]]
    assert "pager-escalation@corp.example" not in targets, targets
    admin_view = client.get(f"/v1/alerts/{alert_id}", headers=dev.h).json()["deliveries"]
    assert [d["channel_target"] for d in admin_view] == ["pager-escalation@corp.example"]


def test_operators_list_and_read_alerts_through_the_same_grant(client, dev, admin, run):
    alert_id = _tenant_alert(client, dev, run)
    op = client.post("/v1/platform/operators", json={"name": "SRE", "email": "sre2@cp.example"}, headers=admin).json()
    oh = auth(op["token"])
    assert client.get(f"/v1/tenants/{dev.tenant_id}/alerts", headers=oh).status_code in (403, 404)
    assert client.get(f"/v1/alerts/{alert_id}", headers=oh).status_code in (403, 404)
    client.post("/v1/platform/operator-grants", headers=admin, json={
        "operator_id": op["principal_id"], "tenant_id": dev.tenant_id, "role": "editor",
        "reason": "ticket 44 alert storm", "ttl_s": 600})
    lst = client.get(f"/v1/tenants/{dev.tenant_id}/alerts", headers=oh)
    assert lst.status_code == 200 and alert_id in {a["id"] for a in lst.json()["items"]}
    assert client.get(f"/v1/alerts/{alert_id}", headers=oh).status_code == 200


# ---- H3: an operator grant can't mint the tenant's identities ---------------------------------------------

def _operator(client, admin, tenant_id, role="editor", email="sre@cp.example"):
    op = client.post("/v1/platform/operators", json={"name": "SRE", "email": email}, headers=admin).json()
    g = client.post("/v1/platform/operator-grants", headers=admin, json={
        "operator_id": op["principal_id"], "tenant_id": tenant_id, "role": role,
        "reason": "ticket 43 incident", "ttl_s": 600})
    assert g.status_code == 201
    return auth(op["token"])


def test_operator_grant_cannot_be_turned_into_permanent_tenant_admin(client, dev, admin, run):
    """require_tenant_admin lets an operator with an editor grant through, so the operator can add
    a member with role admin and receives that member's non-expiring token. When the grant
    expires, the operator still administers the tenant through it."""
    pid, _ = dev.create_project(run=run)
    op = client.post("/v1/platform/operators", json={"name": "SRE", "email": "sre@cp.example"}, headers=admin).json()
    oh = auth(op["token"])
    g = client.post("/v1/platform/operator-grants", headers=admin, json={
        "operator_id": op["principal_id"], "tenant_id": dev.tenant_id, "role": "editor",
        "reason": "ticket 43 incident", "ttl_s": 600})
    assert g.status_code == 201
    m = client.post(f"/v1/tenants/{dev.tenant_id}/members", headers=oh,
                    json={"email": "backdoor@ops.example", "name": "x", "role": "admin"})
    clock.advance(601)
    assert client.get(f"/v1/projects/{pid}", headers=oh).status_code == 404  # the grant itself expired
    still = client.get(f"/v1/projects/{pid}", headers=auth(m.json()["token"])).status_code if m.status_code == 201 else None
    assert m.status_code == 403, f"operator created a tenant admin ({m.status_code}); its token works after " \
                                 f"the grant expired: GET project -> {still}"


def test_operator_creates_no_agent_service_identity_or_sso_but_still_repairs(client, dev, admin, run):
    pid, _ = dev.create_project(run=run)
    oh = _operator(client, admin, dev.tenant_id, role="editor")  # grants go up to editor
    assert client.post(f"/v1/tenants/{dev.tenant_id}/agents", headers=oh, json={"name": "bot"}).status_code == 403
    assert client.post(f"/v1/projects/{pid}/service-identities", headers=oh,
                       json={"name": "ci", "role": "editor"}).status_code == 403
    assert client.put(f"/v1/tenants/{dev.tenant_id}/sso", headers=oh, json={
        "issuer": "https://idp.ops.example", "client_id": "x", "client_secret": "y",
        "default_role": "admin", "jit": True}).status_code == 403
    # Nothing was created, and each refusal is in the tenant's audit log.
    members = client.get(f"/v1/tenants/{dev.tenant_id}/members", headers=dev.h).json()["items"]
    assert [m["id"] for m in members] == [dev.user_id]
    denied = {e["action"] for e in client.get(f"/v1/tenants/{dev.tenant_id}/audit", headers=dev.h,
                                              params={"limit": 500}).json()["items"]
              if e["decision"] == "deny" and e["policy"] == "operator-cannot-create-identities"}
    assert {"agent.register", "sso.configure"} <= denied  # a service identity needs owner, beyond any grant
    # Read and repair through the grant still work.
    assert client.get(f"/v1/tenants/{dev.tenant_id}/members", headers=oh).status_code == 200
    assert client.get(f"/v1/projects/{pid}", headers=oh).status_code == 200
    assert client.post(f"/v1/projects/{pid}:suspend", headers=oh).status_code == 202
    # The tenant's own administrator is unaffected.
    assert client.post(f"/v1/tenants/{dev.tenant_id}/agents", headers=dev.h, json={"name": "bot"}).status_code == 201


# ---- M1: /v1/dataplane/work ---------------------------------------------------------------------------

def test_dataplane_work_needs_the_dataplane_credential(client, dev, run, platform):
    """Every other /v1/dataplane/* route except connect (which checks the endpoint password)
    requires the data-plane credential. /work admits work against any endpoint's reservation
    for anyone who names it, so another tenant (or the internet) can use up a tenant's serving
    share, and a negative `cu` frees share that isn't free."""
    pid, _ = dev.create_project(run=run)
    ep = dev.one(pid, "endpoint")["id"]
    r = client.post("/v1/dataplane/work", json={"endpoint_id": ep, "workload_class": "build", "cu": 0.01})
    assert r.status_code == 401, f"unauthenticated work admitted on another tenant's endpoint: {r.status_code} {r.text[:200]}"


def test_dataplane_work_refuses_negative_cu(client, dev, run, platform):
    pid, _ = dev.create_project(run=run)
    ep = dev.one(pid, "endpoint")["id"]

    r = client.post("/v1/dataplane/work", json={"endpoint_id": ep, "workload_class": "build", "cu": -1000},
                    headers=auth(ADMIN))
    assert r.status_code == 422, f"negative work admitted: {r.status_code} {r.text[:200]}"


def test_dataplane_work_with_the_credential_and_on_the_gateways_own_host(client, dev, run, platform):
    from control_plane import errors
    from control_plane.gateway import create_gateway_app

    pid, _ = dev.create_project(run=run)
    ep = dev.one(pid, "endpoint")["id"]
    ok = client.post("/v1/dataplane/work", json={"endpoint_id": ep, "workload_class": "build", "cu": 0.01},
                     headers=auth(ADMIN))
    assert ok.status_code == 200 and ok.json()["admitted_cu"] == 0.01
    assert client.post("/v1/dataplane/work", json={"endpoint_id": ep, "workload_class": "build", "cu": 0.01},
                       headers=dev.h).status_code == 401  # a tenant's own token isn't the data plane's
    for bad in (0, -1):
        with pytest.raises(errors.InvalidRequest):
            platform.gateway.admit_work(ep, "build", bad)
    gw = TestClient(create_gateway_app(platform.gateway, dataplane_token="dp-secret"))
    body = {"endpoint_id": ep, "workload_class": "build", "cu": 0.01}
    assert gw.post("/work", json=body).status_code == 401
    assert gw.post("/work", json=body, headers=auth("wrong")).status_code == 401
    assert gw.post("/work", json={**body, "cu": -5}, headers=auth("dp-secret")).status_code == 422
    assert gw.post("/work", json=body, headers=auth("dp-secret")).status_code == 200
    unset = TestClient(create_gateway_app(platform.gateway))  # no credential configured: admits nothing
    assert unset.post("/work", json=body, headers=auth("")).status_code == 401


# ---- M2, L3: the management MCP server ---------------------------------------------------------------

def test_mcp_tool_argument_cannot_escape_its_path_segment(client, dev, run):
    """_call_api quotes each argument with safe="" ("one path segment each"), but the ASGI
    transport decodes %2F back to "/", so get_project with project_id "P/environments/production/
    secrets/NAME" (a read-only, viewer-level tool) reads an environment secret's value."""
    pid, _ = dev.create_project(run=run)
    assert client.put(f"/v1/projects/{pid}/environments/production/secrets/API_KEY", headers=dev.h,
                      json={"value": "s3cr3t"}).status_code == 200
    tok = client.post("/v1/oauth/token", json={"subject_token": dev.token, "audience": "cp-mcp"}).json()["access_token"]
    r = client.post("/mcp", headers=auth(tok), json={
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "get_project", "arguments": {"project_id": f"{pid}/environments/production/secrets/API_KEY"}}})
    out = r.json()["result"]
    assert out["isError"] and "s3cr3t" not in out["content"][0]["text"], out["structuredContent"]


@pytest.mark.parametrize("value", ["..", "%2e%2e", "a%2Fb", "x/../y", "a b", "a?b=1", "a#b", "é"])
def test_mcp_id_arguments_are_ids(client, dev, run, value):
    pid, _ = dev.create_project(run=run)
    tok = client.post("/v1/oauth/token", json={"subject_token": dev.token, "audience": "cp-mcp"}).json()["access_token"]
    for name, args in (("get_project", {"project_id": value}), ("get_operation", {"operation_id": value}),
                       ("create_branch", {"project_id": pid, "database_id": value, "name": "b"}),
                       ("query_database", {"project_id": pid, "endpoint_id": value, "sql": "select 1"})):
        out = client.post("/mcp", headers=auth(tok), json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                                           "params": {"name": name, "arguments": args}}).json()
        assert out["result"]["isError"] and "must be an ID" in out["result"]["content"][0]["text"], (name, out)
    ok = client.post("/mcp", headers=auth(tok), json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                                      "params": {"name": "get_project", "arguments": {"project_id": pid}}})
    assert ok.json()["result"]["isError"] is False


def test_mcp_honours_private_only_management_access(client, dev, run):
    """A tenant with management_access=private_only refuses every management request that doesn't
    come through its private endpoint (get_ctx). The MCP server authenticates on its own (_caller)
    and never applies that policy: from the public network, tools/list answers and query_database
    passes authorization and the data-grant check."""
    pid, _ = dev.create_project(run=run)
    client.post(f"/v1/projects/{pid}/resources", headers=dev.h, json={
        "service": "mercury", "kind": "endpoint", "name": "ro", "parent_id": dev.one(pid, "branch", "main")["id"],
        "spec": {"mode": "read_only", "max_cu": 1}})
    run()
    ep = dev.one(pid, "endpoint", "ro")["id"]
    client.post(f"/v1/projects/{pid}/resources/{ep}/data-grants", headers=dev.h, json={"principal_id": dev.user_id})
    tok = client.post("/v1/oauth/token", json={"subject_token": dev.token, "audience": "cp-mcp"}).json()["access_token"]
    assert client.patch(f"/v1/tenants/{dev.tenant_id}", headers=dev.h,
                        json={"management_access": "private_only"}).status_code == 200
    assert client.get(f"/v1/projects/{pid}", headers=dev.h).status_code == 403  # the API refuses public
    tools = client.post("/mcp", headers=auth(tok), json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).json()
    q = client.post("/mcp", headers=auth(tok), json={
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "query_database", "arguments": {"project_id": pid, "endpoint_id": ep, "sql": "select 1"}}})
    names = [t["name"] for t in tools.get("result", {}).get("tools", [])]
    qtext = q.json().get("result", {}).get("content", [{}])[0].get("text")
    assert not names and "Postgres backend" not in (qtext or ""), (names, qtext)


def test_mcp_private_only_is_a_403_and_answers_again_once_lifted(client, dev, run):
    dev.create_project(run=run)
    tok = client.post("/v1/oauth/token", json={"subject_token": dev.token, "audience": "cp-mcp"}).json()["access_token"]
    client.patch(f"/v1/tenants/{dev.tenant_id}", headers=dev.h, json={"management_access": "private_only"})
    r = client.post("/mcp", headers=auth(tok), json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "forbidden"
    from control_plane.models import Tenant

    with client.app.state.platform.sessions() as db:  # the API itself can't be reached to lift it: as support would
        t = db.get(Tenant, dev.tenant_id)
        t.policy = {**t.policy, "management_access": "public_and_private"}
        db.commit()
    r = client.post("/mcp", headers=auth(tok), json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert r.status_code == 200 and r.json()["result"]["tools"]


def test_mcp_requests_count_against_the_tenants_read_rate_limit(client, dev, run, monkeypatch):
    dev.create_project(run=run)
    tok = client.post("/v1/oauth/token", json={"subject_token": dev.token, "audience": "cp-mcp"}).json()["access_token"]
    limiter = client.app.state.ratelimiter
    taken = []
    real = limiter.take
    monkeypatch.setattr(limiter, "take", lambda tenant, region, cls, db=None: taken.append((tenant.id, cls))
                        or real(tenant, region, cls, db=db))
    batch = [{"jsonrpc": "2.0", "id": i, "method": "ping"} for i in range(3)] + \
        [{"jsonrpc": "2.0", "method": "notifications/initialized"}]
    assert len(client.post("/mcp", headers=auth(tok), json=batch).json()) == 3
    assert taken == [(dev.tenant_id, "read")] * 3
    monkeypatch.setattr(limiter, "limits", lambda tenant, cls: (1, 0.000001))
    from control_plane.models import RateBucket

    with client.app.state.platform.sessions() as db:
        db.query(RateBucket).delete()
        db.commit()
    first = client.post("/mcp", headers=auth(tok), json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
    second = client.post("/mcp", headers=auth(tok), json={"jsonrpc": "2.0", "id": 2, "method": "ping"})
    assert first.status_code == 200 and second.status_code == 429


# ---- M4, L1: environment-bound identities, publishable keys -------------------------------------------

def _dev_env_identity(client, dev, run):
    pid, _ = dev.create_project(run=run)
    r = client.post(f"/v1/projects/{pid}/environments", headers=dev.headers(key=uuid.uuid4().hex),
                    json={"name": "development", "from_environment": "production"})
    assert r.status_code == 202, r.text
    run()
    envs = {e["name"]: e for e in client.get(f"/v1/projects/{pid}/environments", headers=dev.h).json()["items"]}
    si = client.post(f"/v1/projects/{pid}/service-identities", headers=dev.h,
                     json={"name": "ci-dev", "role": "editor", "environment": "development"}).json()
    return pid, envs, auth(si["token"])


def test_environment_identity_metrics_list_production_resources(client, dev, run):
    pid, envs, h = _dev_env_identity(client, dev, run)
    prod_ep = envs["production"]["endpoint_id"]
    assert client.get(f"/v1/projects/{pid}/resources/{prod_ep}", headers=h).status_code == 404  # as designed
    m = client.get(f"/v1/projects/{pid}/metrics", headers=h)
    ids = {r["id"] for r in m.json().get("resources", [])}
    assert prod_ep not in ids, "GET /metrics lists the production endpoint (state, CU, connections) " \
                               "to an identity bound to development"


def test_environment_identity_metrics_show_its_own_environment(client, dev, run):
    pid, envs, h = _dev_env_identity(client, dev, run)
    prod = {envs["production"]["endpoint_id"], envs["production"]["branch_id"]}
    mine = {envs["development"]["endpoint_id"], envs["development"]["branch_id"]}
    m = client.get(f"/v1/projects/{pid}/metrics", headers=h).json()
    assert {r["id"] for r in m["resources"]} == mine
    assert not prod & set(json.dumps(m["limits"]).replace('"', " ").replace(":", " ").split())
    assert m["performance_5m"] == {}
    full = client.get(f"/v1/projects/{pid}/metrics", headers=dev.h).json()
    assert mine | prod <= {r["id"] for r in full["resources"]}


def test_environment_identity_metric_series_and_health_hide_other_environments(client, dev, run, platform):
    from control_plane.models import Resource

    pid, envs, h = _dev_env_identity(client, dev, run)
    prod_ep = envs["production"]["endpoint_id"]
    with platform.sessions() as db:  # production has trouble
        r = db.get(Resource, prod_ep)
        r.state, r.state_reason = "failed", "engine: production is down"
        db.commit()
    for _ in range(3):
        client.get(f"/v1/projects/{pid}", headers=dev.h)  # management requests: points in the series
    full = client.get(f"/v1/projects/{pid}/metrics/series", headers=dev.h).json()
    assert full["points"]
    series = client.get(f"/v1/projects/{pid}/metrics/series", headers=h)
    assert series.status_code == 200 and series.json()["points"] == []
    health = client.get(f"/v1/projects/{pid}/health", headers=h)
    assert health.status_code == 200
    text = json.dumps(health.json())
    assert prod_ep not in text and "production is down" not in text
    mercury = next(s for s in health.json()["services"] if s["service"] == "mercury")
    assert mercury["affected_resources"] == []
    with platform.sessions() as db:
        dev_ids = set(db.scalars(Resource.__table__.select().with_only_columns(Resource.id)
                                 .where(Resource.environment_id == envs["development"]["id"])))
    from control_plane.models import Operation

    with platform.sessions() as db:
        for o in health.json()["recent_operations"]:
            assert db.get(Operation, o["id"]).resource_id in dev_ids
    owner = client.get(f"/v1/projects/{pid}/health", headers=dev.h).json()
    assert prod_ep in json.dumps(owner)  # the project's owner still sees everything


def test_publishable_key_reads_tenant_private_templates(client, dev, run):
    """A tenant template is "visible to its members only"; the publishable key that ships in
    client apps lists and reads them."""
    pid, _ = dev.create_project(run=run)
    t = client.post(f"/v1/tenants/{dev.tenant_id}/templates", headers=dev.h,
                    json={"name": "internal-stack", "description": "private", "spec": {"services": ["auth"]}})
    assert t.status_code == 201, t.text
    pk = client.get(f"/v1/projects/{pid}", headers=dev.h).json()["publishable_key"]
    names = {x["name"] for x in client.get("/v1/templates", headers=auth(pk)).json()["items"]}
    one = client.get(f"/v1/templates/{t.json()['id']}", headers=auth(pk)).status_code
    assert "internal-stack" not in names and one == 404, (names, one)
    # Members still see and read it, next to the platform's.
    mine = {x["name"] for x in client.get("/v1/templates", headers=dev.h).json()["items"]}
    assert {"internal-stack", "web-app"} <= mine
    assert client.get(f"/v1/templates/{t.json()['id']}", headers=dev.h).status_code == 200
    assert "web-app" in names


def test_list_tenants_answers_credentials_that_cannot_read_the_tenant(client, dev, run):
    """GET /v1/tenants/{id} refuses a publishable key and a project-bound service identity
    ("this credential can't read tenant information"); GET /v1/tenants returns them the same view
    (policy, plan, onboarding checks, state reason)."""
    pid, _ = dev.create_project(run=run)
    pk = client.get(f"/v1/projects/{pid}", headers=dev.h).json()["publishable_key"]
    assert client.get(f"/v1/tenants/{dev.tenant_id}", headers=auth(pk)).status_code == 403
    items = client.get("/v1/tenants", headers=auth(pk)).json()["items"]
    assert items == [], items


def test_list_tenants_for_a_project_identity_and_a_member(client, dev, run):
    pid, _ = dev.create_project(run=run)
    si = client.post(f"/v1/projects/{pid}/service-identities", headers=dev.h,
                     json={"name": "ci", "role": "editor"}).json()
    assert client.get(f"/v1/tenants/{dev.tenant_id}", headers=auth(si["token"])).status_code == 403
    assert client.get("/v1/tenants", headers=auth(si["token"])).json()["items"] == []
    assert [t["id"] for t in client.get("/v1/tenants", headers=dev.h).json()["items"]] == [dev.tenant_id]


# ---- L4: two 500s ---------------------------------------------------------------------------------

@pytest.fixture
def lenient(app):
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


def test_audit_log_limit_zero_is_not_a_500(lenient, signup):
    dev = signup()
    r = lenient.get(f"/v1/tenants/{dev.tenant_id}/audit", params={"limit": 0}, headers=dev.h)
    assert r.status_code < 500, r.status_code
    assert r.status_code == 422
    assert lenient.get(f"/v1/tenants/{dev.tenant_id}/audit", params={"limit": 1}, headers=dev.h).status_code == 200


def test_logs_bad_since_is_a_422_not_a_500(lenient, signup, run):
    dev = signup()
    pid, _ = dev.create_project(run=run)
    r = lenient.get(f"/v1/projects/{pid}/logs", params={"since": "yesterday"}, headers=dev.h)
    assert r.status_code == 422, r.status_code
    ok = lenient.get(f"/v1/projects/{pid}/logs", params={"since": "2020-01-01T00:00:00+00:00"}, headers=dev.h)
    assert ok.status_code == 200 and ok.json()["items"]
    naive = lenient.get(f"/v1/projects/{pid}/logs", params={"since": "2020-01-01T00:00:00"}, headers=dev.h)
    assert naive.status_code == 200 and naive.json()["items"]


# ---- TM-ACCESS-3: operators never read a tenant's credentials or secrets ------------------------------

def test_operator_reads_no_credentials_or_secrets_but_an_editor_still_does(client, dev, admin, run):
    """An operator's grant is time-limited; a revealed password or secret value is not. The
    operator gets 403 (audited); the tenant's own editor still reveals them."""
    pid, _ = dev.create_project(run=run)
    oh = _operator(client, admin, dev.tenant_id, role="editor")
    res = client.get(f"/v1/projects/{pid}/resources", headers=dev.h).json()["items"]
    ep = next(r for r in res if r["kind"] == "endpoint")
    assert client.put(f"/v1/projects/{pid}/environments/production/secrets/API_TOKEN", headers=dev.h,
                      json={"value": "s3cr3t-value"}).status_code in (200, 201)
    reveal = client.post(f"/v1/projects/{pid}/resources/{ep['id']}/credentials:reveal", headers=oh)
    secret = client.get(f"/v1/projects/{pid}/environments/production/secrets/API_TOKEN", headers=oh)
    assert reveal.status_code == 403 and secret.status_code == 403, (reveal.text, secret.text)
    assert "s3cr3t-value" not in secret.text
    denied = {e["action"] for e in client.get(f"/v1/tenants/{dev.tenant_id}/audit", headers=dev.h,
                                              params={"limit": 500}).json()["items"]
              if e["decision"] == "deny" and e["policy"] == "operator-cannot-read-secrets"}
    assert {"credentials.reveal", "environment.secret.read"} <= denied
    # The operator still reads and repairs the project; the tenant's editor still reveals.
    assert client.get(f"/v1/projects/{pid}", headers=oh).status_code == 200
    assert client.post(f"/v1/projects/{pid}/resources/{ep['id']}/credentials:reveal", headers=dev.h).status_code == 200
    got = client.get(f"/v1/projects/{pid}/environments/production/secrets/API_TOKEN", headers=dev.h)
    assert got.status_code == 200 and got.json()["value"] == "s3cr3t-value"
