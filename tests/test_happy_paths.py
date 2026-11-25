"""Happy paths for endpoints the coverage report showed were called but never succeeded in a test."""
from control_plane import clock
from tests.conftest import auth


def _member(client, dev, name, role="member"):
    m = client.post(f"/v1/tenants/{dev.tenant_id}/members", json={"email": f"{name}@x.example", "name": name,
                                                                    "role": role}, headers=dev.h).json()
    return m["principal"]["id"], auth(m["token"]), m


def test_list_services_shows_enabled_services_and_the_catalog(client, dev, run):
    pid, _ = dev.create_project(run=run)
    client.post(f"/v1/projects/{pid}/services", json={"service": "auth"}, headers=dev.h)
    run()
    body = client.get(f"/v1/projects/{pid}/services", headers=dev.h).json()
    assert sorted(s["service"] for s in body["items"]) == ["auth", "mercury"]
    catalog = {c["service"]: c for c in body["catalog"]}
    assert set(catalog) == {"mercury", "auth", "data_api", "storage", "analytics", "ec", "vector"}
    assert catalog["vector"]["dependencies"] == ["ec"]
    assert catalog["auth"]["enabled"] and not catalog["storage"]["enabled"]
    assert catalog["data_api"]["dependencies"] == ["mercury"] and catalog["mercury"]["entitled"]
    assert catalog["mercury"]["limits"]["connections_per_endpoint"] == 20


def test_owner_rejects_an_agent_action_waiting_for_approval(client, dev, run):
    pid, _ = dev.create_project(run=run)
    client.patch(f"/v1/projects/{pid}", json={"require_approval": ["project.delete"]}, headers=dev.h)
    agent = client.post(f"/v1/tenants/{dev.tenant_id}/agents", json={"name": "a"}, headers=dev.h).json()
    client.post(f"/v1/projects/{pid}/grants", json={"principal_id": agent["principal"]["id"], "role": "owner"},
                headers=dev.h)
    client.post("/v1/delegations", json={"agent_id": agent["principal"]["id"]}, headers=dev.h)
    tok = client.post("/v1/oauth/token", json={"subject_token": dev.token, "actor_token": agent["token"],
                                               "audience": "cp-management"}).json()["access_token"]
    op = client.delete(f"/v1/projects/{pid}", headers=auth(tok)).json()["operation"]
    assert client.post(f"/v1/operations/{op['id']}:reject", headers=auth(agent["token"])).status_code == 403
    r = client.post(f"/v1/operations/{op['id']}:reject", headers=dev.h).json()
    assert r["state"] == "cancelled" and r["failure"]["class"] == "rejected"
    run()
    assert client.get(f"/v1/projects/{pid}", headers=dev.h).json()["state"] == "ready"
    assert client.post(f"/v1/operations/{op['id']}:reject", headers=dev.h).status_code == 409


def test_delete_a_workspace_resource(client, dev, run):
    r = client.post(f"/v1/workspaces/{dev.workspace_id}/resources", headers=dev.h,
                    json={"kind": "notebook", "name": "scratch", "content": "select 1"}).json()
    run()
    rid = r["resource"]["id"]
    assert client.delete(f"/v1/workspaces/{dev.workspace_id}/resources/{rid}", headers=dev.h).status_code == 202
    run()
    assert client.get(f"/v1/workspaces/{dev.workspace_id}/resources/{rid}/content", headers=dev.h).status_code == 404
    assert client.get(f"/v1/workspaces/{dev.workspace_id}/resources", headers=dev.h).json()["items"] == []


def test_removing_workspace_and_project_grants_removes_access(client, dev, run):
    pid, _ = dev.create_project(run=run)
    wid, wh, _ = _member(client, dev, "w")
    prj_id, ph, _ = _member(client, dev, "p")
    client.post(f"/v1/workspaces/{dev.workspace_id}/grants", json={"principal_id": wid, "role": "viewer"}, headers=dev.h)
    client.post(f"/v1/projects/{pid}/grants", json={"principal_id": prj_id, "role": "viewer"}, headers=dev.h)
    assert client.get(f"/v1/projects/{pid}", headers=wh).status_code == 200
    assert client.get(f"/v1/projects/{pid}", headers=ph).status_code == 200
    assert client.delete(f"/v1/workspaces/{dev.workspace_id}/grants/{wid}", headers=dev.h).json() == {"removed": True}
    assert client.delete(f"/v1/projects/{pid}/grants/{prj_id}", headers=dev.h).json() == {"removed": True}
    assert client.get(f"/v1/projects/{pid}", headers=wh).status_code == 404
    assert client.get(f"/v1/projects/{pid}", headers=ph).status_code == 404
    assert client.delete(f"/v1/projects/{pid}/grants/{prj_id}", headers=dev.h).json() == {"removed": False}


def test_request_a_higher_limit(client, dev):
    r = client.post(f"/v1/tenants/{dev.tenant_id}/limit-requests", headers=dev.h,
                    json={"name": "max_projects", "requested": 10, "justification": "launch"})
    assert r.status_code == 201 and r.json()["state"] == "pending"
    _, mh, _ = _member(client, dev, "m")
    assert client.post(f"/v1/tenants/{dev.tenant_id}/limit-requests", headers=mh,
                       json={"name": "max_projects", "requested": 10}).status_code == 403
    audit = client.get(f"/v1/tenants/{dev.tenant_id}/audit", params={"action": "limits.request"}, headers=dev.h)
    assert audit.json()["items"][0]["details"]["requested"] == 10


def test_personal_tokens_work_expire_and_are_not_issued_to_delegated_sessions(client, dev):
    tok = client.post("/v1/me/tokens", json={"name": "laptop", "ttl_s": 600}, headers=dev.h).json()["token"]
    assert client.get("/v1/whoami", headers=auth(tok)).json()["principal_id"] == dev.user_id
    clock.advance(601)
    assert client.get("/v1/whoami", headers=auth(tok)).status_code == 401
    agent = client.post(f"/v1/tenants/{dev.tenant_id}/agents", json={"name": "a"}, headers=dev.h).json()
    client.post("/v1/delegations", json={"agent_id": agent["principal"]["id"]}, headers=dev.h)
    dtok = client.post("/v1/oauth/token", json={"subject_token": dev.token, "actor_token": agent["token"],
                                                "audience": "cp-management"}).json()["access_token"]
    assert client.post("/v1/me/tokens", json={"name": "x"}, headers=auth(dtok)).status_code == 403


def test_list_delegations_for_person_and_agent(client, dev):
    agent = client.post(f"/v1/tenants/{dev.tenant_id}/agents", json={"name": "a"}, headers=dev.h).json()
    d = client.post("/v1/delegations", json={"agent_id": agent["principal"]["id"], "scopes": []}, headers=dev.h).json()
    mine = client.get("/v1/delegations", headers=dev.h).json()["items"]
    theirs = client.get("/v1/delegations", headers=auth(agent["token"])).json()["items"]
    assert [x["id"] for x in mine] == [x["id"] for x in theirs] == [d["id"]]
    client.delete(f"/v1/delegations/{d['id']}", headers=dev.h)
    assert client.get("/v1/delegations", headers=dev.h).json()["items"][0]["revoked_at"]


def test_log_filters(client, dev, run):
    pid, _ = dev.create_project(run=run)
    client.get(f"/v1/projects/{pid}", headers={**dev.h, "X-Request-ID": "find-me"})
    client.post(f"/v1/projects/{pid}/resources", headers=dev.h, json={"service": "nope", "kind": "x", "name": "y"})
    logs = lambda **q: client.get(f"/v1/projects/{pid}/logs", params=q, headers=dev.h).json()["items"]  # noqa: E731
    assert all(e["service"] == "mercury" for e in logs(service="mercury")) and logs(service="mercury")
    assert all(e["level"] == "warn" for e in logs(level="warn")) and logs(level="warn")
    assert all("ready" in e["message"] for e in logs(q="ready")) and logs(q="ready")
    assert logs(request_id="find-me")[0]["request_id"] == "find-me"
    future = (clock.now().replace(year=clock.now().year + 1)).isoformat()
    assert logs(since=future) == []


def test_a_member_sees_only_their_own_tenant(client, dev, signup):
    other = signup()
    _, mh, _ = _member(client, dev, "m")
    items = client.get("/v1/tenants", headers=mh).json()["items"]
    assert [t["id"] for t in items] == [dev.tenant_id] and other.tenant_id not in str(items)


def test_tenant_admin_settings_budgets_and_incident_resolution(client, dev, run, admin, paid_tenant):
    r = client.patch(f"/v1/tenants/{dev.tenant_id}", json={"name": "Renamed", "allowed_regions": ["us-east-1"]},
                     headers=dev.h).json()
    assert r["name"] == "Renamed" and r["policy"]["allowed_regions"] == ["us-east-1"]
    corp = paid_tenant()
    b = client.post(f"/v1/tenants/{corp.tenant_id}/budgets", json={"amount": 25, "block": False}, headers=corp.h)
    assert b.status_code == 201
    assert client.get(f"/v1/tenants/{corp.tenant_id}/budgets", headers=corp.h).json()["items"][0]["amount"] == 25
    inc = client.post("/v1/platform/incidents", json={"region": "us-east-1", "title": "t"}, headers=admin).json()
    assert client.post(f"/v1/platform/incidents/{inc['id']}:resolve", headers=admin).json()["resolved_at"]


def test_workspace_views_operations_list_and_alert_filters(client, dev, run, platform):
    pid, op = dev.create_project(run=run)
    assert client.get(f"/v1/workspaces/{dev.workspace_id}", headers=dev.h).json()["is_default"] is True
    ops = client.get(f"/v1/projects/{pid}/operations", headers=dev.h).json()["items"]
    assert op in [o["id"] for o in ops]
    platform.registry.get("auth").fail_next[pid] = "x"
    client.post(f"/v1/projects/{pid}/services", json={"service": "auth"}, headers=dev.h)
    run()
    open_ = client.get(f"/v1/tenants/{dev.tenant_id}/alerts", params={"state": "open", "project_id": pid},
                       headers=dev.h).json()["items"]
    assert open_ and all(a["state"] == "open" and a["project_id"] == pid for a in open_)
    assert client.get(f"/v1/tenants/{dev.tenant_id}/alerts", params={"state": "resolved"}, headers=dev.h).json()["items"] == []


def test_meta_publishes_contracts(client, dev):
    meta = client.get("/v1/meta", headers=dev.h).json()
    assert meta["api_version"] == "v1" and "12 months" in meta["deprecation_policy"]
    assert {a["service"] for a in meta["adapters"]} >= {"mercury", "analytics", "auth", "data_api", "storage"}
    assert meta["plans"]["free"]["compute_cap_cu_s"] == 50 * 3600
    assert any(s["store"] == "tenants" and s["tier"] == 0 for s in meta["stores"])
