from tests.conftest import auth


def test_requires_auth(client):
    assert client.get("/v1/tenants").status_code == 401
    assert client.get("/v1/tenants", headers=auth("cpk_nope_nope")).status_code == 401
    assert client.get("/v1/tenants", headers=auth("garbage")).status_code == 401


def test_create_and_list_tenants(client, admin, make_tenant):
    tid, owner = make_tenant("acme")
    who = client.get("/v1/whoami", headers=owner).json()
    assert who == {"actor": who["actor"], "tenant_id": tid, "role": "owner", "platform_admin": False}
    r = client.get("/v1/tenants", headers=admin)
    assert [t["slug"] for t in r.json()["items"]] == ["acme"]
    # tenants cannot list or create tenants
    assert client.get("/v1/tenants", headers=owner).status_code == 403
    assert client.post("/v1/tenants", json={"slug": "x", "display_name": "x"}, headers=owner).status_code == 403


def test_duplicate_slug_and_bad_plan(client, admin, make_tenant):
    make_tenant("acme")
    r = client.post("/v1/tenants", json={"slug": "acme", "display_name": "A"}, headers=admin)
    assert r.status_code == 409
    r = client.post("/v1/tenants", json={"slug": "b", "display_name": "B", "plan": "gold"}, headers=admin)
    assert r.status_code == 422
    r = client.post("/v1/tenants", json={"slug": "Bad_Slug", "display_name": "B"}, headers=admin)
    assert r.status_code == 422


def test_cross_tenant_isolation(client, make_tenant):
    a, a_key = make_tenant("alpha")
    b, b_key = make_tenant("beta")
    res = client.post(f"/v1/tenants/{a}/resources", json={"name": "db1", "kind": "database"},
                      headers=a_key).json()
    # beta sees nothing of alpha, and gets 404 (not 403) to avoid enumeration
    for path in (f"/v1/tenants/{a}", f"/v1/tenants/{a}/resources", f"/v1/tenants/{a}/api-keys",
                 f"/v1/tenants/{a}/resources/{res['id']}", f"/v1/tenants/{a}/audit",
                 f"/v1/tenants/{a}/usage"):
        assert client.get(path, headers=b_key).status_code == 404, path
    # Even with its own tenant in the path, beta can't reach alpha's resource by id
    assert client.get(f"/v1/tenants/{b}/resources/{res['id']}", headers=b_key).status_code == 404
    assert client.delete(f"/v1/tenants/{b}/resources/{res['id']}", headers=b_key).status_code == 404
    assert client.get(f"/v1/tenants/{b}/resources", headers=b_key).json()["items"] == []


def test_suspend_blocks_writes_not_reads(client, admin, make_tenant):
    tid, owner = make_tenant()
    assert client.patch(f"/v1/tenants/{tid}", json={"status": "suspended"}, headers=owner).status_code == 403
    assert client.patch(f"/v1/tenants/{tid}", json={"status": "suspended"}, headers=admin).status_code == 200
    assert client.get(f"/v1/tenants/{tid}/resources", headers=owner).status_code == 200
    r = client.post(f"/v1/tenants/{tid}/resources", json={"name": "x", "kind": "cache"}, headers=owner)
    assert r.status_code == 403
    client.patch(f"/v1/tenants/{tid}", json={"status": "active"}, headers=admin)
    r = client.post(f"/v1/tenants/{tid}/resources", json={"name": "x", "kind": "cache"}, headers=owner)
    assert r.status_code == 202


def test_plan_change_only_by_admin_and_respects_usage(client, admin, make_tenant):
    tid, owner = make_tenant(plan="pro")
    assert client.patch(f"/v1/tenants/{tid}", json={"plan": "enterprise"}, headers=owner).status_code == 403
    for i in range(4):
        client.post(f"/v1/tenants/{tid}/resources", json={"name": f"d{i}", "kind": "database"}, headers=owner)
    r = client.patch(f"/v1/tenants/{tid}", json={"plan": "free"}, headers=admin)
    assert r.status_code == 422 and r.json()["error"]["code"] == "quota_exceeded"
    assert client.patch(f"/v1/tenants/{tid}", json={"plan": "enterprise"}, headers=admin).json()["plan"] == "enterprise"


def test_owner_can_rename(client, make_tenant):
    tid, owner = make_tenant()
    r = client.patch(f"/v1/tenants/{tid}", json={"display_name": "Acme Corp"}, headers=owner)
    assert r.status_code == 200 and r.json()["display_name"] == "Acme Corp"
