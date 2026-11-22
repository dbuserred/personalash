from tests.conftest import auth


def _key(client, tid, headers, role, name="k"):
    return client.post(f"/v1/tenants/{tid}/api-keys", json={"name": name, "role": role}, headers=headers)


def test_rbac_and_no_escalation(client, make_tenant):
    tid, owner = make_tenant()
    admin_k = auth(_key(client, tid, owner, "admin").json()["secret"])
    member = auth(_key(client, tid, owner, "member").json()["secret"])
    viewer = auth(_key(client, tid, owner, "viewer").json()["secret"])

    assert _key(client, tid, admin_k, "owner").status_code == 403  # escalation
    assert _key(client, tid, admin_k, "member").status_code == 201
    assert _key(client, tid, member, "viewer").status_code == 403  # members can't manage keys

    assert client.post(f"/v1/tenants/{tid}/resources", json={"name": "v", "kind": "cache"},
                       headers=viewer).status_code == 403
    assert client.get(f"/v1/tenants/{tid}/resources", headers=viewer).status_code == 200
    assert client.post(f"/v1/tenants/{tid}/resources", json={"name": "m", "kind": "cache"},
                       headers=member).status_code == 202
    assert client.get(f"/v1/tenants/{tid}/audit", headers=member).status_code == 403
    assert client.get(f"/v1/tenants/{tid}/audit", headers=admin_k).status_code == 200


def test_secret_not_listed_and_revocation(client, make_tenant):
    tid, owner = make_tenant()
    created = _key(client, tid, owner, "member").json()
    listed = client.get(f"/v1/tenants/{tid}/api-keys", headers=owner).json()["items"]
    assert all("secret" not in k and "secret_hash" not in k for k in listed)
    member = auth(created["secret"])
    assert client.get("/v1/whoami", headers=member).status_code == 200
    r = client.delete(f"/v1/tenants/{tid}/api-keys/{created['api_key']['id']}", headers=owner)
    assert r.status_code == 200 and r.json()["revoked_at"]
    assert client.get("/v1/whoami", headers=member).status_code == 401


def test_tampered_secret_rejected(client, make_tenant):
    tid, owner = make_tenant()
    token = owner["Authorization"].split()[1]
    assert client.get("/v1/whoami", headers=auth(token[:-2] + "xx")).status_code == 401


def test_cannot_revoke_last_owner_or_higher_role(client, make_tenant):
    tid, owner = make_tenant()
    keys = client.get(f"/v1/tenants/{tid}/api-keys", headers=owner).json()["items"]
    owner_id = keys[0]["id"]
    assert client.delete(f"/v1/tenants/{tid}/api-keys/{owner_id}", headers=owner).status_code == 409
    admin_k = auth(_key(client, tid, owner, "admin").json()["secret"])
    assert client.delete(f"/v1/tenants/{tid}/api-keys/{owner_id}", headers=admin_k).status_code == 403


def test_key_quota(client, make_tenant):
    tid, owner = make_tenant(plan="free")  # 3 keys, owner key counts
    assert _key(client, tid, owner, "viewer", "a").status_code == 201
    assert _key(client, tid, owner, "viewer", "b").status_code == 201
    r = _key(client, tid, owner, "viewer", "c")
    assert r.status_code == 422 and r.json()["error"]["code"] == "quota_exceeded"
