def _create(client, tid, h, name="db1", kind="database", size=1, spec=None):
    return client.post(f"/v1/tenants/{tid}/resources",
                       json={"name": name, "kind": kind, "size": size, "spec": spec or {}}, headers=h)


def _get(client, tid, h, rid):
    return client.get(f"/v1/tenants/{tid}/resources/{rid}", headers=h)


def test_lifecycle(client, make_tenant, reconcile, provisioner):
    tid, h = make_tenant()
    r = _create(client, tid, h, spec={"version": "16"})
    assert r.status_code == 202 and r.json()["status"] == "pending"
    rid = r.json()["id"]

    reconcile()
    res = _get(client, tid, h, rid).json()
    assert res["status"] == "ready" and res["observed_generation"] == 1
    assert res["outputs"]["endpoint"] == f"db1.{tid}.database.internal"

    r = client.patch(f"/v1/tenants/{tid}/resources/{rid}", json={"size": 4}, headers=h)
    assert r.json()["status"] == "updating" and r.json()["generation"] == 2
    reconcile()
    res = _get(client, tid, h, rid).json()
    assert res["status"] == "ready" and res["observed_generation"] == 2 and res["size"] == 4

    assert client.delete(f"/v1/tenants/{tid}/resources/{rid}", headers=h).json()["status"] == "deleting"
    reconcile()
    assert _get(client, tid, h, rid).status_code == 404
    assert provisioner.state == {}
    # name is reusable after deletion
    assert _create(client, tid, h).status_code == 202


def test_duplicate_name_is_per_tenant(client, make_tenant):
    a, ha = make_tenant("a")
    b, hb = make_tenant("b")
    assert _create(client, a, ha).status_code == 202
    assert _create(client, a, ha).status_code == 409
    assert _create(client, b, hb).status_code == 202


def test_quotas(client, make_tenant):
    tid, h = make_tenant(plan="free")  # 3 resources, 3 units, database+cache only
    r = _create(client, tid, h, kind="queue")
    assert r.status_code == 422 and "not available" in r.json()["error"]["message"]
    assert _create(client, tid, h, kind="bogus").status_code == 422
    assert _create(client, tid, h, "a", size=2).status_code == 202
    assert _create(client, tid, h, "b", size=2).status_code == 422  # units
    rid = _create(client, tid, h, "b", size=1).json()["id"]
    assert client.patch(f"/v1/tenants/{tid}/resources/{rid}", json={"size": 2},
                        headers=h).status_code == 422
    u = client.get(f"/v1/tenants/{tid}/usage", headers=h).json()
    assert u["resources"] == {"used": 2, "limit": 3} and u["units"] == {"used": 3, "limit": 3}


def test_if_match(client, make_tenant):
    tid, h = make_tenant()
    rid = _create(client, tid, h).json()["id"]
    url = f"/v1/tenants/{tid}/resources/{rid}"
    assert client.patch(url, json={"size": 2}, headers={**h, "If-Match": "1"}).status_code == 202
    assert client.patch(url, json={"size": 3}, headers={**h, "If-Match": "1"}).status_code == 412
    assert client.patch(url, json={"size": 3}, headers={**h, "If-Match": '"2"'}).status_code == 202


def test_retry_backoff_then_success(client, make_tenant, app, provisioner):
    tid, h = make_tenant()
    provisioner.fail_next["flaky"] = 2
    rid = _create(client, tid, h, "flaky").json()["id"]
    rec = app.state.reconciler
    rec.run_once()
    res = _get(client, tid, h, rid).json()
    assert res["status"] == "provisioning" and "transient" in res["status_message"]
    rec.run_once()
    rec.run_once()
    assert _get(client, tid, h, rid).json()["status"] == "ready"


def test_exhausted_retries_fail_and_can_be_retried(client, make_tenant, reconcile, provisioner):
    tid, h = make_tenant()
    provisioner.fail_next["bad"] = 3  # max_attempts=3 in tests
    rid = _create(client, tid, h, "bad").json()["id"]
    reconcile()
    assert _get(client, tid, h, rid).json()["status"] == "failed"
    r = client.post(f"/v1/tenants/{tid}/resources/{rid}/retry", headers=h)
    assert r.status_code == 202
    reconcile()
    assert _get(client, tid, h, rid).json()["status"] == "ready"


def test_permanent_failure(client, make_tenant, reconcile, provisioner):
    tid, h = make_tenant()
    provisioner.fail_permanently.add("broken")
    rid = _create(client, tid, h, "broken").json()["id"]
    reconcile()
    res = _get(client, tid, h, rid).json()
    assert res["status"] == "failed" and "invalid spec" in res["status_message"]
    # failed resources can still be deleted
    provisioner.fail_permanently.clear()
    client.delete(f"/v1/tenants/{tid}/resources/{rid}", headers=h)
    reconcile()
    assert _get(client, tid, h, rid).status_code == 404


def test_lease_prevents_double_work(client, make_tenant, app, provisioner):
    from control_plane.reconciler import Reconciler
    tid, h = make_tenant()
    rid = _create(client, tid, h).json()["id"]
    rec_a = app.state.reconciler
    rec_b = Reconciler(app.state.sessions, provisioner, app.state.settings)
    assert rec_a._claim(rid) is True
    assert rec_b._claim(rid) is False
    assert rec_b.run_once() == 0


def test_spec_change_during_apply_reconciles_again(client, make_tenant, app, provisioner):
    tid, h = make_tenant()
    rid = _create(client, tid, h).json()["id"]
    original = provisioner.apply

    def apply_and_edit(snap):
        out = original(snap)
        if snap.generation == 1:
            client.patch(f"/v1/tenants/{tid}/resources/{rid}", json={"spec": {"v": 2}}, headers=h)
        return out

    provisioner.apply = apply_and_edit
    app.state.reconciler.run_once()
    res = _get(client, tid, h, rid).json()
    assert res["status"] == "updating" and res["observed_generation"] == 1 and res["generation"] == 2
    app.state.reconciler.run_until_idle()
    assert _get(client, tid, h, rid).json()["status"] == "ready"


def test_suspended_tenant_is_not_reconciled(client, admin, make_tenant, reconcile):
    tid, h = make_tenant()
    rid = _create(client, tid, h).json()["id"]
    client.patch(f"/v1/tenants/{tid}", json={"status": "suspended"}, headers=admin)
    reconcile()
    assert _get(client, tid, h, rid).json()["status"] == "pending"


def test_tenant_deletion_tears_everything_down(client, admin, make_tenant, reconcile, provisioner):
    tid, h = make_tenant("doomed")
    other, ho = make_tenant("survivor")
    for i in range(3):
        _create(client, tid, h, f"r{i}")
    _create(client, other, ho, "keep")
    reconcile()
    assert len(provisioner.state) == 4

    r = client.delete(f"/v1/tenants/{tid}", headers=admin)
    assert r.status_code == 202 and r.json()["status"] == "deleting"
    assert client.get("/v1/whoami", headers=h).status_code == 401  # keys revoked immediately
    reconcile()
    assert [k[0] for k in provisioner.state] == [other]
    assert client.get(f"/v1/tenants/{tid}", headers=admin).status_code == 404
    deleted = client.get("/v1/tenants?include_deleted=true", headers=admin).json()["items"]
    assert {t["slug"]: t["status"] for t in deleted}["doomed"] == "deleted"
    audit = client.get(f"/v1/tenants/{other}/audit", headers=ho).json()["items"]
    assert all(e["tenant_id"] == other for e in audit)


def test_audit_trail_and_pagination(client, make_tenant, reconcile):
    tid, h = make_tenant()
    for i in range(5):
        _create(client, tid, h, f"r{i}")
    reconcile()
    items, cursor = [], None
    while True:
        params = {"limit": 3, "action": "resource.create"}
        if cursor:
            params["cursor"] = cursor
        body = client.get(f"/v1/tenants/{tid}/audit", params=params, headers=h).json()
        items += body["items"]
        cursor = body["next_cursor"]
        if not cursor:
            break
    assert len(items) == 5 and all(e["actor"].startswith("key:") for e in items)
    ready = client.get(f"/v1/tenants/{tid}/audit", params={"action": "resource.ready"}, headers=h).json()
    assert len(ready["items"]) == 5 and ready["items"][0]["actor"] == "system:reconciler"
