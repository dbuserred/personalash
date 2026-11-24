"""Customer-managed keys (CMP-02). Runs on the simulation always, and on real Postgres when
CP_TEST_MERCURY_URL is set (as in CI)."""
import dataclasses
import uuid
from pathlib import Path

import pytest

from control_plane import clock
from control_plane.keys import CHECK_INTERVAL_S, CUTOFF_BOUND_S, UNREACHABLE_GRACE_S
from control_plane.models import Backup, TenantKey
from tests.servers import FakeVaultTransit
from tests.test_pitr import Db


@pytest.fixture
def vault():
    v = FakeVaultTransit()
    yield v
    v.close()


@pytest.fixture
def settings(settings):
    return dataclasses.replace(settings, allow_private_webhooks=True)


def _connect(client, corp, vault, run, **kw):
    r = client.put(f"/v1/tenants/{corp.tenant_id}/keys", headers=corp.headers(key=uuid.uuid4().hex), json={
        "address": vault.url, "key_name": vault.key_name, "token": vault.token, **kw})
    assert r.status_code == 202, r.text
    run()
    assert corp.op(r.json()["operation"]["id"])["state"] == "succeeded"
    return r.json()


def _state(platform, tenant_id):
    with platform.sessions() as db:
        k = db.get(TenantKey, tenant_id)
        return k.state, k


def _backup(client, corp, pid, branch_id, run):
    r = client.post(f"/v1/projects/{pid}/backups", json={"resource_id": branch_id}, headers=corp.h)
    assert r.status_code == 202, r.text
    run()
    return r.json()["backup"]["id"]


def test_revoking_the_key_cuts_access_and_makes_data_and_backups_unreadable(client, paid_tenant, run, platform,
                                                                           vault):
    """CMP-02 acceptance: revoke a customer key; within the published bound the project's data and
    backups become unreadable, running workloads stop serving that data, and access returns a clear
    error. Restoring the key brings it all back."""
    corp = paid_tenant(plan="committed")
    pid, _ = corp.create_project(run=run)
    client.patch(f"/v1/projects/{pid}", json={"idle_window_s": 10 ** 6}, headers=corp.h)
    br, ep = corp.one(pid, "branch", "main"), corp.one(pid, "endpoint")
    db = Db(client, corp, platform, pid)
    db.setup(ep["id"])
    db.put(ep["id"], "secret-row", "only-the-customer")
    old_backup = _backup(client, corp, pid, br["id"], run)  # taken before the key: platform-encrypted

    out = _connect(client, corp, vault, run)
    assert out["key"]["state"] == "active" and out["key"]["published"]["cutoff_bound_s"] == CUTOFF_BOUND_S
    new_backup = _backup(client, corp, pid, br["id"], run)
    with platform.sessions() as s:
        for bid in (old_backup, new_backup):  # every backup is now under the customer's key
            blob = Path(s.get(Backup, bid).artifact["path"]).read_bytes()
            assert blob.startswith(b"CMK1:") and b"only-the-customer" not in blob
    assert client.get(f"/v1/projects/{pid}/backups/{new_backup}/download", headers=corp.h).status_code == 200
    creds = client.post(f"/v1/projects/{pid}/resources/{ep['id']}/credentials:reveal", headers=corp.h).json()

    # The customer revokes the control plane's access to the key.
    vault.mode = "revoked"
    clock.advance(CHECK_INTERVAL_S + 1)
    run()
    state, k = _state(platform, corp.tenant_id)
    assert state == "sealed", k.history
    took = (k.sealed_at - k.refused_at).total_seconds() + CHECK_INTERVAL_S + 1
    assert took <= CUTOFF_BOUND_S
    assert [h["event"] for h in k.history][-3:] == ["refused", "access cut", "sealed"]

    # Running workloads stop serving; every path returns the same clear error.
    assert corp.one(pid, "endpoint")["state"] == "suspended"
    assert corp.one(pid, "branch", "main")["state"] == "unavailable"
    checks = [
        client.post("/v1/dataplane/connect", json={"endpoint_id": ep["id"], "user": creds["user"],
                                                  "password": creds["password"]}),
        client.post(f"/v1/projects/{pid}/resources/{ep['id']}/credentials:reveal", headers=corp.h),
        client.get(f"/v1/projects/{pid}/backups/{new_backup}/download", headers=corp.h),
        client.post(f"/v1/projects/{pid}/backups/{new_backup}:restore", json={"name": "r"}, headers=corp.h),
        client.post(f"/v1/projects/{pid}/backups", json={"resource_id": br["id"]}, headers=corp.h),
        client.post(f"/v1/projects/{pid}:resume", headers=corp.h),
        client.post(f"/v1/projects/{pid}/resources", headers=corp.h, json={
            "service": "mercury", "kind": "branch", "name": "b2", "parent_id": br["parent_id"]}),
    ]
    for r in checks:
        assert r.status_code == 403 and r.json()["error"]["code"] == "customer_key_unavailable", r.text
        assert "key service" in r.json()["error"]["next_step"]
    # The live data is gone from the database; what remains is ciphertext.
    m = platform.registry.get("mercury")
    from control_plane.adapters.mercury import db_name

    assert not m.backend.database_exists(db_name(br["id"]))
    sealed = Path(corp.one(pid, "branch", "main")["observed"]["sealed"]["path"]).read_bytes()
    assert sealed.startswith(b"CMK1:") and b"only-the-customer" not in sealed
    assert platform.keyring.cached(corp.tenant_id) is None  # nothing left in memory either
    # The gateway refuses too, control plane or not.
    from control_plane import errors

    with pytest.raises(errors.KeyUnavailable):
        platform.gateway.connect(ep["id"], creds["user"], creds["password"])
    platform.gateway.cut_tenants.clear()  # as if the gateway restarted and forgot
    run()
    with pytest.raises(errors.KeyUnavailable):
        platform.gateway.connect(ep["id"], creds["user"], creds["password"])

    # The customer restores access: data comes back, unchanged, and the next connection resumes.
    vault.mode = None
    clock.advance(CHECK_INTERVAL_S + 1)
    run()
    assert _state(platform, corp.tenant_id)[0] == "active"
    assert corp.one(pid, "branch", "main")["state"] == "ready"
    r = client.post("/v1/dataplane/connect", json={"endpoint_id": ep["id"], "user": creds["user"],
                                                  "password": creds["password"]})
    assert r.status_code == 202, r.text
    run()
    assert db.rows(ep["id"]) == {"secret-row": "only-the-customer"}
    assert client.get(f"/v1/projects/{pid}/backups/{old_backup}/download", headers=corp.h).status_code == 200


def test_parked_analytics_sessions_rest_encrypted_under_the_customer_key(client, paid_tenant, run, platform, vault):
    corp = paid_tenant(plan="committed")
    pid, _ = corp.create_project(run=run)
    client.post(f"/v1/projects/{pid}/services", json={"service": "analytics"}, headers=corp.h)
    run()
    _connect(client, corp, vault, run)
    svc = corp.one(pid, "service", "analytics")
    r = client.post(f"/v1/projects/{pid}/resources", headers=corp.h, json={
        "service": "analytics", "kind": "session", "name": "s1", "parent_id": svc["id"], "spec": {"max_cu": 1}})
    run()
    sid = r.json()["resource"]["id"]
    path = Path(corp.one(pid, "session")["outputs"]["path"])
    assert path.exists()
    client.post(f"/v1/projects/{pid}/resources/{sid}:suspend", headers=corp.h)
    run()
    sealed = path.with_name(path.name + ".cmk")
    assert not path.exists() and sealed.read_bytes().startswith(b"CMK1:")
    client.post(f"/v1/projects/{pid}/resources/{sid}:resume", headers=corp.h)
    run()
    assert path.exists() and not sealed.exists()
    import duckdb

    con = duckdb.connect(str(path))
    assert con.execute("SELECT value FROM _control_plane WHERE key = 'session_id'").fetchone() == (sid,)
    con.close()
    # A revoked key seals the running session's file too.
    vault.mode = "deleted"
    clock.advance(CHECK_INTERVAL_S + 1)
    run()
    from control_plane.models import Operation

    with platform.sessions() as s_:
        ops = [(o.type, o.state, o.failure_reason, o.steps) for o in s_.query(Operation).filter(
            Operation.type == "tenant.key_cutoff")]
    assert _state(platform, corp.tenant_id)[0] == "sealed", ops
    assert not path.exists() and sealed.read_bytes().startswith(b"CMK1:")


def test_only_eligible_plans_and_working_keys_are_accepted(client, paid_tenant, vault, run):
    payg = paid_tenant(plan="payg")
    r = client.put(f"/v1/tenants/{payg.tenant_id}/keys", headers=payg.h,
                   json={"address": vault.url, "key_name": vault.key_name, "token": vault.token})
    assert r.status_code == 403 and "committed" in r.json()["error"]["next_step"]
    corp = paid_tenant(plan="committed")
    r = client.put(f"/v1/tenants/{corp.tenant_id}/keys", headers=corp.h,
                   json={"address": vault.url, "key_name": vault.key_name, "token": "wrong"})
    # The status only: the key service's own words aren't relayed (security review SR-12).
    assert r.status_code == 422 and "refused the key (403)" in r.json()["error"]["message"]
    r = client.put(f"/v1/tenants/{corp.tenant_id}/keys", headers=corp.h,
                   json={"address": vault.url, "key_name": "nope", "token": vault.token})
    assert r.status_code == 422
    assert client.get(f"/v1/tenants/{corp.tenant_id}/keys", headers=corp.h).status_code == 404
    assert client.get("/v1/meta").json()["customer_managed_keys"]["eligible_plans"] == ["committed"]


def test_an_unreachable_key_service_fails_closed_after_the_grace_period(client, paid_tenant, run, platform, vault):
    corp = paid_tenant(plan="committed")
    corp.create_project(run=run)
    _connect(client, corp, vault, run)
    vault.mode = "down"
    clock.advance(CHECK_INTERVAL_S + 1)
    run()
    assert _state(platform, corp.tenant_id)[0] == "active"  # a blip is not a refusal
    clock.advance(UNREACHABLE_GRACE_S)
    run()
    state, k = _state(platform, corp.tenant_id)
    assert state == "sealed" and "unreachable" in k.state_reason


def test_changing_keys_rewraps_without_re_encrypting(client, paid_tenant, run, platform, vault):
    corp = paid_tenant(plan="committed")
    pid, _ = corp.create_project(run=run)
    _connect(client, corp, vault, run)
    br = corp.one(pid, "branch", "main")
    bid = _backup(client, corp, pid, br["id"], run)
    other = FakeVaultTransit(token="s.second", key_name="cp-tenant-2")
    try:
        _connect(client, corp, other, run)
        vault.mode = "revoked"  # the old key no longer matters
        clock.advance(CHECK_INTERVAL_S + 1)
        run()
        assert _state(platform, corp.tenant_id)[0] == "active"
        assert client.get(f"/v1/projects/{pid}/backups/{bid}/download", headers=corp.h).status_code == 200
    finally:
        other.close()


def test_a_backup_of_a_sealed_branch_fails_once_and_clearly(client, paid_tenant, run, platform, vault):
    """Found on AWS staging: a backup that started before a cutoff ran after its branch was sealed
    (database dumped, encrypted and dropped), so it failed with "database does not exist" and was
    retried as an internal error. It now ends at once, as customer_key_unavailable."""
    from control_plane.authz import SYSTEM
    from control_plane.operations import submit

    corp = paid_tenant(plan="committed")
    pid, _ = corp.create_project(run=run)
    br = corp.one(pid, "branch", "main")
    _connect(client, corp, vault, run)
    vault.mode = "revoked"
    clock.advance(CHECK_INTERVAL_S + 1)
    run()
    assert _state(platform, corp.tenant_id)[0] == "sealed"
    with platform.sessions() as db:  # a backup submitted before the cutoff, running after it
        b = Backup(tenant_id=corp.tenant_id, workspace_id=br["workspace_id"], project_id=pid,
                   resource_id=br["id"], service="mercury", kind="automatic", region=br["region"])
        db.add(b)
        db.flush()
        op = submit(db, SYSTEM, type="backup.create", tenant_id=corp.tenant_id, scope_id=pid,
                    request={"slot": "late", "resource_id": br["id"]}, params={"backup_id": b.id},
                    ttl_hours=24, project_id=pid, workspace_id=br["workspace_id"], resource_id=br["id"])
        b.operation_id = op.id
        db.commit()
        op_id = op.id
    run()
    out = corp.op(op_id)
    assert out["state"] == "failed" and out["failure"]["class"] != "internal", out
    assert "customer-managed key" in out["failure"]["reason"] and out["steps"][0]["attempts"] <= 1, out


def test_offboarding_retires_a_cut_off_key(client, paid_tenant, run, platform, vault, admin):
    """Found on AWS staging: a tour tenant whose key service lost its key stayed 'sealed' forever,
    even after offboarding. The controller kept asking the key service every interval and the
    platform kept reporting a key cutoff (CPCustomerKeyCutOff). Offboarding now retires the key:
    no more checks, no longer counted as cut off."""
    from control_plane.metrics import render

    corp = paid_tenant(plan="committed")
    pid, _ = corp.create_project(run=run)
    _connect(client, corp, vault, run)
    vault.mode = "revoked"
    clock.advance(CHECK_INTERVAL_S + 1)
    run()
    assert _state(platform, corp.tenant_id)[0] == "sealed"
    r = client.post(f"/v1/tenants/{corp.tenant_id}:offboard", headers={**admin, "Idempotency-Key": uuid.uuid4().hex})
    assert r.status_code == 202, r.text
    run()
    op = client.get(f"/v1/operations/{r.json()['operation']['id']}", headers=admin).json()
    assert op["state"] == "succeeded", op  # the tenant's own credentials are revoked by now
    state, k = _state(platform, corp.tenant_id)
    assert state == "retired" and k.history[-1]["event"] == "retired", k.history
    calls = len(vault.calls)
    clock.advance(CHECK_INTERVAL_S * 3)
    run()
    assert len(vault.calls) == calls  # nobody asks the key service about an offboarded tenant
    text = render(platform)
    assert 'cp_customer_keys{state="sealed"} 0' in text and 'cp_customer_keys{state="retired"} 1' in text
