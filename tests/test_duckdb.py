"""`duckdb` resources are provisioned as real DuckDB files through the full API + reconciler."""
import duckdb
import pytest
from fastapi.testclient import TestClient

from control_plane import create_app
from control_plane.config import Settings
from control_plane.duckdb_provisioner import DuckDBProvisioner
from control_plane.provisioner import InMemoryProvisioner, KindRouter, ResourceSnapshot, ProvisionError
from tests.conftest import ADMIN, auth


@pytest.fixture
def root(tmp_path):
    return tmp_path / "duckdb"


@pytest.fixture
def app(root):
    settings = Settings(database_url="sqlite://", admin_token=ADMIN, reconcile_interval=0,
                        max_attempts=3, backoff_base=0, duckdb_dir=str(root))
    router = KindRouter({"duckdb": DuckDBProvisioner(root)}, default=InMemoryProvisioner())
    return create_app(settings, router)


def _meta(path):
    con = duckdb.connect(path, read_only=True)
    try:
        return dict(con.execute("SELECT key, value FROM _control_plane").fetchall())
    finally:
        con.close()


def _resources(client, tid, h):
    return client.get(f"/v1/tenants/{tid}/resources", params={"kind": "duckdb"}, headers=h).json()["items"]


def test_provision_five_duckdb(client, make_tenant, reconcile, root):
    tid, h = make_tenant("analytics", plan="pro")
    for i in range(5):
        r = client.post(f"/v1/tenants/{tid}/resources",
                        json={"name": f"warehouse-{i}", "kind": "duckdb", "size": i + 1}, headers=h)
        assert r.status_code == 202, r.text
        assert r.json()["status"] == "pending"

    reconcile()

    items = _resources(client, tid, h)
    assert len(items) == 5
    paths = set()
    for res in items:
        assert res["status"] == "ready", res
        assert res["observed_generation"] == res["generation"] == 1
        out = res["outputs"]
        assert out["uri"] == f"duckdb:///{out['path']}"
        assert out["path"].startswith(str(root / tid))
        paths.add(out["path"])

        # It's a real, usable DuckDB database...
        con = duckdb.connect(out["path"])
        con.execute("CREATE TABLE events AS SELECT range AS id FROM range(100)")
        assert con.execute("SELECT count(*) FROM events").fetchone() == (100,)
        con.close()
        # ...tagged with the resource it belongs to.
        meta = _meta(out["path"])
        assert meta["resource_id"] == res["id"] and meta["tenant_id"] == tid
        assert meta["name"] == res["name"] and meta["capacity_units"] == str(res["size"])
    assert len(paths) == 5

    usage = client.get(f"/v1/tenants/{tid}/usage", headers=h).json()
    assert usage["resources"]["used"] == 5 and usage["units"]["used"] == 15


def test_update_keeps_data_and_delete_removes_file(client, make_tenant, reconcile, root):
    tid, h = make_tenant(plan="pro")
    rid = client.post(f"/v1/tenants/{tid}/resources", json={"name": "db", "kind": "duckdb"},
                      headers=h).json()["id"]
    reconcile()
    path = _resources(client, tid, h)[0]["outputs"]["path"]
    con = duckdb.connect(path)
    con.execute("CREATE TABLE t AS SELECT 42 AS x")
    con.close()

    client.patch(f"/v1/tenants/{tid}/resources/{rid}", json={"size": 3}, headers=h)
    reconcile()
    res = _resources(client, tid, h)[0]
    assert res["status"] == "ready" and res["outputs"]["capacity_units"] == 3
    meta = _meta(path)
    assert meta["generation"] == "2" and meta["capacity_units"] == "3"
    con = duckdb.connect(path, read_only=True)
    assert con.execute("SELECT x FROM t").fetchone() == (42,)  # data survives updates
    con.close()

    client.delete(f"/v1/tenants/{tid}/resources/{rid}", headers=h)
    reconcile()
    assert _resources(client, tid, h) == []
    assert not (root / tid).exists()  # empty tenant dir cleaned up


def test_tenants_get_separate_directories_and_teardown(client, admin, make_tenant, reconcile, root):
    a, ha = make_tenant("a", plan="pro")
    b, hb = make_tenant("b", plan="pro")
    for tid, h in ((a, ha), (b, hb)):
        for i in range(2):
            client.post(f"/v1/tenants/{tid}/resources", json={"name": f"d{i}", "kind": "duckdb"}, headers=h)
    reconcile()
    assert len(list((root / a).glob("*.duckdb"))) == 2
    assert len(list((root / b).glob("*.duckdb"))) == 2

    client.delete(f"/v1/tenants/{a}", headers=admin)
    reconcile()
    assert not (root / a).exists()
    assert len(list((root / b).glob("*.duckdb"))) == 2


def test_free_plan_quota_applies_to_duckdb(client, make_tenant):
    tid, h = make_tenant(plan="free")  # 3 resources max
    codes = [client.post(f"/v1/tenants/{tid}/resources", json={"name": f"d{i}", "kind": "duckdb"},
                         headers=h).status_code for i in range(5)]
    assert codes == [202, 202, 202, 422, 422]


def test_unsafe_ids_are_rejected(root):
    p = DuckDBProvisioner(root)
    snap = ResourceSnapshot("../../etc", "tnt_" + "0" * 20, "x", "duckdb", 1, {}, 1)
    with pytest.raises(ProvisionError) as e:
        p.apply(snap)
    assert e.value.permanent
    assert not root.exists()


def test_destroy_is_idempotent(root):
    p = DuckDBProvisioner(root)
    snap = ResourceSnapshot("res_" + "a" * 20, "tnt_" + "b" * 20, "x", "duckdb", 1, {}, 1)
    p.destroy(snap)  # never created
    p.apply(snap)
    p.destroy(snap)
    p.destroy(snap)
    assert not (root / snap.tenant_id).exists()
