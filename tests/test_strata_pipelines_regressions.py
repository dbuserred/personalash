"""Regressions in Strata Pipelines (control_plane/strata/pipelines): the incremental Parquet
manifest keeps every run, Iceberg tables gain columns added at the source, a changed cursor column
restarts its table, and an old failed run can't be retried over a newer run's data."""
import json
from datetime import datetime, timezone

from control_plane.strata.pipelines import destinations as D
from tests.test_strata_pipelines import (_limits, create, needs_pg, orders, out_dir, papp, pc, pipes, read_parquet,  # noqa: F401
                                         run_now, sql, world)


def test_bh_incremental_parquet_manifest_keeps_every_run(tmp_path):
    """docs: the manifest lists 'every run for incremental'. A row written only in the first run
    must still be readable after many later runs."""
    store = D.LocalStore(tmp_path)
    for i in range(501):
        D.publish_parquet(store, "public", "orders", f"prn_{i:04d}", [f"f{i}"], 1, "incremental", "2026-01-01")
    man = json.loads((tmp_path / "public.orders" / "_strata_manifest.json").read_text())
    assert man["runs"][0]["run_id"] == "prn_0000" and len(man["runs"]) == 501
    # A full refresh still lists only its latest run.
    for i in range(2):
        D.publish_parquet(store, "public", "items", f"prn_{i}", [f"f{i}"], 1, "full", "2026-01-01")
    man = json.loads((tmp_path / "public.items" / "_strata_manifest.json").read_text())
    assert [r["run_id"] for r in man["runs"]] == ["prn_1"]


def test_bh_iceberg_publish_adds_a_new_source_column_and_reruns_safely(tmp_path):
    """Without a real engine: the second run's files carry a column the table doesn't have yet."""
    store = D.LocalStore(tmp_path)
    now = datetime.now(timezone.utc)
    s1 = D.schema_for([{"name": "id", "type_code": 20}])
    s2 = D.schema_for([{"name": "id", "type_code": 20}, {"name": "note", "type_code": 25}])
    k1, k2 = D.iceberg_part("public", "t", "prn_1", 0), D.iceberg_part("public", "t", "prn_2", 0)
    store.put(k1, D.parquet_bytes(D.to_table(s1, [(1,)], now, "prn_1")))
    store.put(k2, D.parquet_bytes(D.to_table(s2, [(2, "hi")], now, "prn_2")))
    for run_id, key, sch in (("prn_1", k1, s1), ("prn_2", k2, s2), ("prn_2", k2, s2)):  # the last: a retry
        cat = D.IcebergCatalog(store)
        out = D.publish_iceberg(cat, store, "public", "t", run_id, [key], "incremental", sch)
        cat.save()
        cat.close()
    assert out["already"]
    cat = D.IcebergCatalog(store)
    tbl = cat.cat.load_table(("public", "t"))
    rows = sorted(tbl.scan().to_arrow().select(["id", "note"]).to_pylist(), key=lambda r: r["id"])
    snaps = len(tbl.snapshots())
    cat.close()
    assert snaps == 2
    assert rows == [{"id": 1, "note": None}, {"id": 2, "note": "hi"}]


@needs_pg
def test_bh_iceberg_incremental_survives_an_added_column(pc, papp, world):
    orders(pc, world, n=3)
    r = create(pc, world, mode="incremental", destination={"path": "ice", "format": "iceberg"},
               tables=[{"schema": "public", "name": "orders", "cursor": "updated_at"}])
    pid = r.json()["pipeline"]["id"]
    assert run_now(pc, papp, world, pid)["pipeline"]["last_run"]["status"] == "succeeded"
    sql(pc, world, "alter table orders add column note text")
    sql(pc, world, "insert into orders (id, title, price, updated_at, note) values (10, 'x', 1, '2027-01-01', 'hi')")
    last = run_now(pc, papp, world, pid)["pipeline"]["last_run"]
    assert last["status"] == "succeeded", (last["error"], last)


@needs_pg
def test_bh_changing_a_tables_cursor_column_restarts_its_position(pc, papp, world):
    """Changing the cursor column of a table must not keep the position recorded for the old column."""
    orders(pc, world, n=5)  # ids 1..5, updated_at 2026-01-01 01:00 .. 05:00
    sql(pc, world, "alter table orders add column seq bigint")
    sql(pc, world, "update orders set seq = 100 - id")  # seq 99..95
    r = create(pc, world, mode="incremental", tables=[{"schema": "public", "name": "orders", "cursor": "seq"}])
    pid = r.json()["pipeline"]["id"]
    assert run_now(pc, papp, world, pid)["pipeline"]["last_run"]["rows"] == 5
    r = pc.patch(pipes(world["pid"], f"/{pid}"), headers=world["h"],
                 json={"tables": [{"schema": "public", "name": "orders", "cursor": "updated_at"}]})
    assert r.status_code == 200, r.text
    # A new row, by the new cursor after everything sent so far.
    sql(pc, world, "insert into orders (id, title, price, updated_at, seq) values (6, 'new', 1, '2026-06-01', 1)")
    last = run_now(pc, papp, world, pid)["pipeline"]["last_run"]
    assert last["status"] == "succeeded", (last["error"], last)
    root = out_dir(papp, world)
    man = json.loads((root / "public.orders" / "_strata_manifest.json").read_text())
    ids = sorted(r["id"] for r in read_parquet(root, man["runs"][-1]["files"]))
    assert 6 in ids, ids


@needs_pg
def test_bh_retrying_an_old_failed_full_refresh_publishes_stale_rows(pc, papp, world, monkeypatch):
    """Retrying an old failed run after a newer run succeeded is refused (409), so the old run's
    rows never replace the newer data."""
    from control_plane import errors
    from tests.test_strata import run as drive

    orders(pc, world, n=5)
    pid = create(pc, world).json()["pipeline"]["id"]
    real = D.publish_parquet

    def boom(*a, **k):
        raise errors.PermanentStepError("S3 refused the write (AccessDenied)", "destination")

    monkeypatch.setattr(D, "publish_parquet", boom)
    a = run_now(pc, papp, world, pid)["pipeline"]["last_run"]
    assert a["status"] == "failed"
    monkeypatch.setattr(D, "publish_parquet", real)
    assert run_now(pc, papp, world, pid)["pipeline"]["last_run"]["rows"] == 5
    sql(pc, world, "insert into orders (id, title, price) values (6, 'x', 1), (7, 'y', 2)")
    assert run_now(pc, papp, world, pid)["pipeline"]["last_run"]["rows"] == 7
    # The owner retries the old failed run from the Operations page.
    r = pc.post(f"/v1/operations/{a['operation_id']}:retry", headers=world["h"])
    assert r.status_code == 409, r.text
    assert "newer run" in r.text
    drive(papp, 20)
    root = out_dir(papp, world)
    man = json.loads((root / "public.orders" / "_strata_manifest.json").read_text())
    ids = sorted(x["id"] for x in read_parquet(root, man["runs"][-1]["files"]))
    assert ids == [1, 2, 3, 4, 5, 6, 7], (ids, man["runs"][-1]["run_id"] == a["id"])
    # The pipeline is free again: a new run starts and succeeds.
    assert run_now(pc, papp, world, pid)["pipeline"]["last_run"]["status"] == "succeeded"
