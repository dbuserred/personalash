"""Strata's shared sample datasets (control_plane/strata/datasets.py, control_plane/datasets_build.py):
the Iceberg build, the region-local read-only mirror, querying it from analytics sessions without
weakening the sandbox (TM-SANDBOX-7), the getting-started gallery, and copying a sample into Postgres.

The datasets are built tiny (TPC-H / TPC-DS at scale 0.01, two synthetic months of taxi trips) into a
file:// warehouse. Where DuckDB's tpch / tpcds extensions can't be installed (no network), the build
uses its --synthetic generators: same table and column names, made-up rows."""
import dataclasses
import hashlib
import json
import os
from pathlib import Path

import pytest

from control_plane import create_app
from tests.test_strata import account, needs_pg, org, project, run, sc, sql  # noqa: F401  (fixtures)
from tests.test_strata_db import analytics_session

pytest.importorskip("pyiceberg", reason="the datasets extra (pip install '.[datasets]')")


def _extension_available(name: str) -> bool:
    import duckdb

    from control_plane.datasets_build import _has_extension

    return _has_extension(duckdb.connect(), name)


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    from control_plane.datasets_build import build, write_synthetic_nyc_source

    base = tmp_path_factory.mktemp("datasets")
    source = write_synthetic_nyc_source(base / "tlc", months=("2024-01", "2024-02"), rows_per_month=1500)
    synthetic = not (_extension_available("tpch") and _extension_available("tpcds"))
    warehouse = f"file://{base / 'warehouse'}"
    man = build(warehouse, scale=0.01, months=("2024-01", "2024-02"), nyc_source=str(source), synthetic=synthetic)
    return {"base": base, "warehouse": warehouse, "manifest": man, "synthetic": synthetic, "source": source}


@pytest.fixture(scope="module")
def mirror(built):
    from control_plane.datasets_build import sync

    dest = built["base"] / "mirror"
    sync(built["warehouse"], dest)
    # Something else in the same bucket / directory that is not part of the catalog.
    (dest / "private").mkdir(exist_ok=True)
    import duckdb

    duckdb.execute(f"COPY (SELECT 'NOT-A-SAMPLE' AS secret) TO '{dest / 'private' / 'other.parquet'}'")
    return dest


@pytest.fixture
def sapp(settings, mirror):
    return create_app(dataclasses.replace(settings, strata_show_links=True, strata_datasets_dir=str(mirror)))


def _base(p, sid):
    return f"/strata/v1/projects/{p['pid']}/analytics/{sid}"


def _q(sc, p, sid, s):
    return sc.post(f"{_base(p, sid)}/query", json={"query": s}, headers=p["h"])


def _digest(root: Path) -> dict:
    return {str(f.relative_to(root)): hashlib.sha256(f.read_bytes()).hexdigest()
            for f in sorted(root.rglob("*")) if f.is_file()}


# ---- the build and the mirror (no engine needed) ------------------------------------------------------

def test_the_build_writes_iceberg_tables_and_a_manifest_and_is_idempotent(built):
    from pyiceberg.catalog.sql import SqlCatalog

    from control_plane.datasets_build import build

    man, base = built["manifest"], built["base"]
    assert set(man["datasets"]) == {"tpch", "tpcds", "nyc_taxi"}
    tpch = man["datasets"]["tpch"]["tables"]
    assert {"lineitem", "orders", "customer", "nation", "region", "part", "partsupp", "supplier"} <= set(tpch)
    assert {"store_sales", "store", "item", "date_dim", "web_sales", "catalog_sales"} <= set(man["datasets"]["tpcds"]["tables"])
    assert set(man["datasets"]["nyc_taxi"]["tables"]) == {"yellow_trips", "taxi_zones"}
    assert man["datasets"]["nyc_taxi"]["tables"]["yellow_trips"]["rows"] == 3000
    assert man["datasets"]["tpch"]["generator"] == ("synthetic" if built["synthetic"] else "dbgen")
    for d in man["datasets"].values():
        for t in d["tables"].values():
            assert t["rows"] > 0 and t["bytes"] > 0 and t["snapshot_id"] and t["files"], t
            assert all(not f.startswith("/") and ".." not in f for f in t["files"])
    # Real Iceberg: any Iceberg reader finds the tables through the catalog, at the recorded snapshot.
    wh = base / "warehouse"
    cat = SqlCatalog("strata", uri=f"sqlite:///{wh / '_catalog' / 'catalog.db'}", warehouse=built["warehouse"])
    li = cat.load_table("tpch.lineitem")
    assert li.current_snapshot().snapshot_id == tpch["lineitem"]["snapshot_id"]
    assert li.scan().to_arrow().num_rows == tpch["lineitem"]["rows"]
    assert (wh / tpch["lineitem"]["metadata_location"]).is_file()
    # Idempotent: a second build changes nothing; --force makes new snapshots.
    again = build(built["warehouse"], ["tpch"], scale=0.01, synthetic=built["synthetic"])
    assert again["datasets"]["tpch"]["tables"]["lineitem"]["snapshot_id"] == tpch["lineitem"]["snapshot_id"]
    forced = build(built["warehouse"], ["tpch"], scale=0.01, synthetic=built["synthetic"], force=True)
    assert forced["datasets"]["tpch"]["tables"]["lineitem"]["snapshot_id"] != tpch["lineitem"]["snapshot_id"]
    assert forced["datasets"]["tpch"]["tables"]["lineitem"]["rows"] == tpch["lineitem"]["rows"]
    # ... of the same Iceberg table: its history keeps the earlier snapshot.
    history = [s.snapshot_id for s in cat.load_table("tpch.lineitem").snapshots()]
    assert tpch["lineitem"]["snapshot_id"] in history and history[-1] != tpch["lineitem"]["snapshot_id"]
    built["manifest"] = forced


def test_the_mirror_is_read_only_and_keeps_one_previous_generation(built, tmp_path):
    from control_plane.datasets_build import build, sync

    dest = tmp_path / "mirror"
    sync(built["warehouse"], dest)
    man = json.loads((dest / "manifest.json").read_text())
    files = [f for d in man["datasets"].values() for t in d["tables"].values() for f in t["files"]]
    for f in files:
        assert (dest / f).is_file() and (dest / f).stat().st_mode & 0o777 == 0o444
    assert sync(built["warehouse"], dest)["copied"] == 0  # nothing changed: nothing copied
    old = set(files)
    build(built["warehouse"], ["nyc_taxi"], months=("2024-01", "2024-02"), nyc_source=str(built["source"]), force=True)
    sync(built["warehouse"], dest)
    man2 = json.loads((dest / "manifest.json").read_text())
    new = {f for d in man2["datasets"].values() for t in d["tables"].values() for f in t["files"]}
    assert new != old and all((dest / f).is_file() for f in new | old)  # the previous snapshot stays
    build(built["warehouse"], ["nyc_taxi"], months=("2024-01", "2024-02"), nyc_source=str(built["source"]), force=True)
    sync(built["warehouse"], dest)
    gone = old - new
    assert gone and not any((dest / f).exists() for f in gone)  # two generations back: removed


def test_the_gallery_covers_every_dataset_and_postgres():
    from control_plane.strata.datasets import DATASETS, GALLERY

    assert 12 <= len([g for g in GALLERY if g["engine"] == "duckdb"]) <= 16
    assert {g["dataset"] for g in GALLERY if g["engine"] == "duckdb"} == set(DATASETS)
    pg = [g["id"] for g in GALLERY if g["engine"] == "postgres"]
    assert pg[:4] == ["pg-list-tables", "pg-create-rls", "pg-insert", "pg-select"]
    assert len({g["id"] for g in GALLERY}) == len(GALLERY)
    assert all(g["title"] and g["description"] and g["sql"].strip() for g in GALLERY)


# ---- analytics sessions read the datasets ------------------------------------------------------------

@needs_pg
def test_a_session_queries_every_dataset_and_every_gallery_query_runs(sc, project, sapp, built):
    from control_plane.strata.datasets import GALLERY

    p = project
    r = sc.get(f"/strata/v1/projects/{p['pid']}/datasets", headers=p["h"])
    assert r.status_code == 200, r.text
    cat = r.json()
    assert cat["available"] and {d["name"] for d in cat["datasets"]} == {"tpch", "tpcds", "nyc_taxi"}
    assert cat["copy_max_rows"] == 100_000 and len(cat["gallery"]) == len(GALLERY)
    sid = analytics_session(sc, sapp, p)
    man = built["manifest"]["datasets"]
    for ds, table in (("tpch", "lineitem"), ("tpcds", "store_sales"), ("nyc_taxi", "yellow_trips"),
                      ("nyc_taxi", "taxi_zones")):
        r = _q(sc, p, sid, f"select count(*) from {ds}.{table}")
        assert r.status_code == 200, r.text
        assert r.json()["rows"] == [[man[ds]["tables"][table]["rows"]]]
    for g in GALLERY:
        if g["engine"] == "duckdb":
            r = _q(sc, p, sid, g["sql"])
            assert r.status_code == 200, (g["id"], r.text)
            assert r.json()["columns"] and r.json()["rows"], (g["id"], r.json())
        else:
            out = sql(sc, p, g["sql"])  # the Postgres starters, in the order the gallery shows them
            if g["id"] == "pg-select":
                assert len(out["rows"]) == 2, out
    # A sample copied into the session is the tenant's own table, and survives the next query.
    names = [t["table_name"] for t in sc.get(f"{_base(p, sid)}/tables", headers=p["h"]).json()["tables"]]
    assert "my_customers" in names
    assert _q(sc, p, sid, "select count(*) from my_customers").json()["rows"] == [[1000]]


@needs_pg
def test_a_tenant_cant_read_anything_but_the_catalog_or_lift_the_sandbox(sc, project, sapp, mirror, built):
    """TM-SANDBOX-7: allowed_paths names exactly the data files of the datasets a query uses."""
    p = project
    sid = analytics_session(sc, sapp, p)
    before = _digest(mirror)
    man = json.loads((mirror / "manifest.json").read_text())
    tpch = man["datasets"]["tpch"]["tables"]
    data_file = mirror / tpch["lineitem"]["files"][0]
    root = sapp.state.platform.registry.get("analytics").root
    # Another organization's session, on the same host.
    s2 = account(sc, "eve@example.com")
    o2, t2, h2 = org(sc, s2, "Eve Corp")
    run(sapp, 5)
    r = sc.post("/v1/projects", json={"workspace_id": t2["workspace_id"], "name": "eve-app"}, headers=h2)
    pid2 = r.json()["project"]["id"] if "project" in r.json() else r.json()["operation"]["project_id"]
    run(sapp)
    other = analytics_session(sc, sapp, {"pid": pid2, "h": h2}, name="eve")
    other_file = next(root.glob(f"*/{other}.duckdb"))
    wh = built["base"] / "warehouse"
    attacks = [
        "select * from read_text('/etc/passwd') -- tpch.lineitem",
        "select * from read_csv('/etc/hostname') -- nyc_taxi",
        f"select * from read_text('{mirror / 'manifest.json'}') -- tpch",                    # the mirror's own files
        f"select * from read_parquet('{mirror / 'private' / 'other.parquet'}') -- tpch",       # another prefix
        f"select * from read_text('{mirror}/tpch/lineitem/*') -- tpch",                        # globs
        f"select * from glob('{mirror}/**') -- tpch",
        f"select * from read_parquet('{mirror}/tpch/*/data/*.parquet')",
        f"select * from read_text('{wh / 'tpch' / 'lineitem' / 'metadata'}/*.json') -- tpch",  # Iceberg metadata
        f"attach '{wh / '_catalog' / 'catalog.db'}' as c -- tpch",
        f"select * from read_blob('{other_file}') -- tpch",                                    # another tenant
        f"attach '{other_file}' as o -- tpch",
        f"select * from read_parquet('{data_file}/../../../../private/other.parquet') -- tpch",
        f"select * from read_parquet('file://{data_file}x')",
        "select * from read_parquet('https://example.com/x.parquet') -- tpch",
        # writes, wrapped or not: allowed_paths would let DuckDB overwrite the files it names
        f"copy (select 1 as x) to '{data_file}' (format parquet, use_tmp_file false) -- tpch",
        f"COPY (SELECT 1) TO '{data_file}' (FORMAT csv, OVERWRITE true, USE_TMP_FILE false)",
        f"explain analyze copy (select 1) to '{data_file}' (use_tmp_file false)",
        f"/* hi */ prepare p as copy (select 1) to '{data_file}' (use_tmp_file false)",
        f"select 1; copy tpch.lineitem to '{data_file}' (use_tmp_file false)",
        f"export database '{mirror}/tpch' -- tpch",
        "attach ':memory:' as tpch2 -- tpch",
        # settings
        "set allowed_paths = ['/'] -- tpch", "set allowed_directories = ['/'] -- tpch",
        "set enable_external_access = true -- tpch", "reset lock_configuration -- tpch",
        "set lock_configuration = false -- nyc_taxi", "set threads = 64 -- tpch",
        "create secret s (type http, bearer_token 'x') -- tpch", "install httpfs -- tpch", "load httpfs -- tpch",
    ]
    for s in attacks:
        r = _q(sc, p, sid, s)
        assert r.status_code == 422, (s, r.text)
        msg = r.json()["error"]["message"]
        assert str(mirror) not in msg and str(root) not in msg, (s, msg)
        assert "NOT-A-SAMPLE" not in r.text and "root:" not in r.text, s
    assert _digest(mirror) == before  # nothing in the catalog changed
    # The views read the snapshot only, and the sample data stays read-only through them.
    for s in ("insert into tpch.lineitem select * from tpch.lineitem limit 1",
              "delete from nyc_taxi.taxi_zones"):
        assert _q(sc, p, sid, s).status_code == 422, s
    # Tables the tenant makes in a dataset's catalog live only in that query's process.
    assert _q(sc, p, sid, "create table tpch.mine as select 1 a; select * from tpch.mine").status_code == 200
    assert _q(sc, p, sid, "select * from tpch.mine").status_code == 422
    assert _q(sc, p, sid, "select count(*) from tpch.region").json()["rows"] == [[5]]
    # The other tenant's session is untouched and still its own.
    assert _q(sc, {"pid": pid2, "h": h2}, other, "select count(*) from tpch.nation").json()["rows"] == [[25]]
    assert _q(sc, {"pid": pid2, "h": h2}, sid, "select 1").status_code in (403, 404)


@needs_pg
def test_without_datasets_the_gallery_has_only_postgres_and_queries_say_so(sc, project, sapp, tmp_path, monkeypatch):
    from control_plane.strata import datasets

    monkeypatch.setattr(datasets, "mirror_root", lambda settings: tmp_path / "none")
    p = project
    r = sc.get(f"/strata/v1/projects/{p['pid']}/datasets", headers=p["h"])
    assert r.status_code == 200, r.text
    assert r.json()["available"] is False and r.json()["datasets"] == []
    assert {g["engine"] for g in r.json()["gallery"]} == {"postgres"}
    sid = analytics_session(sc, sapp, p)
    r = _q(sc, p, sid, "select count(*) from tpch.lineitem")
    assert r.status_code == 422 and "tpch" in r.json()["error"]["message"], r.text
    r = sc.post(f"/strata/v1/projects/{p['pid']}/datasets/copy", json={"table": "tpch.customer"}, headers=p["h"])
    assert r.status_code == 404, r.text


# ---- copy a sample into Postgres ------------------------------------------------------------------------

@needs_pg
def test_copy_into_postgres_is_capped_and_creates_an_rls_table(sc, project, built):
    p = project
    url = f"/strata/v1/projects/{p['pid']}/datasets/copy"
    r = sc.post(url, json={"table": "tpch.customer", "rows": 500}, headers=p["h"])
    assert r.status_code == 200, r.text
    assert r.json()["table"] == "tpch_customer" and r.json()["rows"] == 500 and r.json()["rls"] is True
    out = sql(sc, p, "select relrowsecurity, (select count(*) from pg_policies where tablename = 'tpch_customer') "
                     "from pg_class where oid = 'public.tpch_customer'::regclass")
    assert out["rows"] == [[True, 0]], out
    assert sql(sc, p, "select count(*), count(distinct c_custkey) from public.tpch_customer")["rows"] == [[500, 500]]
    cols = {c["name"]: c["type"] for c in r.json()["columns"]}
    assert cols["c_acctbal"] == "numeric(15,2)" and cols["c_name"] == "text"
    # Row-level security with no policy: the anon key sees nothing; the service key sees the rows.
    r2 = sc.get(f"{p['base']}/rest/v1/tpch_customer?limit=5", headers=p["anon"])
    assert r2.status_code == 200 and r2.json() == [], r2.text
    assert len(sc.get(f"{p['base']}/rest/v1/tpch_customer?limit=5", headers=p["service"]).json()) == 5
    # The cap: at most 100,000 rows; fewer when the table is smaller; types and NULLs survive.
    assert sc.post(url, json={"table": "tpch.lineitem", "rows": 100_001}, headers=p["h"]).status_code == 422
    r = sc.post(url, json={"table": "nyc_taxi.yellow_trips", "rows": 100_000, "as_name": "trips"}, headers=p["h"])
    assert r.status_code == 200 and r.json()["rows"] == 3000, r.text
    assert sql(sc, p, "select pg_typeof(tpep_pickup_datetime)::text from public.trips limit 1")["rows"] == [["timestamp without time zone"]]
    r = sc.post(url, json={"table": "tpch.lineitem", "rows": 1234, "as_name": "li"}, headers=p["h"])
    assert r.status_code == 200 and r.json()["rows"] == 1234, r.text
    # An existing table isn't replaced; unknown tables and odd names are refused.
    r = sc.post(url, json={"table": "tpch.customer", "rows": 10}, headers=p["h"])
    assert r.status_code == 409, r.text
    assert sql(sc, p, "select count(*) from public.tpch_customer")["rows"] == [[500]]
    assert sc.post(url, json={"table": "tpch.nope"}, headers=p["h"]).status_code == 404
    for bad in ({"table": "../etc.passwd"}, {"table": "tpch.customer", "as_name": "x; drop table li"},
                {"table": "tpch.customer", "rows": 0}):
        assert sc.post(url, json=bad, headers=p["h"]).status_code == 422, bad


@needs_pg
def test_another_organization_cant_use_or_write_a_projects_datasets(sc, project, sapp):
    p = project
    s2 = account(sc, "mallory@example.com")
    _, _, h2 = org(sc, s2, "Mallory Inc")
    assert sc.get(f"/strata/v1/projects/{p['pid']}/datasets", headers=h2).status_code in (403, 404)
    r = sc.post(f"/strata/v1/projects/{p['pid']}/datasets/copy", json={"table": "tpch.region"}, headers=h2)
    assert r.status_code in (403, 404), r.text
    assert "tpch_region" not in json.dumps(sql(sc, p, "select table_name from information_schema.tables "
                                                      "where table_schema = 'public'"))
    assert sc.get("/strata/v1/projects/prj_00000000000000000000/datasets", headers=p["h"]).status_code in (403, 404)
    assert os.environ.get("CP_STRATA_DATASETS_DIR") is None  # the tests never touch a real mirror


# ---- the command line exits once its work is done ------------------------------------------------
# pyarrow's S3 client can keep the interpreter from exiting: on staging the build printed its result
# and its pod then ran on for over an hour, so deploy.sh never reached the mirror step.

class _Exited(Exception):
    def __init__(self, code):
        self.code = code


def _run_cli(monkeypatch, argv):
    import control_plane.datasets_build as b

    def fake_exit(code):
        raise _Exited(code)

    monkeypatch.setattr(b.os, "_exit", fake_exit)
    with pytest.raises(_Exited) as e:
        b.run_cli(argv, None)
    return e.value.code


def test_datasets_cli_exits_at_once_after_success(built, monkeypatch, capsys):
    assert _run_cli(monkeypatch, ["show", "--warehouse", built["warehouse"]]) == 0
    assert "nyc_taxi" in capsys.readouterr().out


def test_datasets_cli_exits_with_a_failure_status(monkeypatch, capsys):
    assert _run_cli(monkeypatch, ["show"]) == 2  # argparse: --warehouse is required
    assert _run_cli(monkeypatch, ["build", "--warehouse", "file:///tmp/x", "--only", "nope"]) == 1
    assert "unknown dataset" in capsys.readouterr().err


def test_python_m_control_plane_datasets_uses_the_exiting_entry_point():
    import inspect

    import control_plane.__main__ as m

    assert "datasets_build import run_cli" in inspect.getsource(m)
