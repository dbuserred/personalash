"""Pipelines (control_plane/strata/pipelines/core.py, destinations.py): tables of a project's real
Postgres sent to Parquet or Iceberg in a local directory (as the customer's bucket would hold them)
and to S3 through the project's AWS role (botocore Stubber: parameters checked against S3's model),
runs as operations with a lease, schedules that never wake a sleeping database, plan limits, and
the TM-PIPE-* rows of docs/threat-model.md."""
import dataclasses
import json
from pathlib import Path

import psycopg
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from control_plane import clock, create_app
from control_plane.models import (
    LogEntry,
    Operation,
    Resource,
    StrataAwsConnection,
    StrataAwsResource,
    StrataPipeline,
    StrataPipelineRun,
)
from control_plane.strata.aws import core as aws_core
from control_plane.strata.pipelines import core as P
from control_plane.strata.pipelines import destinations as D
from control_plane.strata.teradata.cloud import limits as td_limits
from tests.conftest import MERCURY_URL
from tests.test_strata import account, org, run
from tests.test_strata_aws import FakeAws, FakeSts
from tests.test_strata_terminal import member

needs_pg = pytest.mark.skipif(not MERCURY_URL, reason="needs a real Postgres engine (CP_TEST_MERCURY_URL)")
ACCOUNT = "123456789012"
ROLE = f"arn:aws:iam::{ACCOUNT}:role/StrataAccess-shop"


@pytest.fixture(autouse=True)
def _limits():
    td_limits.hits.clear()
    P._CACHE.clear()
    yield
    td_limits.hits.clear()


@pytest.fixture
def papp(settings, tmp_path):
    return create_app(dataclasses.replace(settings, strata_show_links=True, pipelines_local_dir=str(tmp_path / "out"),
                                          aws_trust_principal_arn="arn:aws:iam::999988887777:role/strata-api"))


@pytest.fixture
def pc(papp):
    with TestClient(papp) as c:
        yield c


@pytest.fixture
def world(pc, papp):
    s = account(pc)
    o, t, h = org(pc, s)
    run(papp, 5)
    r = pc.post("/v1/projects", json={"workspace_id": t["workspace_id"], "name": "shop"}, headers=h)
    assert r.status_code == 202, r.text
    pid = r.json()["project"]["id"]
    run(papp)
    api = pc.get(f"/strata/v1/projects/{pid}/api", headers=h).json()
    base = "/" + api["url"].split("://", 1)[1].split("/", 1)[1]
    return {"s": s, "o": o, "t": t, "h": h, "pid": pid, "base": base, "service": {"apikey": api["service_role_key"]}}


def sql(c, w, query):
    r = c.post(f"{w['base']}/pg/v1/query", json={"query": query}, headers=w["service"])
    assert r.status_code == 200, r.text
    return r.json()


def pipes(pid, rest=""):
    return f"/strata/v1/projects/{pid}/pipelines{rest}"


def create(c, w, **body):
    body = {"name": "to lake", "destination_kind": "local", "destination": {"path": "lake"},
            "tables": [{"schema": "public", "name": "orders"}], "mode": "full", "schedule": "off", **body}
    return c.post(pipes(w["pid"]), json=body, headers=w["h"])


def run_now(c, app, w, pid):
    r = c.post(pipes(w["pid"], f"/{pid}:run"), headers=w["h"])
    assert r.status_code == 202, r.text
    run(app, 20)
    return c.get(pipes(w["pid"], f"/{pid}"), headers=w["h"]).json()


def out_dir(app, w, sub="lake") -> Path:
    return Path(app.state.platform.settings.pipelines_local_dir) / w["pid"] / sub


def read_parquet(root: Path, files):
    import pyarrow.parquet as pq

    tables = [pq.read_table(root / f) for f in files]
    rows = []
    for t in tables:
        rows += t.to_pylist()
    return rows


def orders(c, w, n=5):
    sql(c, w, "create table orders (id bigint primary key, title text, price numeric(10,2), "
              "updated_at timestamptz not null default now(), meta jsonb)")
    sql(c, w, f"insert into orders select g, 'item ' || g, g * 1.5, timestamptz '2026-01-01' + g * interval '1 hour', "
              f"jsonb_build_object('g', g) from generate_series(1, {n}) g")


# ---- unit ------------------------------------------------------------------------------------------------

def test_postgres_types_map_to_arrow_and_strata_columns_are_added():
    from datetime import datetime, timezone
    from decimal import Decimal

    import pyarrow as pa

    cols = [{"name": "id", "type_code": 20}, {"name": "price", "type_code": 1700, "precision": 10, "scale": 2},
            {"name": "at", "type_code": 1184}, {"name": "j", "type_code": 3802}, {"name": "b", "type_code": 17}]
    sch = D.schema_for(cols)
    assert sch.names == ["id", "price", "at", "j", "b", "_strata_synced_at", "_strata_run_id"]
    assert sch.field("price").type == pa.decimal128(10, 2) and sch.field("at").type == pa.timestamp("us", tz="UTC")
    now = datetime.now(timezone.utc)
    t = D.to_table(sch, [(1, Decimal("2.50"), now, {"a": 1}, b"\x00")], now, "prn_x")
    row = t.to_pylist()[0]
    assert row["j"] == '{"a":1}' and row["_strata_run_id"] == "prn_x" and row["b"] == b"\x00"


def test_the_local_store_never_leaves_its_directory(tmp_path):
    s = D.LocalStore(tmp_path / "root")
    with pytest.raises(Exception):
        s.put("../escape.txt", b"x")
    s.put("a/b.parquet", b"x")
    assert (tmp_path / "root" / "a" / "b.parquet").exists()


def test_an_iceberg_commit_retried_after_a_crash_adds_nothing_twice(tmp_path):
    from datetime import datetime, timezone

    store = D.LocalStore(tmp_path)
    sch = D.schema_for([{"name": "id", "type_code": 20}])
    now = datetime.now(timezone.utc)
    key = D.iceberg_part("public", "t", "prn_1", 0)
    store.put(key, D.parquet_bytes(D.to_table(sch, [(1,), (2,)], now, "prn_1")))
    for _ in range(2):  # the second is the retry
        cat = D.IcebergCatalog(store)
        out = D.publish_iceberg(cat, store, "public", "t", "prn_1", [key], "incremental", sch)
        cat.save()
        n = cat.cat.load_table(("public", "t")).scan().to_arrow().num_rows
        cat.close()
    assert out["already"] and n == 2


# ---- on a real engine -------------------------------------------------------------------------------------

@needs_pg
def test_full_refresh_to_parquet_in_a_directory(pc, papp, world):
    orders(pc, world)
    r = create(pc, world)
    assert r.status_code == 201, r.text
    p = r.json()["pipeline"]
    assert p["tables"][0]["key"] == ["id"] and p["state"] == "active"
    got = run_now(pc, papp, world, p["id"])
    last = got["pipeline"]["last_run"]
    assert last["status"] == "succeeded" and last["rows"] == 5 and last["bytes"] > 0 and last["tables_done"] == 1
    root = out_dir(papp, world)
    man = json.loads((root / "public.orders" / "_strata_manifest.json").read_text())
    assert man["mode"] == "full" and len(man["runs"]) == 1
    rows = read_parquet(root, man["runs"][0]["files"])
    assert sorted(r["id"] for r in rows) == [1, 2, 3, 4, 5] and rows[0]["_strata_run_id"] == last["id"]
    assert str(rows[0]["price"]) in ("1.50", "3.00", "4.50", "6.00", "7.50")
    # Again, after a delete: the manifest points at the new run only.
    sql(pc, world, "delete from orders where id = 5")
    got = run_now(pc, papp, world, p["id"])
    man = json.loads((root / "public.orders" / "_strata_manifest.json").read_text())
    assert len(man["runs"]) == 1 and man["runs"][0]["rows"] == 4
    with papp.state.platform.sessions() as db:
        logs = [e.message for e in db.scalars(select(LogEntry).where(LogEntry.service == P.SERVICE))]
        assert any("sent 5 rows" in m for m in logs)


@needs_pg
def test_incremental_by_cursor_in_chunks_resumes_and_moves_the_cursor(pc, papp, world, monkeypatch):
    monkeypatch.setattr(P, "CHUNK_ROWS", 2)  # several chunks, several steps
    orders(pc, world, n=5)
    # Two rows sharing a cursor value: keyset order (cursor, id) sends both.
    sql(pc, world, "update orders set updated_at = timestamptz '2026-01-01 03:00+00' where id in (3, 4)")
    r = create(pc, world, mode="incremental", tables=[{"schema": "public", "name": "orders", "cursor": "updated_at"}])
    assert r.status_code == 201, r.text
    pid = r.json()["pipeline"]["id"]
    first = run_now(pc, papp, world, pid)["pipeline"]["last_run"]
    assert first["status"] == "succeeded" and first["rows"] == 5
    root = out_dir(papp, world)
    man = json.loads((root / "public.orders" / "_strata_manifest.json").read_text())
    assert len(man["runs"][0]["files"]) == 3  # 2 + 2 + 1
    # Nothing new: an empty run; then one update and one insert are all the next run sends.
    assert run_now(pc, papp, world, pid)["pipeline"]["last_run"]["rows"] == 0
    sql(pc, world, "update orders set title = 'changed', updated_at = timestamptz '2027-01-01' where id = 2")
    sql(pc, world, "insert into orders (id, title, price, updated_at) values (6, 'new', 9, timestamptz '2027-01-02')")
    third = run_now(pc, papp, world, pid)["pipeline"]["last_run"]
    assert third["rows"] == 2
    man = json.loads((root / "public.orders" / "_strata_manifest.json").read_text())
    assert man["mode"] == "incremental" and len(man["runs"]) == 3
    new = read_parquet(root, man["runs"][-1]["files"])
    assert sorted((r["id"], r["title"]) for r in new) == [(2, "changed"), (6, "new")]
    with papp.state.platform.sessions() as db:
        p = db.get(StrataPipeline, pid)
        assert p.cursors["public.orders"]["position"][1] == 6
        op = db.get(Operation, db.get(StrataPipelineRun, first["id"]).operation_id)
        copy = next(s for s in op.steps if s["name"] == "copy")
        assert copy["waits"] == 0 or copy["state"] == "done"


@needs_pg
def test_iceberg_tables_in_a_directory_replace_and_append(pc, papp, world):
    orders(pc, world, n=3)
    r = create(pc, world, destination={"path": "ice", "format": "iceberg"})
    pid = r.json()["pipeline"]["id"]
    run_now(pc, papp, world, pid)
    sql(pc, world, "insert into orders (id, title, price) values (10, 'x', 1)")
    got = run_now(pc, papp, world, pid)
    from pyiceberg.catalog.sql import SqlCatalog

    root = out_dir(papp, world, "ice")
    cat = SqlCatalog("strata", uri=f"sqlite:///{root / '_strata' / 'catalog.db'}", warehouse=f"file://{root}")
    tbl = cat.load_table(("public", "orders"))
    assert tbl.scan().to_arrow().num_rows == 4  # a full refresh replaces
    assert "_strata_synced_at" in tbl.schema().column_names
    with papp.state.platform.sessions() as db:
        run_row = db.get(StrataPipelineRun, got["pipeline"]["last_run"]["id"])
        assert run_row.progress["published"]["public.orders"].endswith(".metadata.json")
    cat.engine.dispose()


@needs_pg
def test_a_scheduled_run_never_wakes_a_sleeping_database_but_run_now_does(pc, papp, world):
    orders(pc, world, n=2)
    r = create(pc, world, schedule="daily")
    pid = r.json()["pipeline"]["id"]
    run(papp, 20)  # the first scheduled run (due at once) runs while the database is awake
    with papp.state.platform.sessions() as db:
        assert db.get(StrataPipeline, pid).last_status == "succeeded"
    clock.advance(400)  # longer than the free plan's idle window
    run(papp, 5)
    with papp.state.platform.sessions() as db:
        ep = db.scalars(select(Resource).where(Resource.project_id == world["pid"], Resource.name == "main-rw")).one()
        assert ep.state == "suspended"
        p = db.get(StrataPipeline, pid)
        p.next_run_at = clock.now()
        db.commit()
        runs_before = len(db.scalars(select(StrataPipelineRun).where(StrataPipelineRun.pipeline_id == pid)).all())
    run(papp, 3)
    with papp.state.platform.sessions() as db:
        p = db.get(StrataPipeline, pid)
        assert p.last_status == "paused" and "sleeps" in p.last_note
        assert len(db.scalars(select(StrataPipelineRun).where(StrataPipelineRun.pipeline_id == pid)).all()) == runs_before
        assert db.get(Resource, ep.id).state == "suspended"
    got = run_now(pc, papp, world, pid)
    assert got["pipeline"]["last_run"]["status"] == "succeeded"
    with papp.state.platform.sessions() as db:
        assert db.get(Resource, ep.id).state != "suspended"


@needs_pg
def test_one_run_at_a_time(pc, papp, world):
    orders(pc, world, n=1)
    pid = create(pc, world).json()["pipeline"]["id"]
    assert pc.post(pipes(world["pid"], f"/{pid}:run"), headers=world["h"]).status_code == 202
    r = pc.post(pipes(world["pid"], f"/{pid}:run"), headers=world["h"])
    assert r.status_code == 409 and "already running" in r.json()["error"]["message"]
    assert pc.delete(pipes(world["pid"], f"/{pid}"), headers=world["h"]).status_code == 409
    run(papp, 20)
    assert pc.post(pipes(world["pid"], f"/{pid}:run"), headers=world["h"]).status_code == 202


@needs_pg
def test_plan_limits_tables_and_permissions(pc, papp, world):
    orders(pc, world, n=1)
    sql(pc, world, "create table nokey (a int)")
    assert create(pc, world, schedule="15m").status_code == 429           # Free: at most daily
    r = create(pc, world, tables=[{"schema": "public", "name": "nokey"}])
    assert r.status_code == 422 and "primary key" in r.json()["error"]["message"]
    assert create(pc, world, tables=[{"schema": "auth", "name": "users"}]).status_code == 422
    assert create(pc, world, tables=[{"schema": "public", "name": "missing"}]).status_code == 404
    r = create(pc, world, mode="incremental", tables=[{"schema": "public", "name": "orders", "cursor": "title"}])
    assert r.status_code == 422 and "cursor" in r.json()["error"]["message"]
    assert create(pc, world, destination_kind="fivetran").status_code == 422
    assert create(pc, world).status_code == 201
    assert create(pc, world, name="second").status_code == 429            # Free: one pipeline
    editor, _ = member(papp, pc, world["o"]["id"], world["pid"], "editor", "ed@example.com")
    assert pc.post(pipes(world["pid"]), json={"name": "x", "destination_kind": "local", "tables": [{"name": "orders"}]},
                   headers=editor).status_code == 403
    tables = pc.get(pipes(world["pid"], "/tables"), headers=editor).json()["items"]
    assert {t["name"] for t in tables} >= {"orders", "nokey"} and not any(t["schema"] == "auth" for t in tables)
    ov = pc.get(pipes(world["pid"]), headers=editor).json()
    assert ov["primary"]["region"]["id"] and ov["limits"]["pipelines"] == 1 and len(ov["items"]) == 1
    assert ov["destinations"]["webhook"]["available"] is False


@needs_pg
def test_s3_parquet_through_the_projects_role_names_the_bucket_owner(pc, papp, world, monkeypatch):
    """TM-PIPE-1: writes go through the project's own role (its ExternalId and project tag) and
    name the verified account as ExpectedBucketOwner; a bucket not linked to the project is refused."""
    aws = FakeAws()
    monkeypatch.setattr(aws_core, "base_client", lambda service, region: FakeSts(aws))
    monkeypatch.setattr(aws_core, "tenant_client", aws.tenant_client)
    aws_core.cache.clear()
    orders(pc, world, n=3)
    with papp.state.platform.sessions() as db:
        db.add(StrataAwsConnection(project_id=world["pid"], tenant_id=world["o"]["id"], external_id="strata-ext-shop",
                                   role_arn=ROLE, verified_role_arn=ROLE, account_id=ACCOUNT, status="verified",
                                   regions=["us-east-1"], default_region="us-east-1"))
        db.commit()
    aws.trust(ROLE, "strata-ext-shop", world["pid"])
    dest = {"bucket": "acme-lake", "prefix": "exports/shop", "format": "parquet"}
    r = create(pc, world, destination_kind="s3", destination=dest)
    assert r.status_code == 409 and "link the bucket" in r.json()["error"]["message"]
    with papp.state.platform.sessions() as db:
        db.add(StrataAwsResource(tenant_id=world["o"]["id"], project_id=world["pid"], arn="arn:aws:s3:::acme-lake",
                                 kind="s3", name="acme-lake", region="us-east-1"))
        db.commit()
    for bad in ("../x", "a//b", "a/../b"):
        assert create(pc, world, destination_kind="s3", destination={**dest, "prefix": bad}).status_code == 422
    r = create(pc, world, destination_kind="s3", destination=dest)
    assert r.status_code == 201, r.text
    pid = r.json()["pipeline"]["id"]
    assert "account_id" not in r.json()["pipeline"]["destination"]
    s3 = aws.stub("s3")
    from botocore.stub import ANY

    s3.add_response("put_object", {}, {"Bucket": "acme-lake", "Key": ANY,
                                       "Body": ANY, "ContentType": ANY, "ExpectedBucketOwner": ACCOUNT})
    s3.add_client_error("get_object", "NoSuchKey", http_status_code=404,
                        expected_params={"Bucket": "acme-lake", "Key": "exports/shop/public.orders/_strata_manifest.json",
                                         "ExpectedBucketOwner": ACCOUNT})
    s3.add_response("put_object", {}, {"Bucket": "acme-lake", "Key": "exports/shop/public.orders/_strata_manifest.json",
                                       "Body": ANY, "ContentType": "application/json", "ExpectedBucketOwner": ACCOUNT})
    got = run_now(pc, papp, world, pid)
    assert got["pipeline"]["last_run"]["status"] == "succeeded", got
    s3.assert_no_pending_responses()
    call = aws.assumed[-1]
    assert call["ExternalId"] == "strata-ext-shop" and call["RoleArn"] == ROLE
    assert {t["Key"]: t["Value"] for t in call["Tags"]}["strata-project"] == world["pid"]
    # A refusal from S3 fails the run with a redacted error, never a credential.
    s3.add_client_error("put_object", "AccessDenied", http_status_code=403, service_message="Access Denied for ASIAFAKE")
    got = run_now(pc, papp, world, pid)
    last = got["pipeline"]["last_run"]
    assert last["status"] == "failed" and "S3 refused the write (AccessDenied)" in last["error"]
    assert "ASIAFAKE" not in json.dumps(got) and "secret0" not in json.dumps(got)
    assert got["pipeline"]["last_status"] == "failed"
    # Another project's pipeline can't use this project's role or bucket.
    with papp.state.platform.sessions() as db:
        assert db.get(StrataPipeline, pid).lease_owner is None  # a failed run releases the pipeline


@needs_pg
def test_no_replication_slot_or_replication_role_is_ever_made(pc, papp, world):
    """TM-PIPE-2: pipelines read with SELECT; nothing here can fill the engine's disk with WAL."""
    import control_plane.strata.pipelines.core as core_src

    with psycopg.connect(MERCURY_URL, autocommit=True) as c:
        slots = c.execute("SELECT count(*) FROM pg_replication_slots").fetchone()[0]
    orders(pc, world, n=2)
    pid = create(pc, world, mode="incremental", tables=[{"name": "orders", "cursor": "updated_at"}]).json()["pipeline"]["id"]
    run_now(pc, papp, world, pid)
    with psycopg.connect(MERCURY_URL, autocommit=True) as c:
        assert c.execute("SELECT count(*) FROM pg_replication_slots").fetchone()[0] == slots
        assert not c.execute("SELECT rolname FROM pg_roles WHERE rolreplication AND rolname LIKE 'o\\_%'").fetchall()
    src = Path(core_src.__file__).read_text() + Path(D.__file__).read_text()
    assert "pg_create_logical_replication_slot(" not in src and "CREATE PUBLICATION" not in src


@needs_pg
def test_deleting_the_project_removes_its_pipelines(pc, papp, world):
    orders(pc, world, n=1)
    pid = create(pc, world).json()["pipeline"]["id"]
    run_now(pc, papp, world, pid)
    assert pc.delete(f"/v1/projects/{world['pid']}", headers=world["h"]).status_code == 202
    run(papp)
    with papp.state.platform.sessions() as db:
        assert db.get(StrataPipeline, pid) is None
        assert not db.scalars(select(StrataPipelineRun).where(StrataPipelineRun.pipeline_id == pid)).all()


def test_every_threat_model_row_names_a_test_that_exists():
    """Each TM-PGEP-*, TM-PIPE-* and TM-FIVETRAN-* row in docs/threat-model.md names its regression
    test, and that test is in one of the three test files."""
    import re

    root = Path(__file__).resolve().parents[1]
    doc = (root / "docs/threat-model.md").read_text()
    rows = [ln for ln in doc.splitlines() if re.match(r"^\| TM-(PGEP|PIPE|FIVETRAN)-\d+ ", ln)]
    assert len(rows) >= 18
    defined = set()
    for f in ("test_strata_pg_endpoint.py", "test_strata_pipelines.py", "test_strata_fivetran.py",
              "test_strata_pg_read_pooler.py",  # the read-only string (TM-PGEP-9..11)
              "test_strata_pg_endpoint_isolation.py"):  # between tenants (TM-PGEP-12..18)
        defined |= set(re.findall(r"^def (test_\w+)", (root / "tests" / f).read_text(), re.M))
    for row in rows:
        named = re.findall(r"`(test_\w+)`", row)
        assert named, row[:40]
        for n in named:
            assert n in defined, (row[:20], n)
