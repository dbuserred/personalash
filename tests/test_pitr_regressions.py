"""Regressions in branches, backups and point-in-time restore (DAT-01, DAT-02). The *_pg tests need
CP_TEST_MERCURY_URL (a real Postgres); the others run on either backend."""
import time
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from control_plane import clock


def _real(platform):
    if not platform.registry.get("mercury").real:
        pytest.skip("needs Postgres")


def _uri(client, corp, pid, ep):
    return client.post(f"/v1/projects/{pid}/resources/{ep}/credentials:reveal", headers=corp.h).json()["connection_uri"]


def _sql(uri, *stmts):
    import psycopg

    with psycopg.connect(uri, autocommit=True) as c:
        out = None
        for s in stmts:
            cur = c.execute(s)
            out = cur.fetchall() if cur.description else None
        return out


def _simple(uri, text):
    """One simple-query message (as psql -c, migration tools and DO-block runners send)."""
    import psycopg

    with psycopg.connect(uri, autocommit=True) as c:
        c.cursor().execute(text.encode(), prepare=False)


def _admin(platform, branch_id, query, params=None, fetch=False):
    """As the platform (superuser), in the branch's own database."""
    from control_plane.adapters.mercury import db_name

    return platform.registry.get("mercury").backend._run(query, params, dbname=db_name(branch_id), fetch=fetch)


def _endpoint(client, corp, pid, branch_id, name, run):
    r = client.post(f"/v1/projects/{pid}/resources", headers=corp.h, json={
        "service": "mercury", "kind": "endpoint", "name": name, "parent_id": branch_id, "spec": {"max_cu": 1}})
    assert r.status_code == 202, r.text
    run()
    return r.json()["resource"]["id"]


def _restore(client, corp, pid, branch_id, at, name, run):
    r = client.post(f"/v1/projects/{pid}/resources/{branch_id}:restore-to-point", headers=corp.headers(
        key=uuid.uuid4().hex), json={"at": at.isoformat(), "name": name})
    assert r.status_code == 202, r.text
    run()
    op = corp.op(r.json()["operation"]["id"])
    assert op["state"] == "succeeded", (op.get("error"), op.get("steps"))
    return r.json()["resource"]["id"]


def _tick():
    time.sleep(0.4)
    t = clock.now()
    time.sleep(0.4)
    return t


def _setup(client, paid_tenant, run):
    corp = paid_tenant()
    pid, _ = corp.create_project(run=run)
    br = corp.one(pid, "branch", "main")
    ep = corp.one(pid, "endpoint")["id"]
    return corp, pid, br, ep, (_uri(client, corp, pid, ep) if platform_real(client) else None)


def _restored_rows(client, corp, pid, br, at, name, run, *queries):
    b = _restore(client, corp, pid, br["id"], at, name, run)
    e = _endpoint(client, corp, pid, b, f"{name}-ep", run)
    u = _uri(client, corp, pid, e)
    out = [_sql(u, q) for q in queries]
    return out[0] if len(out) == 1 else out


# ---- schema changes and the row changes around them ---------------------------------------------------------

def test_pg_same_ddl_statement_in_two_transactions_is_replayed_once(client, paid_tenant, run, platform):
    """A scratch table created, dropped and created again with the identical statement: both CREATEs
    are replayed (the name is historical: only one was)."""
    _real(platform)
    corp, pid, br, ep, uri = _setup(client, paid_tenant, run)
    _sql(uri, "CREATE TABLE scratch (x int)")
    _sql(uri, "INSERT INTO scratch VALUES (1)")
    _sql(uri, "DROP TABLE scratch")
    _sql(uri, "CREATE TABLE scratch (x int)")
    _sql(uri, "INSERT INTO scratch VALUES (2)")
    at = _tick()
    assert _sql(uri, "SELECT x FROM scratch") == [(2,)]
    # The restore itself failed: the second CREATE was skipped, so the INSERT after DROP hit no table.
    rows = _restored_rows(client, corp, pid, br, at, "same-ddl", run, "SELECT x FROM scratch")
    assert rows == [(2,)]


def test_pg_same_ddl_statement_twice_in_one_transaction(client, paid_tenant, run, platform):
    """The same, as separate statements of one transaction."""
    import psycopg

    _real(platform)
    corp, pid, br, ep, uri = _setup(client, paid_tenant, run)
    with psycopg.connect(uri) as c:
        for s in ("CREATE TABLE scratch (x int)", "INSERT INTO scratch VALUES (1)", "DROP TABLE scratch",
                  "CREATE TABLE scratch (x int)", "INSERT INTO scratch VALUES (2)"):
            c.execute(s)
    at = _tick()
    assert _restored_rows(client, corp, pid, br, at, "same-ddl-tx", run, "SELECT x FROM scratch") == [(2,)]


def test_pg_multi_statement_ddl_and_dml_not_duplicated(client, paid_tenant, run, platform):
    """One simple-query string holding DDL and DML (as migration tools send): its rows are applied once."""
    _real(platform)
    corp, pid, br, ep, uri = _setup(client, paid_tenant, run)
    _simple(uri, "CREATE TABLE m (x int); INSERT INTO m VALUES (1)")
    at = _tick()
    assert _sql(uri, "SELECT count(*) FROM m") == [(1,)]
    rows = _restored_rows(client, corp, pid, br, at, "multi", run, "SELECT count(*) FROM m")
    assert rows == [(1,)]


def test_pg_dml_before_ddl_in_one_string_not_duplicated(client, paid_tenant, run, platform):
    """Row changes made earlier in the same string as a schema change are not applied twice either."""
    _real(platform)
    corp, pid, br, ep, uri = _setup(client, paid_tenant, run)
    _sql(uri, "CREATE TABLE a (x int)")
    _simple(uri, "INSERT INTO a VALUES (1); CREATE TABLE b (y int); INSERT INTO b VALUES (2); UPDATE a SET x = 3")
    at = _tick()
    rows = _restored_rows(client, corp, pid, br, at, "before-ddl", run, "SELECT x FROM a", "SELECT y FROM b")
    assert rows == [[(3,)], [(2,)]]


def test_pg_migration_do_block_with_ddl_and_dml(client, paid_tenant, run, platform):
    """A migration run as one DO block (tools.do_block, the GitHub sync): schema and data changes."""
    _real(platform)
    corp, pid, br, ep, uri = _setup(client, paid_tenant, run)
    _sql(uri, "CREATE TABLE items (id int PRIMARY KEY, name text)", "INSERT INTO items VALUES (1, 'a'), (2, 'b')")
    _sql(uri, """DO $m$ BEGIN
        ALTER TABLE items ADD COLUMN price int;
        UPDATE items SET price = id * 10;
        CREATE TABLE tags (item int, tag text);
        INSERT INTO tags SELECT id, 'new' FROM items;
        DELETE FROM items WHERE id = 2;
    END $m$""")
    _sql(uri, "INSERT INTO items VALUES (3, 'c', 30)")  # a later statement, journaled on its own
    at = _tick()
    rows = _restored_rows(client, corp, pid, br, at, "do-block", run, "SELECT id, name, price FROM items ORDER BY id",
                          "SELECT item, tag FROM tags ORDER BY item")
    assert rows == [[(1, "a", 10), (3, "c", 30)], [(1, "new"), (2, "new")]]


def test_pg_schema_change_statement_replays_its_cascades_and_triggers(client, paid_tenant, run, platform):
    """Re-running a statement that changed the schema makes everything it made the first time: rows
    from foreign-key cascades and from the customer's own triggers too (and only once)."""
    _real(platform)
    corp, pid, br, ep, uri = _setup(client, paid_tenant, run)
    _sql(uri, "CREATE TABLE par (id int PRIMARY KEY)",
         "CREATE TABLE chi (id int, pid int REFERENCES par ON DELETE CASCADE)",
         "CREATE TABLE audit (what text)",
         "CREATE FUNCTION log_par() RETURNS trigger LANGUAGE plpgsql AS "
         "$f$ BEGIN INSERT INTO audit VALUES ('par ' || NEW.id); RETURN NEW; END $f$",
         "CREATE TRIGGER log_par AFTER INSERT ON par FOR EACH ROW EXECUTE FUNCTION log_par()",
         "INSERT INTO par VALUES (1), (2)", "INSERT INTO chi VALUES (10, 1), (20, 2)")
    _simple(uri, "CREATE TABLE notes (n text); DELETE FROM par WHERE id = 1; INSERT INTO par VALUES (3)")
    at = _tick()
    assert _sql(uri, "SELECT id FROM chi ORDER BY id") == [(20,)]
    rows = _restored_rows(client, corp, pid, br, at, "cascade", run, "SELECT id FROM chi ORDER BY id",
                          "SELECT id FROM par ORDER BY id", "SELECT what FROM audit ORDER BY what")
    assert rows == [[(20,)], [(2,), (3,)], [("par 1",), ("par 2",), ("par 3",)]]


def test_pg_ddl_then_separate_insert_in_one_transaction(client, paid_tenant, run, platform):
    """DDL and then a separate INSERT statement in the same transaction: the INSERT is replayed."""
    import psycopg

    _real(platform)
    corp, pid, br, ep, uri = _setup(client, paid_tenant, run)
    with psycopg.connect(uri) as c:
        c.execute("CREATE TABLE t1 (x int)")
        c.execute("INSERT INTO t1 VALUES (1), (2)")
        c.execute("ALTER TABLE t1 ADD COLUMN y int DEFAULT 7")
        c.execute("INSERT INTO t1 VALUES (3, 8)")
    at = _tick()
    rows = _restored_rows(client, corp, pid, br, at, "ddl-tx", run, "SELECT x, y FROM t1 ORDER BY x")
    assert rows == [(1, 7), (2, 7), (3, 8)]


def test_pg_dml_only_statements_replay(client, paid_tenant, run, platform):
    """Plain row changes, several statements in one string and one transaction. (The column is
    named like the replay's row alias, which once made every UPDATE and DELETE of it a no-op.)"""
    _real(platform)
    corp, pid, br, ep, uri = _setup(client, paid_tenant, run)
    _sql(uri, "CREATE TABLE d (x int)")
    r = client.post(f"/v1/projects/{pid}/backups", json={"resource_id": br["id"]}, headers=corp.h)
    assert r.status_code == 202, r.text
    run()
    _simple(uri, "INSERT INTO d VALUES (1); INSERT INTO d VALUES (2); DELETE FROM d WHERE x = 1")
    _sql(uri, "INSERT INTO d VALUES (5)")
    at = _tick()
    assert _restored_rows(client, corp, pid, br, at, "dml", run, "SELECT x FROM d ORDER BY x") == [(2,), (5,)]


# ---- column kinds ------------------------------------------------------------------------------------------

def test_pg_generated_column_replays(client, paid_tenant, run, platform):
    _real(platform)
    corp, pid, br, ep, uri = _setup(client, paid_tenant, run)
    _sql(uri, "CREATE TABLE g (id int primary key, a int, b int GENERATED ALWAYS AS (a * 2) STORED)")
    _sql(uri, "INSERT INTO g (id, a) VALUES (1, 5)")
    at = _tick()
    rows = _restored_rows(client, corp, pid, br, at, "gen", run, "SELECT id, a, b FROM g")
    assert rows == [(1, 5, 10)]


def test_pg_identity_always_and_generated_columns_replay(client, paid_tenant, run, platform):
    _real(platform)
    corp, pid, br, ep, uri = _setup(client, paid_tenant, run)
    _sql(uri, "CREATE TABLE ig (id int GENERATED ALWAYS AS IDENTITY PRIMARY KEY, a int, "
              "b int GENERATED ALWAYS AS (a + 1) STORED)")
    r = client.post(f"/v1/projects/{pid}/backups", json={"resource_id": br["id"]}, headers=corp.h)
    assert r.status_code == 202, r.text
    run()
    _sql(uri, "INSERT INTO ig (a) VALUES (1), (2), (3)", "UPDATE ig SET a = 20 WHERE id = 2", "DELETE FROM ig WHERE id = 3")
    at = _tick()
    rows = _restored_rows(client, corp, pid, br, at, "ident", run, "SELECT id, a, b FROM ig ORDER BY id",
                          "INSERT INTO ig (a) VALUES (0) RETURNING id")
    assert rows == [[(1, 1, 2), (2, 20, 21)], [(4,)]]


def test_pg_types_pk_update_truncate(client, paid_tenant, run, platform):
    """PK updates, NULLs, json, bytea, truncate."""
    _real(platform)
    corp, pid, br, ep, uri = _setup(client, paid_tenant, run)
    _sql(uri, "CREATE TABLE t (id int primary key, j jsonb, js json, b bytea, n text, f float8, ts timestamptz)",
         "CREATE TABLE z (x int)")
    _sql(uri, "INSERT INTO t VALUES (1, '{\"a\": [1, null]}', '{\"k\": 1}', '\\x00ff', NULL, 0.1, now())",
         "INSERT INTO z VALUES (1), (2)")
    _sql(uri, "UPDATE t SET id = 2 WHERE id = 1")
    _sql(uri, "UPDATE t SET n = 'x' WHERE id = 2")
    _sql(uri, "TRUNCATE z")
    _sql(uri, "INSERT INTO z VALUES (3)")
    at = _tick()
    want_t = _sql(uri, "SELECT id, j, js::text, b, n, f, ts FROM t")
    rows = _restored_rows(client, corp, pid, br, at, "types", run, "SELECT id, j, js::text, b, n, f, ts FROM t")
    assert rows == want_t
    e = corp.one(pid, "endpoint", "types-ep")
    assert _sql(_uri(client, corp, pid, e["id"]), "SELECT x FROM z") == [(3,)]


# ---- sequences ---------------------------------------------------------------------------------------------

def test_pg_standalone_sequence_continues(client, paid_tenant, run, platform):
    """Sequences are in the coverage list; a sequence used with nextval() after the base backup."""
    _real(platform)
    corp, pid, br, ep, uri = _setup(client, paid_tenant, run)
    _sql(uri, "CREATE SEQUENCE invoice_no", "CREATE TABLE inv (no bigint primary key)")
    client.post(f"/v1/projects/{pid}/backups", json={"resource_id": br["id"]}, headers=corp.h)
    run()
    for _ in range(3):
        _sql(uri, "INSERT INTO inv VALUES (nextval('invoice_no'))")
    _sql(uri, "DELETE FROM inv WHERE no = 3")
    at = _tick()
    rows = _restored_rows(client, corp, pid, br, at, "seq", run, "SELECT nextval('invoice_no')")
    assert rows == [(4,)]  # the source would hand out 4 next


def test_pg_serial_after_delete_does_not_reuse_ids(client, paid_tenant, run, platform):
    _real(platform)
    corp, pid, br, ep, uri = _setup(client, paid_tenant, run)
    _sql(uri, "CREATE TABLE s (id serial primary key, v text)")
    _sql(uri, "INSERT INTO s (v) VALUES ('a'), ('b'), ('c')")
    _sql(uri, "DELETE FROM s WHERE id = 3")
    at = _tick()
    rows = _restored_rows(client, corp, pid, br, at, "serial", run, "SELECT nextval('s_id_seq')")
    assert rows == [(4,)]


def test_pg_sequence_in_base_is_not_set_back(client, paid_tenant, run, platform):
    """Rows deleted before the base backup: the base's sequence position stands, not max(id)."""
    _real(platform)
    corp, pid, br, ep, uri = _setup(client, paid_tenant, run)
    _sql(uri, "CREATE TABLE s (id serial primary key, v text)", "INSERT INTO s (v) VALUES ('a'), ('b'), ('c')",
         "DELETE FROM s WHERE id > 1")
    client.post(f"/v1/projects/{pid}/backups", json={"resource_id": br["id"]}, headers=corp.h)
    run()
    _sql(uri, "UPDATE s SET v = 'z'")
    at = _tick()
    assert _restored_rows(client, corp, pid, br, at, "seq-base", run, "SELECT nextval('s_id_seq')") == [(4,)]


# ---- which base, which window ------------------------------------------------------------------------------

def _overwrite_restore(client, corp, pid, backup_id, run):
    r = client.post(f"/v1/projects/{pid}/backups/{backup_id}:restore", headers=corp.h,
                    json={"target": "overwrite", "confirm": True})
    assert r.status_code == 202, r.text
    run()
    assert corp.op(r.json()["operation"]["id"])["state"] == "succeeded"


def test_sim_pitr_after_overwrite_restore_uses_stale_base(client, paid_tenant, run, platform):
    """Restore-to-point to a moment before an overwrite restore: the old base would be chosen, but the
    journal it needs was wiped by the overwrite, so later changes would be silently missing. The
    branch's history starts again at the overwrite: earlier moments are refused, later ones work."""
    from tests.test_pitr import Db

    corp, pid, br, ep, uri = _setup(client, paid_tenant, run)
    db = Db(client, corp, platform, pid)
    db.setup(ep)
    db.put(ep, "a", "1")
    r = client.post(f"/v1/projects/{pid}/backups", json={"resource_id": br["id"]}, headers=corp.h)
    run()
    bk = r.json()["backup"]["id"]
    db.put(ep, "b", "2")
    t1 = _tick()
    _overwrite_restore(client, corp, pid, bk, run)  # back to {a}
    since = corp.one(pid, "branch", "main")["observed"]["pitr_since"]
    assert since
    _tick()
    r = client.post(f"/v1/projects/{pid}/resources/{br['id']}:restore-to-point",
                    headers=corp.headers(key=uuid.uuid4().hex), json={"at": t1.isoformat(), "name": "before"})
    assert r.status_code == 422, r.text
    assert "history starts" in r.json()["error"]["message"]
    assert r.json()["error"]["details"]["journaling_since"] == since
    win = client.get(f"/v1/projects/{pid}/resources/{br['id']}/recovery-window", headers=corp.h).json()
    assert win["earliest"] is None or datetime.fromisoformat(win["earliest"]) >= datetime.fromisoformat(since)
    # A moment after the overwrite, once a new base exists, restores what the branch held then.
    client.post(f"/v1/projects/{pid}/backups", json={"resource_id": br["id"]}, headers=corp.h)
    run()
    db.put(ep, "c", "3")
    t2 = _tick()
    win = client.get(f"/v1/projects/{pid}/resources/{br['id']}/recovery-window", headers=corp.h).json()
    assert datetime.fromisoformat(win["earliest"]) >= datetime.fromisoformat(since)
    target = _restore(client, corp, pid, br["id"], t2, "after", run)
    e = _endpoint(client, corp, pid, target, "e1", run)
    assert db.rows(e) == {"a": "1", "c": "3"}


def test_pitr_has_no_restore_point_while_journaling_restarts(client, paid_tenant, run, platform):
    """Between an in-place restore and journaling starting again (pitr_since cleared), no earlier
    base counts: there is no restore point yet."""
    from control_plane.models import Resource

    corp, pid, br, ep, uri = _setup(client, paid_tenant, run)
    client.post(f"/v1/projects/{pid}/backups", json={"resource_id": br["id"]}, headers=corp.h)
    run()
    _tick()
    with platform.sessions() as s:
        row = s.get(Resource, br["id"])
        row.observed = {**row.observed, "pitr_since": None}
        s.commit()
    r = client.post(f"/v1/projects/{pid}/resources/{br['id']}:restore-to-point",
                    headers=corp.headers(key=uuid.uuid4().hex), json={"at": clock.now().isoformat(), "name": "x"})
    assert r.status_code == 412, r.text


def platform_real(client):
    return client.app.state.platform.registry.get("mercury").real


def test_base_backup_choice_compares_times_not_strings(client, paid_tenant, run, platform):
    """Two bases whose pitr_point.at carry different UTC offsets (a DST change on a server whose
    TimeZone isn't UTC): the newest before `at` must be chosen, by time."""
    from control_plane.models import Backup, Resource

    corp = paid_tenant()
    pid, _ = corp.create_project(run=run)
    br = corp.one(pid, "branch", "main")
    now = clock.now()
    older = (now - timedelta(hours=2)).astimezone(timezone(timedelta(hours=2)))   # e.g. CEST
    newer = (now - timedelta(hours=1)).astimezone(timezone(timedelta(hours=1)))   # e.g. CET, an hour later
    at = now - timedelta(minutes=30)  # before the base taken when the branch was created
    ids = {}
    with platform.sessions() as s:
        row = s.get(Resource, br["id"])  # the branch has journaled since before both bases
        row.observed = {**row.observed, "pitr_since": (now - timedelta(hours=3)).isoformat()}
        for label, t in (("older", older), ("newer", newer)):
            b = Backup(tenant_id=corp.tenant_id, workspace_id=corp.one(pid, "database")["workspace_id"]
                       if "workspace_id" in corp.one(pid, "database") else "", project_id=pid,
                       resource_id=br["id"], service="mercury", kind="manual", region="r", state="ready",
                       artifact={"path": "/nonexistent", "pitr_point": {"journaling": True, "seq": 0,
                                                                         "at": t.isoformat()}})
            s.add(b)
            s.flush()
            ids[label] = b.id
        s.commit()
    assert older.isoformat() > newer.isoformat()  # lexically, the older one sorts last
    r = client.post(f"/v1/projects/{pid}/resources/{br['id']}:restore-to-point",
                    headers=corp.headers(key=uuid.uuid4().hex), json={"at": at.isoformat(), "name": "dst"})
    assert r.status_code == 202, r.text
    assert r.json()["base_backup_id"] == ids["newer"]


# ---- automatic backups of idle branches (#92) ---------------------------------------------------------------

def _suspended_with_backup(client, corp, run):
    pid, _ = corp.create_project(run=run)
    br = corp.one(pid, "branch", "main")
    client.post(f"/v1/projects/{pid}:suspend", headers=corp.h)
    run()
    assert corp.one(pid, "endpoint", "main-rw")["state"] == "suspended"
    clock.advance(10)
    return pid, br


def _backup(client, corp, pid, br, run, key):
    r = client.post(f"/v1/projects/{pid}/backups", json={"resource_id": br["id"]}, headers=corp.headers(key=key))
    assert r.status_code == 202, r.text
    run()
    clock.advance(10)


def test_backup_skipped_after_writer_endpoint_deleted(client, paid_tenant, run, app, platform):
    """#92: an endpoint that wrote and was then deleted leaves only the suspended main-rw behind;
    the sweep thought the branch idle and skipped its backup though its data changed."""
    from tests.test_pitr import Db

    corp = paid_tenant()
    ctl = app.state.controller
    pid, br = _suspended_with_backup(client, corp, run)
    _backup(client, corp, pid, br, run, "m1")
    ep2 = _endpoint(client, corp, pid, br["id"], "writer", run)
    assert corp.one(pid, "endpoint", "writer")["state"] == "ready"
    db = Db(client, corp, platform, pid)
    db.setup(ep2)
    db.put(ep2, "k", "v")  # the branch's data changes
    r = client.delete(f"/v1/projects/{pid}/resources/{ep2}", headers=corp.h)
    assert r.status_code in (200, 202), r.text
    run()
    assert corp.one(pid, "endpoint", "main-rw")["state"] == "suspended"
    clock.advance(3600 + 10)
    with platform.sessions() as s:
        assert ctl._backups(s) == 1  # changed since the last backup: due
        s.commit()


def test_backup_still_skipped_when_endpoint_deleted_before_last_backup(client, paid_tenant, run, app, platform):
    """Scale to zero holds: an endpoint deleted before the last good backup changes nothing after it."""
    corp = paid_tenant()
    ctl = app.state.controller
    pid, br = _suspended_with_backup(client, corp, run)
    ep2 = _endpoint(client, corp, pid, br["id"], "writer", run)
    r = client.delete(f"/v1/projects/{pid}/resources/{ep2}", headers=corp.h)
    assert r.status_code in (200, 202), r.text
    run()
    clock.advance(10)
    _backup(client, corp, pid, br, run, "m2")
    clock.advance(3600 + 10)
    with platform.sessions() as s:
        assert ctl._backups(s) == 0
        s.commit()


# ---- partitions --------------------------------------------------------------------------------------------

def test_pg_fk_cascade(client, paid_tenant, run, platform):
    _real(platform)
    corp, pid, br, ep, uri = _setup(client, paid_tenant, run)
    _sql(uri, "CREATE TABLE p (id int, k int)",
         "CREATE TABLE par (id int primary key)", "CREATE TABLE chi (id int, pid int REFERENCES par ON DELETE CASCADE)")
    _sql(uri, "INSERT INTO p VALUES (1, 1), (2, 5)", "INSERT INTO par VALUES (1), (2)", "INSERT INTO chi VALUES (1, 1), (2, 2)")
    _sql(uri, "UPDATE p SET id = 9 WHERE id = 2", "DELETE FROM par WHERE id = 1")
    at = _tick()
    b = _restore(client, corp, pid, br["id"], at, "part", run)
    e = _endpoint(client, corp, pid, b, "part-ep", run)
    u = _uri(client, corp, pid, e)
    assert _sql(u, "SELECT id, k FROM p ORDER BY id") == [(1, 1), (9, 5)]
    assert _sql(u, "SELECT id, pid FROM chi ORDER BY id") == [(2, 2)]


_JOURNALED_P = ("SELECT c.relname FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid "
                "WHERE t.tgname = '_cp_pitr_row' AND c.relname IN ('p', 'p1') ORDER BY 1")


@pytest.mark.parametrize("paid", [True, False])
def test_pg_customer_can_create_a_partition(client, paid_tenant, dev, run, platform, paid):
    """Declarative partitioning: CREATE TABLE ... PARTITION OF on a branch database."""
    _real(platform)
    corp = paid_tenant() if paid else dev
    pid, _ = corp.create_project(run=run)
    uri = _uri(client, corp, pid, corp.one(pid, "endpoint")["id"])
    _sql(uri, "CREATE TABLE p (id int, k int) PARTITION BY RANGE (k)")
    _sql(uri, "CREATE TABLE p1 PARTITION OF p FOR VALUES FROM (0) TO (10)")
    _sql(uri, "INSERT INTO p VALUES (1, 1)")
    assert _sql(uri, "SELECT count(*) FROM p") == [(1,)]
    # The leaf partition is journaled; the partitioned parent carries no journal trigger.
    br = corp.one(pid, "branch", "main")
    assert _admin(platform, br["id"], _JOURNALED_P, fetch=True) == [("p1",)]


def test_pg_partitioned_table_restores(client, paid_tenant, run, platform):
    _real(platform)
    corp, pid, br, ep, uri = _setup(client, paid_tenant, run)
    _sql(uri, "CREATE TABLE p (id int, k int) PARTITION BY RANGE (k)",
         "CREATE TABLE p1 PARTITION OF p FOR VALUES FROM (0) TO (10)",
         "CREATE TABLE p2 PARTITION OF p FOR VALUES FROM (10) TO (20) PARTITION BY LIST (id)",
         "CREATE TABLE p2a PARTITION OF p2 DEFAULT")
    _sql(uri, "INSERT INTO p VALUES (1, 1), (2, 11), (3, 12)", "UPDATE p SET k = 5 WHERE id = 3",
         "DELETE FROM p WHERE id = 1")
    at = _tick()
    rows = _restored_rows(client, corp, pid, br, at, "parts", run, "SELECT id, k FROM p ORDER BY id")
    assert rows == [(2, 11), (3, 5)]


def test_pg_harden_moves_journal_triggers_off_partitioned_tables(client, paid_tenant, run, platform):
    """A database from before the fix: its partitioned table carries the journal triggers (so no
    partition can be created) and its journal has no statement columns. The hardening pass fixes
    both and keeps the journal."""
    _real(platform)
    corp, pid, br, ep, uri = _setup(client, paid_tenant, run)
    m = platform.registry.get("mercury")
    _sql(uri, "CREATE TABLE p (id int, k int) PARTITION BY RANGE (k)")
    _admin(platform, br["id"], "CREATE TRIGGER _cp_pitr_row AFTER INSERT OR UPDATE OR DELETE ON public.p "
                               "FOR EACH ROW EXECUTE FUNCTION _cp_pitr.capture(); "
                               "ALTER TABLE _cp_pitr.journal DROP COLUMN pid, DROP COLUMN stmt_at; "
                               "INSERT INTO _cp_pitr.journal (tbl, op, stmt) VALUES ('', 'X', 'kept'); "
                               "COMMENT ON SCHEMA _cp_pitr IS 'cp-platform-functions v2'")
    with pytest.raises(Exception, match="permission denied"):
        _sql(uri, "CREATE TABLE p1 PARTITION OF p FOR VALUES FROM (0) TO (10)")
    assert m.harden(br["id"]) is True
    assert m.harden(br["id"]) is False  # idempotent
    _sql(uri, "CREATE TABLE p1 PARTITION OF p FOR VALUES FROM (0) TO (10)", "INSERT INTO p VALUES (1, 1)")
    assert _admin(platform, br["id"], _JOURNALED_P, fetch=True) == [("p1",)]
    assert _admin(platform, br["id"], "SELECT pid, stmt_at FROM _cp_pitr.journal WHERE stmt = 'kept'",
                  fetch=True) == [(None, None)]
    assert _admin(platform, br["id"], "SELECT count(*) FROM _cp_pitr.journal WHERE tbl = 'public.p1' "
                                      "AND pid IS NOT NULL AND stmt_at IS NOT NULL", fetch=True) == [(1,)]


# ---- the default branch's endpoint -------------------------------------------------------------------------

def test_main_endpoint_is_the_main_branch_s_even_if_another_branch_has_one_named_main_rw(client, paid_tenant, run,
                                                                                       platform):
    """Endpoint names are unique per branch only: a customer's endpoint named main-rw on another branch
    (say, one made by a restore) must never stand in for the default branch's."""
    from sqlalchemy import insert

    from control_plane.models import Project, Resource
    from control_plane.strata.dataplane import _main_endpoint

    corp = paid_tenant()
    pid, _ = corp.create_project(run=run)
    main_br, db_ = corp.one(pid, "branch", "main"), corp.one(pid, "database", "main")
    main_ep = corp.one(pid, "endpoint", "main-rw")
    r = client.post(f"/v1/projects/{pid}/resources", headers=corp.h, json={
        "service": "mercury", "kind": "branch", "name": "dev", "parent_id": db_["id"]})
    assert r.status_code == 202, r.text
    run()
    dev = r.json()["resource"]["id"]
    other = _endpoint(client, corp, pid, dev, "main-rw", run)
    with platform.sessions() as s:
        # Put the main branch's endpoint after the other one in the table's natural order (as a
        # recreated row would be), so an unordered "first main-rw" finds the other one.
        row = s.get(Resource, main_ep["id"])
        data = {c.name: getattr(row, c.name) for c in Resource.__table__.columns}
        s.delete(row)
        s.flush()
        s.execute(insert(Resource).values(**data))
        s.commit()
    with platform.sessions() as s:
        proj = s.get(Project, pid)
        ep = _main_endpoint(s, proj)
        assert (ep.id, ep.parent_id) == (main_ep["id"], main_br["id"]), other
        assert _main_endpoint(s, proj, "dev").id == other
