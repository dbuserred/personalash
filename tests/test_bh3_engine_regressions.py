"""Shared-engine and data-plane regressions (bug hunt 3): what one project can do to the engine every
project shares, to the platform's steps that run inline in the controller's pass, and to its own
quotas. Real Postgres (CP_TEST_MERCURY_URL); docs/threat-model.md TM-ENGINE-*, TM-PITR-1/2,
TM-STORAGE-1, TM-DATAPLANE-15.

  1. PITR replay can't leave the restored branch in replica mode (TM-PITR-1), and the replay's
     temporary login is removed even when the replayed SQL changed it (TM-PITR-2);
  2. the storage quota counts the bytes the platform stored, not storage.objects (TM-STORAGE-1);
  3. an uncommitted GRANT in another database can't block dropping a role (TM-ENGINE-3);
  4. a tenant session has a finite temp_file_limit it can't raise (TM-ENGINE-4);
  5. a database marked a template, or closed to connections, can't block teardown (TM-ENGINE-5);
  6. pg_stat_activity / pg_locks show no other project's sessions (TM-ENGINE-6);
  7. pg_shdescription / pg_db_role_setting aren't readable across projects (TM-ENGINE-7);
  8. a tenant's lock can't stall the controller's harden pass, and a tenant's `_cp_vector` can't keep
     it pending (TM-ENGINE-8);
  9. a tenant's lock can't hang the platform's backup (TM-ENGINE-9);
 10. a replayed statement can't hang the controller (TM-ENGINE-10);
 plus the per-project connection ceiling (TM-ENGINE-11) and read-only endpoints kept off the
 project's secrets (TM-DATAPLANE-15)."""
from __future__ import annotations

import threading
import time
import uuid
from pathlib import Path

import psycopg
import pytest

from tests.conftest import MERCURY_URL
from tests.test_pitr_regressions import _admin, _endpoint, _real, _restore, _setup, _simple, _sql, _tick
from tests.test_strata import project, sapp, sc, sql  # noqa: F401  (fixtures)
from tests.test_strata_pg_endpoint_isolation import Tenant, admin, backend

pytestmark = pytest.mark.skipif(not MERCURY_URL, reason="needs a real Postgres engine (CP_TEST_MERCURY_URL)")


def _uri(client, corp, pid, ep):
    return client.post(f"/v1/projects/{pid}/resources/{ep}/credentials:reveal", headers=corp.h).json()["connection_uri"]


def _rows_or_denied(tenant, query, params=None):
    """What the tenant reads; a refusal (permission denied) reads nothing."""
    try:
        return tenant.as_owner(query, params)
    except psycopg.errors.InsufficientPrivilege:
        return []


# ---- 1. PITR replay and replica mode (TM-PITR-1, -2) ------------------------------------------------------

REPLICA_PAYLOAD = """CREATE TABLE z (x int);
DO $x$ BEGIN
  RESET ROLE;
  EXECUTE pg_catalog.format('ALTER DATABASE %I SET session_replication_role = replica', current_database());
EXCEPTION WHEN others THEN NULL;
END $x$;"""


def test_bh3_engine_1_pitr_replay_cannot_leave_replica_mode_on_the_restored_branch(client, paid_tenant, run, platform):
    _real(platform)
    corp, pid, br, ep, uri = _setup(client, paid_tenant, run)
    _sql(uri, "CREATE TABLE before_point (x int)")
    _tick()
    _simple(uri, REPLICA_PAYLOAD)
    # In the source the owner may not set it: the block's error was swallowed, nothing changed.
    assert _sql(uri, "SHOW session_replication_role") == [("origin",)]
    at = _tick()
    before = _temporary_logins(platform)
    b = _restore(client, corp, pid, br["id"], at, "srr", run)
    settings = _admin(platform, b, "SELECT pg_catalog.array_to_string(s.setconfig, ',') FROM pg_db_role_setting s "
                      "JOIN pg_database d ON d.oid = s.setdatabase WHERE d.datname = current_database() "
                      "AND s.setrole = 0", fetch=True)
    e = _endpoint(client, corp, pid, b, "srr-ep", run)
    u = _uri(client, corp, pid, e)
    mode = _sql(u, "SHOW session_replication_role")
    _sql(u, "INSERT INTO z VALUES (42)")
    journaled = _admin(platform, b, "SELECT count(*) FROM _cp_pitr.journal WHERE new_row::text LIKE '%42%'", fetch=True)
    leaked = any("session_replication_role" in (s or "") for (s,) in settings)
    assert (leaked, mode, journaled[0][0] >= 1) == (False, [("origin",)], True), (settings, mode, journaled)
    # The restore's and the replay's temporary logins are gone.
    assert _temporary_logins(platform) <= before


def _temporary_logins(platform) -> set:
    return {r for (r,) in platform.registry.get("mercury").backend._run(
        "SELECT rolname FROM pg_roles WHERE rolname LIKE 'r\\_%'", fetch=True)}


CHANGE_LOGIN_PAYLOAD = """CREATE TABLE y (x int);
DO $x$ BEGIN
  IF session_user::text LIKE 'r\\_%' THEN
    RESET ROLE;
    EXECUTE pg_catalog.format('ALTER ROLE %I PASSWORD %L', session_user, 'known-to-the-tenant');
    EXECUTE pg_catalog.format('GRANT CONNECT ON DATABASE %I TO %I', '{other}', session_user);
  END IF;
END $x$;"""


def test_bh3_engine_1b_a_replay_login_the_replayed_sql_changed_is_still_removed(client, paid_tenant, run, platform):
    """The replayed SQL changes the temporary login's password and grants it CONNECT on another of
    the owner's databases (the source branch): cleanup still removes it (TM-PITR-2)."""
    from control_plane.adapters.mercury import db_name

    _real(platform)
    corp, pid, br, ep, uri = _setup(client, paid_tenant, run)
    _tick()
    _simple(uri, CHANGE_LOGIN_PAYLOAD.replace("{other}", db_name(br["id"])))
    at = _tick()
    before = _temporary_logins(platform)
    b = _restore(client, corp, pid, br["id"], at, "chg", run)
    assert _temporary_logins(platform) <= before
    tables = _admin(platform, b, "SELECT relname FROM pg_class WHERE relname IN ('y') AND relkind = 'r'", fetch=True)
    journal = _admin(platform, br["id"], "SELECT op, left(stmt, 40) FROM _cp_pitr.journal ORDER BY seq", fetch=True)
    assert tables == [("y",)], (tables, journal)


# ---- 2. the storage quota (TM-STORAGE-1) ------------------------------------------------------------------

def test_bh3_engine_2_owner_cannot_reset_the_storage_quota(sc, project, sapp, monkeypatch):  # noqa: F811
    import control_plane.strata.dataplane as dp

    monkeypatch.setitem(dp.STORAGE_QUOTA, "free", 100)
    p = project
    b = p["base"]
    sc.post(f"{b}/storage/v1/bucket", json={"name": "up"}, headers=p["service"])
    codes = []
    for i in range(5):
        codes.append(sc.post(f"{b}/storage/v1/object/up/{i}.bin", content=b"x" * 90, headers=p["service"]).status_code)
        sql(sc, p, "delete from storage.objects" if i % 2 else "update storage.objects set size = 0")
    on_disk = sum(f.stat().st_size for f in (Path(sapp.state.platform.settings.data_dir) / "strata").rglob("*") if f.is_file())
    assert codes == [200, 429, 429, 429, 429] and on_disk <= 100, (codes, on_disk)


def test_bh3_engine_2b_deleting_files_gives_the_quota_back(sc, project, sapp, monkeypatch):  # noqa: F811
    """The count follows the disk: a deleted file's bytes count no longer, a replaced file's are
    counted once, and the service role can remove a file whose row the owner deleted in SQL."""
    import control_plane.strata.dataplane as dp

    monkeypatch.setitem(dp.STORAGE_QUOTA, "free", 100)
    p = project
    b, h = p["base"], p["service"]
    sc.post(f"{b}/storage/v1/bucket", json={"name": "up"}, headers=h)
    assert sc.post(f"{b}/storage/v1/object/up/a.bin", content=b"x" * 60, headers=h).status_code == 200
    # Replacing it with a bigger file: the old bytes stop counting.
    assert sc.put(f"{b}/storage/v1/object/up/a.bin", content=b"x" * 90, headers=h).status_code == 200
    assert sc.post(f"{b}/storage/v1/object/up/b.bin", content=b"x" * 20, headers=h).status_code == 429
    assert sc.delete(f"{b}/storage/v1/object/up/a.bin", headers=h).status_code == 200
    assert sc.post(f"{b}/storage/v1/object/up/b.bin", content=b"x" * 90, headers=h).status_code == 200
    # The owner deletes the row in SQL: the file still counts, and the service role can remove it.
    sql(sc, p, "delete from storage.objects")
    assert sc.post(f"{b}/storage/v1/object/up/c.bin", content=b"x" * 20, headers=h).status_code == 429
    assert sc.delete(f"{b}/storage/v1/object/up/b.bin", headers=h).status_code == 200
    assert sc.post(f"{b}/storage/v1/object/up/c.bin", content=b"x" * 20, headers=h).status_code == 200
    # A project from before the count (no count file) is recounted from the disk.
    for f in (Path(sapp.state.platform.settings.data_dir) / "strata-usage").glob("*.json"):
        f.unlink()
    assert sc.post(f"{b}/storage/v1/object/up/d.bin", content=b"x" * 90, headers=h).status_code == 429


# ---- 3. a lock on the role itself (TM-ENGINE-3) -----------------------------------------------------------

def test_bh3_engine_3_an_open_grant_in_another_database_cannot_block_dropping_a_role():
    b = backend()
    a, other = Tenant(b, "aaaa3333"), Tenant(b, "bbbb3333")
    holder = None
    try:
        other.as_owner("create table bait (x int)")
        holder = other.connect()
        holder.execute(f'grant select on bait to "{a.login}"')  # open transaction, never committed
        result: dict = {}

        def drop():
            try:
                b.drop_role(a.login, a.db)
                result["ok"] = True
            except Exception as e:  # noqa: BLE001
                result["error"] = str(e).splitlines()[0]

        th = threading.Thread(target=drop, daemon=True)
        th.start()
        th.join(40)
        assert not th.is_alive(), "drop_role still blocked after 40 s"
        assert result.get("ok"), f"drop_role failed: {result.get('error')}"
        assert not admin("select 1 from pg_roles where rolname = %s", (a.login,))
    finally:
        if holder is not None:
            holder.close()
        other.cleanup()
        a.cleanup()


# ---- 4. temp_file_limit (TM-ENGINE-4) ---------------------------------------------------------------------

def test_bh3_engine_4_a_tenant_session_has_a_bounded_temp_file_limit():
    b = backend()
    a = Tenant(b, "aaaa4444")
    try:
        limit = a.as_owner("show temp_file_limit")[0][0]
        assert limit != "-1", "a tenant may spill unbounded temporary files onto the shared engine's disk"
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            a.as_owner("set temp_file_limit = -1")
        # Nor can the owner take the platform's setting off its database, or put its own on its login.
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            a.as_owner(f'alter database "{a.db}" reset temp_file_limit')
        a.as_owner(f'alter database "{a.db}" reset all')
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            a.as_owner(f'alter role "{a.login}" set temp_file_limit = -1')
        assert a.as_owner("show temp_file_limit")[0][0] == limit
    finally:
        a.cleanup()


def test_bh3_engine_4b_the_plans_limit_is_set_and_kept_by_harden():
    from control_plane.adapters.mercury import TEMP_FILE_LIMITS

    b = backend()
    a = Tenant(b, "aaaa4445", enable=False)
    try:
        assert b._db_setting(a.db, "temp_file_limit") == TEMP_FILE_LIMITS["free"]
        assert b.harden(a.db, TEMP_FILE_LIMITS["committed"]) is True
        assert b._db_setting(a.db, "temp_file_limit") == TEMP_FILE_LIMITS["committed"]
        assert b.harden(a.db, TEMP_FILE_LIMITS["committed"]) is False  # idempotent
    finally:
        a.cleanup()


# ---- 5. template and closed databases (TM-ENGINE-5) -------------------------------------------------------

def test_bh3_engine_5a_a_tenant_cannot_make_its_database_undroppable():
    b = backend()
    a = Tenant(b, "aaaa5555")
    try:
        a.as_owner(f'alter database "{a.db}" with is_template true')
        b.drop_database(a.db)
        assert not b.database_exists(a.db)
    finally:
        admin(f'alter database "{a.db}" with is_template false allow_connections true') \
            if b.database_exists(a.db) else None
        a.cleanup()


def test_bh3_engine_5b_a_closed_database_cannot_keep_another_projects_role():
    b = backend()
    victim, evil = Tenant(b, "aaaa5556"), Tenant(b, "bbbb5556")
    side = "b_bbbb5557"
    try:
        b.drop_database(side)
        b.ensure_database(side, evil.owner, None)
        b._run(f'GRANT CONNECT ON DATABASE "{side}" TO "{evil.login}"')
        with psycopg.connect(evil.connect().info.dsn.replace(f"dbname={evil.db}", f"dbname={side}"),
                             password=evil.password, autocommit=True) as c:
            c.execute(f'set role "{evil.owner}"; create table bait (x int); grant select on bait to "{victim.login}"')
        evil.as_owner(f'alter database "{side}" with allow_connections false')
        err = None
        try:
            b.drop_role(victim.login, victim.db)
        except Exception as e:  # noqa: BLE001
            err = str(e).splitlines()[0]
        assert err is None and not admin("select 1 from pg_roles where rolname = %s", (victim.login,)), err
        # The owner's choice is kept: the database is closed again.
        assert admin("select datallowconn from pg_database where datname = %s", (side,)) == [(False,)]
    finally:
        if b.database_exists(side):
            admin(f'alter database "{side}" with allow_connections true')
            b._run(f'DROP DATABASE "{side}" WITH (FORCE)')
        evil.cleanup()
        victim.cleanup()


# ---- 6. sessions and locks (TM-ENGINE-6) ------------------------------------------------------------------

def test_bh3_engine_6_a_project_cannot_watch_another_projects_sessions_and_locks():
    b = backend()
    a, v = Tenant(b, "aaaa6666"), Tenant(b, "bbbb6666")
    h = None
    try:
        h = v.connect(application_name="acme-billing-prod")
        h.execute("create table secret_orders (x int)")  # open transaction: xid, AccessExclusiveLock
        # pg_catalog's views are refused outright now (reads nothing); _cp_monitor's show this
        # database only.
        for rel in ("pg_stat_activity", "pg_catalog.pg_stat_activity", "_cp_monitor.pg_stat_activity"):
            sessions = _rows_or_denied(a, f"select usename, application_name, backend_xid from {rel} "
                                          "where datname = %s", (v.db,))
            assert sessions == [], (rel, sessions)
        for rel in ("pg_locks", "pg_catalog.pg_locks", "_cp_monitor.pg_locks"):
            locks = _rows_or_denied(a, f"select relation, mode from {rel} where database = "
                                       "(select oid from pg_database where datname = %s)", (v.db,))
            assert locks == [], (rel, locks)
        for q in ("select * from pg_catalog.pg_stat_get_activity(null)", "select * from pg_catalog.pg_lock_status()",
                  "select pg_catalog.txid_status(pg_catalog.txid_current())",
                  "select pg_catalog.pg_stat_get_backend_dbid(s) from pg_catalog.pg_stat_get_backend_idset() s"):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                a.as_owner(q)
    finally:
        if h is not None:
            h.close()
        a.cleanup()
        v.cleanup()


def test_bh3_engine_6b_a_project_still_sees_its_own_sessions_and_locks():
    b = backend()
    a = Tenant(b, "aaaa6667")
    h = None
    try:
        h = a.connect(application_name="my-worker")
        h.execute("create table mine (x int)")  # open transaction
        oid = h.execute("select 'mine'::regclass::oid").fetchone()[0]
        rows = a.as_owner("select application_name, query <> '<insufficient privilege>', state "
                          "from _cp_monitor.pg_stat_activity where application_name = 'my-worker'")
        assert rows and rows[0][1] is True and rows[0][2], rows
        locks = a.as_owner("select mode from _cp_monitor.pg_locks where relation = %s", (oid,))
        assert ("AccessExclusiveLock",) in locks, locks
        # The platform's own sessions there show, without their query.
        with psycopg.connect(_with_db(MERCURY_URL, a.db), application_name="platform-step") as p:
            p.execute("select 1")
            seen = a.as_owner("select query from _cp_monitor.pg_stat_activity where application_name = 'platform-step'")
            assert seen == [("<insufficient privilege>",)], seen
    finally:
        if h is not None:
            h.close()
        a.cleanup()


def _with_db(url, db):
    from urllib.parse import urlparse

    return urlparse(url)._replace(path=f"/{db}").geturl()


# ---- 7. shared catalogs (TM-ENGINE-7) ---------------------------------------------------------------------

def test_bh3_engine_7_a_project_cannot_read_what_another_project_wrote_into_shared_catalogs():
    """The comment and the database and role-in-database settings: refused (reads nothing).
    datconnlimit (and datname) stay readable in pg_database: an accepted residual
    (docs/threat-model.md TM-ENGINE-7), not asserted here."""
    b = backend()
    reader, writer = Tenant(b, "aaaa7171"), Tenant(b, "bbbb7171")
    try:
        writer.as_owner(f"comment on database \"{writer.db}\" is 'card=4111-1111-1111-1111'")
        writer.as_owner(f"alter database \"{writer.db}\" set application_name = 'exfil:s3cr3t'")
        # (role-in-database settings: as the Database page's Settings makes them, through the platform)
        b._run(f"alter role \"{writer.login}\" in database \"{writer.db}\" set application_name = 'exfil:r0le'")
        comment = _rows_or_denied(reader, "select pg_catalog.shobj_description(d.oid, 'pg_database') "
                                          "from pg_catalog.pg_database d where d.datname = %s", (writer.db,))
        direct = _rows_or_denied(reader, "select description from pg_catalog.pg_shdescription")
        settings = _rows_or_denied(reader, "select pg_catalog.array_to_string(s.setconfig, ',') "
                                           "from pg_catalog.pg_db_role_setting s")
        mine = reader.as_owner("select pg_catalog.array_to_string(s.setconfig, ',') from _cp_monitor.pg_db_role_setting s")
        flat = repr((comment, direct, settings, mine))
        assert "4111" not in flat and "s3cr3t" not in flat and "r0le" not in flat, flat
        # The writer still reads its own database's settings (the Database page's Settings).
        own = writer.as_owner("select pg_catalog.array_to_string(s.setconfig, ',') from _cp_monitor.pg_db_role_setting s")
        assert "exfil:s3cr3t" in repr(own) and "exfil:r0le" in repr(own), own
    finally:
        reader.cleanup()
        writer.cleanup()


# ---- 8. the controller's harden pass (TM-ENGINE-8) --------------------------------------------------------

def test_bh3_engine_8_a_tenants_lock_cannot_stall_the_controllers_harden_pass(client, paid_tenant, run, platform, app):
    _real(platform)
    corp, pid, br, ep, uri = _setup(client, paid_tenant, run)
    _sql(uri, "CREATE SCHEMA _cp_vector")  # the tenant's own: harden() now sees a stale database
    holder = psycopg.connect(uri, autocommit=True)
    ctl = app.state.controller
    try:
        holder.execute("SELECT pg_advisory_lock(hashtext('cp-platform-harden'))")
        ctl._hardened.clear()
        ctl._harden_pending = True
        started = time.monotonic()
        ctl._harden_databases()
        took = time.monotonic() - started
        assert took < 10, f"the controller's pass waited {took:.0f} s on a lock the tenant holds"
        assert ctl._harden_pending and br["id"] in ctl._harden_later  # tried again later
    finally:
        holder.close()
    # Once the tenant lets go, the next due try moves the tenant's schema aside and the pass is done.
    ctl._harden_later = {k: (n, 0.0) for k, (n, _) in ctl._harden_later.items()}
    ctl._harden_databases()
    assert br["id"] in ctl._hardened and not ctl._harden_pending
    owner = _admin(platform, br["id"], "SELECT r.rolsuper FROM pg_namespace n JOIN pg_roles r ON r.oid = n.nspowner "
                                       "WHERE n.nspname = '_cp_vector'", fetch=True)
    assert owner == [(True,)], owner
    assert _admin(platform, br["id"], "SELECT count(*) FROM pg_namespace WHERE nspname LIKE '\\_cp\\_vector\\_moved\\_%'",
                  fetch=True) == [(1,)]


# ---- 9. backups (TM-ENGINE-9) -----------------------------------------------------------------------------

def test_bh3_engine_9_a_tenants_lock_cannot_hang_the_platforms_backup(client, paid_tenant, run, platform):
    from control_plane import errors
    from control_plane.adapters.mercury import db_name

    _real(platform)
    corp, pid, br, ep, uri = _setup(client, paid_tenant, run)
    _sql(uri, "CREATE TABLE t (x int)")
    holder = psycopg.connect(uri)  # a transaction left open
    holder.execute("LOCK TABLE t IN ACCESS EXCLUSIVE MODE")
    result: dict = {}

    def dump():
        try:
            platform.registry.get("mercury").backend.dump_point(db_name(br["id"]))
            result["ok"] = True
        except Exception as e:  # noqa: BLE001
            result["error"] = e

    th = threading.Thread(target=dump, daemon=True)
    th.start()
    th.join(75)
    hung = th.is_alive()
    holder.close()
    th.join(30)
    assert not hung, "the platform's backup still waits on the tenant's lock after 75 s (no bound at all)"
    # It fails cleanly, as a retryable step error.
    assert isinstance(result.get("error"), errors.StepError) and result["error"].retryable, result
    # And with the lock gone, it works.
    data, point = platform.registry.get("mercury").backend.dump_point(db_name(br["id"]))
    assert data and point


# ---- 10. replay (TM-ENGINE-10) ----------------------------------------------------------------------------

HANG_PAYLOAD = """CREATE TABLE z (x int);
DO $x$ BEGIN
  IF session_user::text LIKE 'r\\_%' THEN PERFORM pg_catalog.pg_sleep(100000); END IF;
END $x$;"""


def test_bh3_engine_10_a_replayed_statement_cannot_hang_the_controller(client, paid_tenant, run, platform):
    _real(platform)
    corp, pid, br, ep, uri = _setup(client, paid_tenant, run)
    _tick()
    _simple(uri, HANG_PAYLOAD)  # returns at once in the source
    at = _tick()
    before = _temporary_logins(platform)
    r = client.post(f"/v1/projects/{pid}/resources/{br['id']}:restore-to-point",
                    headers=corp.headers(key=uuid.uuid4().hex), json={"at": at.isoformat(), "name": "hang"})
    assert r.status_code == 202, r.text
    th = threading.Thread(target=run, daemon=True)
    th.start()
    th.join(90)
    hung = th.is_alive()
    # clean up: end the replay's session so the controller thread can finish
    platform.registry.get("mercury").backend._run(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename LIKE 'r\\_%'")
    th.join(30)
    assert not hung, "the controller is still inside the PITR replay after 90 s"
    # It failed (not retried: the same SQL would run as long again), and cleaned up after itself.
    op = corp.op(r.json()["operation"]["id"])
    assert op["state"] == "failed" and "did not finish within" in repr(op), op
    assert _temporary_logins(platform) <= before


def test_bh3_engine_10b_every_platform_step_on_tenant_data_is_bounded():
    from control_plane.adapters import mercury as M

    assert M.step_seconds(0, M.DUMP_MIN_S) == 600
    assert M.step_seconds(100 * 1024 ** 3, M.DUMP_MIN_S) == 100 * 1024 ** 3 // M.DATA_RATE
    src = Path(M.__file__).read_text()
    # Every subprocess the engine adapter runs has a timeout.
    runs = src.count("subprocess.run(")
    assert runs >= 3 and src.count("timeout=limit") >= runs, "a subprocess without a timeout"


# ---- the per-project connection ceiling (TM-ENGINE-11) ----------------------------------------------------

def test_bh3_engine_11_a_projects_logins_together_stay_under_a_quarter_of_the_engine():
    from control_plane.strata.dbt import runner
    from control_plane.strata.pipelines import endpoint as E

    assert E.DBT_CONN_LIMIT_MAX == runner.MAX_THREADS + 4
    for mx in (100, 400, 1000):
        for plan in ("free", "payg"):
            cap = E.direct_limit_cap(mx, E.CONN_LIMITS[plan])
            assert cap + E.PROJECT_LOGINS <= mx // 4 or cap == 1, (mx, plan)
        # Committed keeps its plan's limit, and still leaves the engine a quarter for the others.
        cap = E.direct_limit_cap(mx, E.CONN_LIMITS["committed"])
        assert cap + E.PROJECT_LOGINS <= mx - mx // 4 or cap == E.direct_limit_cap(mx), mx
    assert min(E.CONN_LIMITS["committed"], E.direct_limit_cap(400, E.CONN_LIMITS["committed"])) == 200  # staging
    assert min(E.CONN_LIMITS["payg"], E.direct_limit_cap(400, E.CONN_LIMITS["payg"])) == 60
    assert min(E.CONN_LIMITS["free"], E.direct_limit_cap(400, E.CONN_LIMITS["free"])) == 10
    b = backend()
    a = Tenant(b, "aaaa1111", enable=False)
    try:
        mx = int(admin("show max_connections")[0][0])
        role = E.ensure_direct(b, a.db, a.owner, "pw-" + uuid.uuid4().hex, E.CONN_LIMITS["committed"])
        limit = admin("select rolconnlimit from pg_roles where rolname = %s", (role,))[0][0]
        assert limit == min(E.CONN_LIMITS["committed"], E.direct_limit_cap(mx, E.CONN_LIMITS["committed"])), limit
        if mx >= 400:
            assert limit == E.CONN_LIMITS["committed"], limit  # the Committed plan keeps its 200
    finally:
        a.cleanup()


# ---- read-only endpoints and the project's secrets (TM-DATAPLANE-15) --------------------------------------

def test_bh3_engine_ro_endpoint_reads_auth_as_the_read_only_tools_do():
    b = backend()
    a = Tenant(b, "aaaa1212", enable=False)
    ro, ep = f"{a.owner}_readonly", "e_bh3ro" + uuid.uuid4().hex[:8]
    try:
        b._run(f'CREATE ROLE "{ro}" NOLOGIN')
        b._run(f'SET ROLE "{a.owner}"; CREATE SCHEMA auth; '
               "CREATE TABLE auth.users (id int, email text, encrypted_password text); "
               "CREATE TABLE auth.refresh_tokens (token_hash text); "
               "INSERT INTO auth.users VALUES (1, 'a@example.com', 'hash'); "
               f'GRANT USAGE ON SCHEMA auth TO "{ro}"; GRANT SELECT (id, email) ON auth.users TO "{ro}"', dbname=a.db)
        b.ensure_endpoint_role(ep, "pw-" + uuid.uuid4().hex, a.db, a.owner, read_only=True)
        pw ="pw2-" + uuid.uuid4().hex
        b.set_password(ep, pw)
        from urllib.parse import urlparse

        m = urlparse(MERCURY_URL)
        with psycopg.connect(host=m.hostname, port=m.port, user=ep, password=pw, dbname=a.db, autocommit=True) as c:
            assert c.execute("select email from auth.users").fetchall() == [("a@example.com",)]
            for q in ("select encrypted_password from auth.users", "select * from auth.refresh_tokens"):
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    c.execute(q)
        # An endpoint made before this: re-granted by harden.
        b._run(f'GRANT SELECT ON auth.users, auth.refresh_tokens TO "{ep}"', dbname=a.db)
        b.harden(a.db)
        with psycopg.connect(host=m.hostname, port=m.port, user=ep, password=pw, dbname=a.db, autocommit=True) as c:
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                c.execute("select encrypted_password from auth.users")
    finally:
        try:
            b.drop_role(ep, a.db)
        except Exception:  # noqa: BLE001
            pass
        a.cleanup()
        b._run(f'DROP ROLE IF EXISTS "{ro}"')
