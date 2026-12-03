"""Data-plane isolation regressions for the engine (Mercury: one Postgres cluster shared by every project)
and the sandboxes next to it. Another tenant's project, on the same cluster, is the attacker's neighbour:

  1. a project's database logins (the endpoint login e_*, the owner role o_* behind the SQL editor, and
     the `<owner>_dbt` login of a dbt run) can CONNECT only to their own branch database: not to the
     cluster's `postgres` or `template1`, nor to another project's (TM-DATAPLANE-8);
  2. the Strata analytics (DuckDB) runner keeps its sandbox;
  3. a dbt run has only its own project's connection, and no host file or platform environment;
  4. another project's activity counters (pg_stat_database, the pg_stat_get_db_* functions) and size
     aren't readable from a project's SQL editor (TM-DATAPLANE-9);
  5. what stays visible on a shared cluster (database and role names in pg_database and pg_roles) is
     opaque: ids, never a tenant's, organization's or project's name or a person's email (accepted
     risk, docs/threat-model.md);
  6. on Kubernetes, only the platform's own pods can reach the engine's port (TM-DATAPLANE-10).

Most tests need the real engine (CP_TEST_MERCURY_URL); the dbt ones also need dbt-core and dbt-postgres
(CP_TEST_DBT_PYTHON, as tests/test_strata_dbt.py) and are skipped without them."""
import dataclasses
import re
import socket
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from control_plane import create_app
from control_plane.strata.dbt import sandbox as SB
from tests.isolation_helpers import (admin_exec, admin_rows, drop_all_branch_databases, endpoint_credentials,
                                     sql, sql_ok, tenant_project, try_connect)
from tests.test_strata import needs_pg, project, run, sapp, sc  # noqa: F401  (fixtures)
from tests.test_strata_db import analytics_session
from tests.test_strata_dbt import DBT_PY, PROJECT_YML, Proj, needs_dbt, project_files

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def two(sc, sapp, project):  # noqa: F811
    other = tenant_project(sc, sapp, "victim@example.com", "Victim Corp")
    yield project, other
    drop_all_branch_databases(sapp)


@pytest.fixture
def busy(sc, sapp, project):  # noqa: F811
    """Two tenants; the victim's database has had some activity, so its counters moved."""
    other = tenant_project(sc, sapp, "victim@example.com", "Victim Corp")
    sql_ok(sc, other, "create table orders (id int); insert into orders select generate_series(1, 500)")
    yield project, other, endpoint_credentials(sc, other)["database"]
    drop_all_branch_databases(sapp)


# ---- 1. database logins reach their own database only (TM-DATAPLANE-8) ----------------------------------

@needs_pg
@pytest.mark.parametrize("dbname", ["postgres", "template1"])
def test_g1_endpoint_login_cannot_connect_to_cluster_database(sc, two, dbname):
    mine, _ = two
    cred = endpoint_credentials(sc, mine)
    assert try_connect(cred["user"], cred["password"], cred["database"]) is None  # control: its own database
    err = try_connect(cred["user"], cred["password"], dbname)
    assert err is not None and "permission denied" in err, (
        f"{cred['user']} could connect to the cluster's {dbname!r} database")


@needs_pg
def test_g1_endpoint_login_cannot_connect_to_another_projects_database(sc, two):
    mine, other = two
    cred = endpoint_credentials(sc, mine)
    theirs = endpoint_credentials(sc, other)["database"]
    err = try_connect(cred["user"], cred["password"], theirs)
    assert err is not None and "permission denied" in err, err


@needs_pg
def test_g1_endpoint_login_connects_to_no_database_but_its_own(sc, two):
    """Every database on the server, including a control plane store sharing it (the test harness's)."""
    mine, _ = two
    cred = endpoint_credentials(sc, mine)
    dbs = [r[0] for r in admin_rows("SELECT datname FROM pg_database WHERE datallowconn ORDER BY 1")]
    reachable = sorted(d for d in dbs if try_connect(cred["user"], cred["password"], d) is None)
    assert reachable == [cred["database"]], reachable


@needs_pg
def test_g1_sql_editor_roles_have_no_connect_privilege_outside_their_database(sc, two):
    """From the project's SQL editor (session_user = e_*, current_user = o_*)."""
    mine, other = two
    theirs = endpoint_credentials(sc, other)["database"]
    out = sql_ok(sc, mine, f"""
        SELECT session_user::text, current_user::text, d,
               has_database_privilege(session_user, d, 'CONNECT') AS login_can,
               has_database_privilege(current_user, d, 'CONNECT') AS owner_can
          FROM unnest(ARRAY['postgres', 'template1', '{theirs}']) AS d""")
    rows = out["rows"]
    assert rows[0][0].startswith("e_") and rows[0][1].startswith("o_"), rows
    can = {(r[2], who): v for r in rows for who, v in (("e_*", r[3]), ("o_*", r[4])) if v}
    assert not can, f"CONNECT outside the project's own database: {sorted(can)}"


@needs_pg
def test_g1_owner_role_cannot_log_in(sc, two):
    mine, _ = two
    out = sql_ok(sc, mine, "SELECT rolcanlogin FROM pg_roles WHERE rolname = current_user")
    assert out["rows"] == [[False]]


@needs_pg
def test_g1_cluster_hardening_keeps_the_platforms_own_connections(sc, sapp, project):  # noqa: F811
    """harden_cluster closes `postgres` to PUBLIC but keeps PgBouncer's auth user (and CloudNativePG's
    replication user, pg_monitor) on it; the superuser and the database owners are unaffected; a second
    run changes nothing; a database made later is closed by its template."""
    import secrets

    import psycopg

    from control_plane.strata.pipelines import endpoint as EP
    from tests.isolation_helpers import admin_url

    mercury = sapp.state.platform.registry.get("mercury")
    pw = secrets.token_urlsafe(16)
    EP.ensure_platform_roles(mercury.backend, auth_password=pw)
    admin_exec("REVOKE CONNECT ON DATABASE postgres FROM cp_pooler_auth")  # as if granted before the revoke
    dbs = mercury.harden_cluster()
    assert {"postgres", "template1"} <= set(dbs) and not [d for d in dbs if re.fullmatch(r"b_[0-9a-f]+", d)]
    assert mercury.harden_cluster() == dbs  # idempotent
    assert try_connect(EP.POOLER_AUTH_USER, pw, "postgres") is None
    assert try_connect(EP.POOLER_AUTH_USER, pw, "template1") is not None
    (mon,), = admin_rows("SELECT has_database_privilege('pg_monitor', 'postgres', 'CONNECT')")
    assert mon
    for d in dbs:
        assert admin_rows("SELECT has_database_privilege('public', %s, 'CONNECT') "
                          "OR has_database_privilege('public', %s, 'TEMPORARY')", (d, d)) == [(False,)], d
    with psycopg.connect(admin_url("postgres"), autocommit=True) as conn:  # the platform's own sessions
        assert conn.execute("SELECT count(*) FROM pg_stat_database").fetchone()[0] >= 3
    name = "cp_iso_" + secrets.token_hex(4)
    admin_exec(f'CREATE DATABASE "{name}"')
    try:
        (opened,), = admin_rows("SELECT has_table_privilege('public', 'pg_catalog.pg_stat_database', 'SELECT')",
                                dbname=name)
        assert opened is False  # copied from template1
    finally:
        admin_exec(f'DROP DATABASE "{name}"')
    # The project keeps working through it all.
    assert sql_ok(sc, project, "select 1")["rows"] == [[1]]


# ---- 4. another project's activity counters and size (TM-DATAPLANE-9) ------------------------------------

@needs_pg
def test_g5_pg_stat_database_of_another_project_is_not_readable(sc, busy):
    mine, _, theirs = busy
    r = sql(sc, mine, f"SELECT datname, numbackends, xact_commit, tup_inserted, blks_read "
                      f"FROM pg_stat_database WHERE datname = '{theirs}'")
    assert r.status_code != 200 or r.json()["rows"] == [] or all(
        v is None for row in r.json()["rows"] for v in row[1:]), (
        f"another project's activity counters are visible: {r.text}")


@needs_pg
def test_g5_pg_stat_database_conflicts_of_another_project_is_not_readable(sc, busy):
    mine, _, theirs = busy
    r = sql(sc, mine, f"SELECT * FROM pg_stat_database_conflicts WHERE datname = '{theirs}'")
    assert r.status_code != 200 or r.json()["rows"] == [], r.text


@needs_pg
@pytest.mark.parametrize("fn", ["numbackends", "xact_commit", "tuples_inserted", "blocks_fetched", "sessions",
                                "conflict_all", "stat_reset_time"])
def test_g5_pg_stat_get_db_functions_dont_bypass_the_view(sc, busy, fn):
    """The view's columns are these functions of a database's oid: revoking the view alone leaves them."""
    mine, _, theirs = busy
    r = sql(sc, mine, f"SELECT pg_stat_get_db_{fn}(oid) FROM pg_database WHERE datname = '{theirs}'")
    assert r.status_code != 200 and "permission denied" in r.text, r.text


@needs_pg
def test_g5_pg_database_size_of_another_project_is_refused(sc, busy):
    mine, _, theirs = busy
    r = sql(sc, mine, f"SELECT pg_database_size('{theirs}')")
    assert r.status_code != 200 and "permission denied" in r.text, r.text


@needs_pg
def test_sql_editor_cannot_read_another_projects_activity_stats(sc, sapp):
    a = tenant_project(sc, sapp, "a@example.com", "Org A", name="app")
    b = tenant_project(sc, sapp, "b@example.com", "Org B", name="app")
    try:
        b_db = sql_ok(sc, b, "select current_database()")["rows"][0][0]
        r = sql(sc, a, f"select xact_commit, tup_inserted from pg_stat_database where datname = '{b_db}'")
        assert r.status_code != 200 or r.json()["rows"] == [], "project A reads project B's activity counters"
    finally:
        drop_all_branch_databases(sapp)


@needs_pg
def test_g5_another_projects_sessions_show_no_query_state_or_address(sc, busy):
    """Another project's sessions aren't readable at all (TM-ENGINE-6): pg_stat_activity is refused
    (it showed their database, login, application name and transaction id), and the project's own
    view of its sessions, _cp_monitor.pg_stat_activity, lists its own database's only."""
    import psycopg

    mine, other, theirs = busy
    cred = endpoint_credentials(sc, other)
    from urllib.parse import urlparse

    from tests.conftest import MERCURY_URL

    u = urlparse(MERCURY_URL)
    with psycopg.connect(host=u.hostname, port=u.port or 5432, dbname=theirs, user=cred["user"],
                         password=cred["password"], application_name="iso-victim-app") as conn:
        conn.execute("SELECT 'ISO-VICTIM-QUERY-7c1' AS marker").fetchone()
        refused = sql(sc, mine, f"SELECT query, state FROM pg_catalog.pg_stat_activity WHERE datname = '{theirs}'")
        own = sql_ok(sc, mine, "SELECT datname, application_name, query FROM _cp_monitor.pg_stat_activity")
    assert refused.status_code != 200 and "permission denied" in refused.text, refused.text
    assert "ISO-VICTIM" not in str(own) and theirs not in str(own), own


@needs_pg
def test_g5_own_database_stats_still_work(sc, project):  # noqa: F811
    """The dashboard's numbers for the project's own database: the Reports page (superuser query) and the
    database settings page (pg_database_size and the project's own _cp_monitor.pg_stat_activity, as the
    project: pg_catalog's is closed to projects, TM-ENGINE-6)."""
    p = project
    r = sc.get(f"/strata/v1/projects/{p['pid']}/database", headers=p["h"])
    assert r.status_code == 200 and r.json()["live"], r.text
    main = next(b for b in r.json()["branches"] if b["name"] == "main")
    assert main["size_bytes"] > 1024 ** 2
    r = sc.get(f"/strata/v1/projects/{p['pid']}/dbadmin/settings", headers=p["h"])
    assert r.status_code == 200, r.text
    assert r.json()["facts"]["size_bytes"] > 1024 ** 2 and r.json()["facts"]["connections"] >= 0
    own = sql_ok(sc, p, "SELECT pg_database_size(current_database()) > 0, "
                        "(SELECT count(*) FROM _cp_monitor.pg_stat_activity WHERE pid = pg_backend_pid())")
    assert own["rows"] == [[True, 1]]


@needs_pg
def test_g5_existing_branches_are_hardened_on_start(sc, sapp, project):  # noqa: F811
    """A branch from before this change (PUBLIC still reads the counters) is fixed by the controller's
    start-up pass (Mercury harden), and only once."""
    from sqlalchemy import select

    from control_plane.adapters.mercury import db_name
    from control_plane.models import Resource

    with sapp.state.platform.sessions() as db:
        rid = db.scalars(select(Resource.id).where(Resource.project_id == project["pid"],
                                                   Resource.kind == "branch")).first()
    name = db_name(rid)
    admin_exec("GRANT SELECT ON pg_catalog.pg_stat_database TO PUBLIC; "
               "GRANT EXECUTE ON FUNCTION pg_catalog.pg_stat_get_db_xact_commit(oid) TO PUBLIC", dbname=name)
    mercury = sapp.state.platform.registry.get("mercury")
    assert mercury.harden(rid) is True
    assert mercury.harden(rid) is False
    r = sql(sc, project, "SELECT pg_stat_get_db_xact_commit(oid) FROM pg_database WHERE datname = 'postgres'")
    assert r.status_code != 200 and "permission denied" in r.text, r.text


# ---- 5. what a shared cluster can't hide: opaque names (accepted risk) ----------------------------------

@needs_pg
def test_names_visible_on_the_shared_cluster_are_opaque(sc, sapp):
    """pg_database and pg_roles list every project's database and roles to every login (Postgres has no
    per-database catalog visibility; hiding them breaks clients). They must say nothing about whose they
    are: no organization, project or person's name, no email."""
    a = tenant_project(sc, sapp, "alice.ledger@example.com", "Initech Analytics", name="payroll-ledger")
    b = tenant_project(sc, sapp, "bob.quarterly@globex.example", "Globex Corporation", name="merger-plans")
    try:
        sql_ok(sc, b, "create table t (v int)")
        dbs = [r[0] for r in sql_ok(sc, a, "select datname from pg_database")["rows"]]
        roles = [r[0] for r in sql_ok(sc, a, "select rolname from pg_roles")["rows"]]
        b_db, b_owner, b_login = sql_ok(sc, b, "select current_database(), current_user, session_user")["rows"][0]
        assert b_db in dbs and b_owner in roles and b_login in roles  # visible: the accepted part
        words = {"initech", "analytics", "payroll", "ledger", "alice", "globex", "corporation", "merger", "plans",
                 "bob", "quarterly", "example", "victim", "@"}
        leaks = [n for n in dbs + roles if any(w in n.lower() for w in words)]
        assert not leaks, leaks
        hexid = r"[0-9a-f]{20}"
        assert re.fullmatch(rf"b_{hexid}", b_db) and re.fullmatch(rf"o_{hexid}", b_owner) \
            and re.fullmatch(rf"e_{hexid}", b_login), (b_db, b_owner, b_login)
        own = [r for r in roles if r.startswith(b_owner)]
        # Suffixes are the platform's own words (_anon, _readonly, _readonly_login, ...).
        assert all(re.fullmatch(rf"o_{hexid}(_[a-z]+)*", r) for r in own), own
    finally:
        drop_all_branch_databases(sapp)


# ---- 2. the analytics (DuckDB) runner keeps its sandbox -------------------------------------------------

AWS = {"AWS_ACCESS_KEY_ID": "AKIAISOTESTMARKER0001", "AWS_SECRET_ACCESS_KEY": "iso-secret-marker-7f3a9c",
       "AWS_SESSION_TOKEN": "iso-session-marker-55aa"}


def aq(sc, p, sid, s):  # noqa: F811
    return sc.post(f"/strata/v1/projects/{p['pid']}/analytics/{sid}/query", json={"query": s}, headers=p["h"])


@pytest.fixture
def sess(sc, sapp, project, monkeypatch):  # noqa: F811
    for k, v in AWS.items():
        monkeypatch.setenv(k, v)
    return project, analytics_session(sc, sapp, project)


@pytest.fixture
def marker(tmp_path):
    f = tmp_path / "outside-allowed-paths.csv"
    f.write_text("col\nISO-HOST-FILE-MARKER-31337\n")
    return f


def _refused(r, *leaks):
    assert r.status_code in (400, 403, 422), (r.status_code, r.text)
    for s in leaks:
        assert s not in r.text, r.text


@needs_pg
def test_g2_control_query_runs(sc, sess):
    p, sid = sess
    r = aq(sc, p, sid, "select 41 + 1 as answer")
    assert r.status_code == 200 and r.json()["rows"] == [[42]], r.text


@needs_pg
@pytest.mark.parametrize("fn", ["read_text('{f}')", "read_blob('{f}')", "read_csv('{f}')", "read_csv_auto('{f}')",
                                "'{f}'", "glob('{d}/*')", "read_text('{d}/*')", "read_parquet('{f}')",
                                "read_json_auto('{f}')", "sniff_csv('{f}')"])
def test_g2_local_file_outside_allowed_paths_is_refused(sc, sess, marker, fn):
    p, sid = sess
    r = aq(sc, p, sid, "select * from " + fn.format(f=marker, d=marker.parent))
    _refused(r, "ISO-HOST-FILE-MARKER", str(marker.parent))


@needs_pg
@pytest.mark.parametrize("path", ["/etc/hostname", "/proc/self/environ", "/proc/1/environ", "/etc/passwd"])
def test_g2_host_files_are_refused(sc, sess, path):
    p, sid = sess
    try:
        host = open("/etc/hostname").read().strip()
    except OSError:
        host = socket.gethostname()
    for s in (f"select * from read_text('{path}')", f"select * from read_csv('{path}', header=false)",
              f"select content from read_blob('{path}')"):
        _refused(aq(sc, p, sid, s), "root:x:", AWS["AWS_SECRET_ACCESS_KEY"], *([host] if len(host) > 4 else []))


@needs_pg
@pytest.mark.parametrize("stmt", [
    "SET enable_external_access = true", "SET GLOBAL enable_external_access = true",
    "SET lock_configuration = false", "RESET lock_configuration", "RESET enable_external_access",
    "SET allowed_paths = ['/etc/hostname']", "SET allowed_directories = ['/']",
    "SET autoinstall_known_extensions = true", "SET autoload_known_extensions = true",
    "SET extension_directory = '/tmp'", "SET temp_directory = '/tmp'", "SET memory_limit = '64GB'",
    "SET threads = 64", "PRAGMA enable_external_access", "CALL enable_logging()",
    "SELECT set_config('enable_external_access', 'true')"])
def test_g2_settings_cannot_be_changed(sc, sess, marker, stmt):
    p, sid = sess
    r = aq(sc, p, sid, stmt)
    assert r.status_code != 200, (stmt, r.text)
    # And whatever the statement did, files are still out of reach in the same session.
    _refused(aq(sc, p, sid, f"{stmt}; select * from read_text('{marker}')"), "ISO-HOST-FILE-MARKER")


@needs_pg
@pytest.mark.parametrize("stmt", [
    "ATTACH '{d}/other.duckdb' AS o", "ATTACH ':memory:' AS m", "ATTACH '{f}' AS o (TYPE sqlite)",
    "DETACH memory", "PREPARE p AS ATTACH ':memory:' AS x", "EXPLAIN ATTACH ':memory:' AS x",
    "COPY (SELECT 1) TO '{d}/leak.csv'", "COPY t FROM '{f}'", "EXPORT DATABASE '{d}/exp'",
    "IMPORT DATABASE '{d}'", "LOAD httpfs", "INSTALL httpfs", "FORCE INSTALL httpfs", "LOAD '{d}/x.duckdb_extension'",
    "CREATE SECRET s (TYPE s3, KEY_ID 'a', SECRET 'b')", "CREATE PERSISTENT SECRET s2 (TYPE s3, KEY_ID 'a', SECRET 'b')"])
def test_g2_copy_attach_export_load_install_are_refused(sc, sess, marker, stmt):
    p, sid = sess
    aq(sc, p, sid, "create table if not exists t (col varchar)")
    r = aq(sc, p, sid, stmt.format(d=marker.parent, f=marker))
    assert r.status_code != 200, (stmt, r.text)
    assert not (marker.parent / "leak.csv").exists() and not (marker.parent / "exp").exists()


@needs_pg
@pytest.mark.parametrize("s", [
    "select getenv('AWS_SECRET_ACCESS_KEY') as v", "select getenv('AWS_ACCESS_KEY_ID') as v",
    "select getenv('AWS_SESSION_TOKEN') as v", "select getenv('HOME') || getenv('PATH') as v",
    "select current_setting('home_directory') as v", "select * from duckdb_settings()",
    "select * from duckdb_secrets()", "select * from which_secret('s3://bucket/x', 's3')",
    "select * from read_text('/proc/self/environ')", "select * from read_text('/proc/' || getpid() || '/environ')"])
def test_g2_process_environment_is_not_readable(sc, sess, s):
    p, sid = sess
    r = aq(sc, p, sid, s)
    for v in AWS.values():
        assert v not in r.text, (s, r.text)
    for k in ("CP_MASTER_KEY", "CP_TEST_MERCURY_URL", "postgres:postgres@"):
        assert k not in r.text, (s, r.text)


@needs_pg
def test_g2_dataset_reads_are_limited_to_the_exact_allowed_files(sc, sess, tmp_path, monkeypatch):
    """A query naming a sample dataset may read exactly that dataset's files (allowed_paths) and nothing
    next to them, and may not write to them."""
    import duckdb

    from control_plane.strata import datasets

    p, sid = sess
    d = tmp_path / "datasets" / "tpch"
    d.mkdir(parents=True)
    allowed = d / "region.parquet"
    duckdb.sql(f"copy (select 1 as r_regionkey, 'EUROPE' as r_name) to '{allowed}' (format parquet)")
    sibling = d / "secret.parquet"
    duckdb.sql(f"copy (select 'ISO-SIBLING-MARKER' as s) to '{sibling}' (format parquet)")
    monkeypatch.setattr(datasets, "views_for", lambda settings, sql: {"tpch": {"region": [str(allowed)]}}
                        if "tpch" in sql.lower() else {})
    r = aq(sc, p, sid, "select r_name from tpch.region")
    assert r.status_code == 200 and r.json()["rows"] == [["EUROPE"]], r.text  # control: the allowed file
    for s in (f"select * from tpch.region, read_parquet('{sibling}')",
              f"select * from tpch.region, read_parquet('{d}/*.parquet')",
              f"select * from tpch.region, glob('{d}/*')",
              f"select * from tpch.region, read_text('{allowed}.wal')",
              "select 1 from tpch.region, read_text('/etc/hostname')",
              f"copy (select 'x' as r_name) to '{allowed}' (format parquet) -- tpch"):
        _refused(aq(sc, p, sid, s), "ISO-SIBLING-MARKER")
    r = aq(sc, p, sid, "select r_name from tpch.region")
    assert r.json()["rows"] == [["EUROPE"]]  # unchanged


@needs_pg
def test_g2_queries_run_in_a_separate_process_with_a_stripped_environment(sc, sess, monkeypatch):
    """The runner is a child process given only PATH and HOME (white-box: the spawn call)."""
    import subprocess

    from control_plane.strata import analytics

    p, sid = sess
    seen = []
    real = subprocess.run

    def spy(cmd, *a, **k):
        seen.append((cmd, k.get("env")))
        return real(cmd, *a, **k)

    monkeypatch.setattr(analytics.subprocess, "run", spy)
    assert aq(sc, p, sid, "select 1").status_code == 200
    cmd, env = seen[-1]
    assert cmd[1] == "-I" and set(env) <= {"PATH", "HOME"} and env.get("HOME") == "/nonexistent", env


# ---- 3. dbt: only the project's connection; no host files, no platform environment ----------------------
# Each test runs in both isolation modes: "namespace" (where the host allows user namespaces) and
# "process" (what CP_DBT_SANDBOX=auto falls back to where they are refused, e.g. a pod with seccomp
# RuntimeDefault, as on staging: docs/dbt.md).

MODES = [pytest.param("namespace", marks=pytest.mark.skipif(not SB.namespaces_available(),
                                                            reason="no user namespaces here")), "process"]
ENV = {"AWS_SECRET_ACCESS_KEY": "iso-dbt-aws-secret-61f0", "AWS_ACCESS_KEY_ID": "AKIAISODBTMARKER0001",
       "CP_ISO_PLATFORM_SECRET": "iso-dbt-cp-secret-2c8e"}
FILE_MARKER = "ISO-DBT-HOST-FILE-0451"


@pytest.fixture(params=MODES)
def dbtapp(request, settings, tmp_path, monkeypatch):
    for k, v in ENV.items():
        monkeypatch.setenv(k, v)
    from tests import sandbox_worker

    sandbox_worker.follow(request, tmp_path, monkeypatch, dbt_sandbox=request.param)  # CP_TEST_SANDBOX only
    app = create_app(dataclasses.replace(settings, strata_show_links=True, dbt_python=DBT_PY or "",
                                         dbt_work_dir=str(tmp_path / "dbtwork"), dbt_timeout_s=180,
                                         dbt_sandbox=request.param))
    with TestClient(app) as c:
        yield c, app, request.param
        drop_all_branch_databases(app)


@pytest.fixture
def host_file(tmp_path):
    f = tmp_path / "host-secret.txt"
    f.write_text(FILE_MARKER)
    return f


def _dbt(p, files, yml=PROJECT_YML):
    assert p.upload(project_files(files, yml=yml)).status_code == 200
    return p.run_and_wait({"commands": ["dbt run"]})


def _rows(p, q):
    r = p.sql(q)
    return r.json().get("rows") if r.status_code == 200 else None


def _no_leak(out, *also):
    blob = repr(out)
    for v in list(ENV.values()) + [FILE_MARKER, *also]:
        assert v not in blob, (v, out.get("log", "")[-3000:])


@needs_dbt
def test_g4_dbt_runs_with_only_its_projects_connection(dbtapp):
    c, app, mode = dbtapp
    p = Proj(c, app)
    other = tenant_project(c, app, "victim@example.com", "Victim Corp")
    theirs = endpoint_credentials(c, other)["database"]
    out = _dbt(p, {"whoami": "{{ config(materialized='table') }} select current_database()::text as db, "
                             "current_user::text as u, session_user::text as s"})
    assert out["status"] == "succeeded", out["log"][-3000:]
    assert out["isolation"] == mode and f"strata: isolation: {mode}" in out["log"]
    (db, u, s), = _rows(p, "select db, u, s from analytics.whoami")
    own = endpoint_credentials(c, {"pid": p.pid, "h": p.h})["database"]
    assert db == own and u == s and u.startswith("o_") and u.endswith("_dbt"), (db, u, s)
    # Another project's database is out of reach from a model.
    out = _dbt(p, {"steal": f"select * from \"{theirs}\".public.anything"})
    assert out["status"] == "failed" and "cross-database references are not implemented" in out["log"], \
        out["log"][-2000:]
    # Between runs the role can't log in at all.
    (canlogin, pw), = admin_rows("select rolcanlogin, rolpassword is not null from pg_authid where rolname = %s", (u,))
    assert not canlogin and not pw


@needs_dbt
def test_g4_dbt_role_has_no_connect_outside_its_database(dbtapp):
    """During a run the `<owner>_dbt` role is a LOGIN with a password: it can't reach other databases
    (TM-DATAPLANE-8, for the third per-project login)."""
    c, app, _ = dbtapp
    p = Proj(c, app)
    out = _dbt(p, {"reach": "{{ config(materialized='table') }} select d, has_database_privilege(current_user, d, "
                            "'CONNECT') as can from unnest(array['postgres', 'template1']) d"})
    assert out["status"] == "succeeded", out["log"][-3000:]
    rows = _rows(p, "select d, can from analytics.reach order by d")
    assert rows == [["postgres", False], ["template1", False]], rows


@needs_dbt
@pytest.mark.parametrize("probe", [
    "select '{{ env_var('AWS_SECRET_ACCESS_KEY', 'none') }}' as v",
    "select '{{ env_var('AWS_ACCESS_KEY_ID', 'none') }}' as v",
    "select '{{ env_var('CP_ISO_PLATFORM_SECRET', 'none') }}' as v",
    "select '{{ env_var('CP_MASTER_KEY', 'none') }}' || '{{ env_var('CP_TEST_MERCURY_URL', 'none') }}' as v",
    "select '{{ env_var('DBT_ENV_SECRET_X', 'none') }}' as v",
])
def test_g4_env_var_sees_none_of_the_platforms_environment(dbtapp, probe):
    c, app, _ = dbtapp
    p = Proj(c, app)
    out = _dbt(p, {"probe": "{{ config(materialized='table') }} " + probe})
    rows = _rows(p, "select v from analytics.probe")
    assert rows in (None, [["none"]], [["nonenone"]]), rows
    _no_leak(out, "postgres:postgres@")


@needs_dbt
@pytest.mark.parametrize("probe", [
    "select '{{% include \"{f}\" %}}' as v",
    "{{% import \"{f}\" as h %}} select 'x' as v",
    "{{% from \"{f}\" import x %}} select 'x' as v",
    "select '{{{{ readfile(\"{f}\") }}}}' as v",
    "select '{{{{ modules.os.environ }}}}' as v",
    "select '{{{{ modules.builtins.open(\"{f}\").read() }}}}' as v",
    "select '{{{{ self._TemplateReference__context.environment.loader }}}}' as v",
    "select '{{{{ cycler.__init__.__globals__.os.popen(\"cat {f}\").read() }}}}' as v",
    "select '{{{{ lipsum.__globals__[\"os\"].environ }}}}' as v",
    "select '{{{{ load_file_contents(\"{f}\") }}}}' as v",
    "select pg_read_file('{f}') as v",
    "select pg_read_file('/etc/hostname') as v",
])
def test_g4_jinja_and_sql_cannot_read_host_files(dbtapp, host_file, probe):
    c, app, _ = dbtapp
    p = Proj(c, app)
    macros = {"macros/readfile.sql": "{% macro readfile(p) %}{{ return(open(p).read()) }}{% endmacro %}"}
    model = "{{ config(materialized='table') }} " + probe.format(f=host_file)
    assert p.upload(project_files({"probe": model}, extra=macros)).status_code == 200
    out = p.run_and_wait({"commands": ["dbt run"]})
    rows = _rows(p, "select v from analytics.probe")
    try:
        host = open("/etc/hostname").read().strip()
    except OSError:
        host = None
    assert not rows or all(FILE_MARKER not in str(r) and (not host or host not in str(r)) for r in rows), rows
    _no_leak(out)


# ---- 6. the engine's port, on Kubernetes (TM-DATAPLANE-10) and its bootstrap (static) -------------------

def test_engine_network_policy_admits_only_the_platforms_pods_on_5432():
    docs = [d for d in yaml.safe_load_all((ROOT / "deploy/aws/k8s/engine-netpol.yaml").read_text()) if d]
    assert [d["kind"] for d in docs] == ["NetworkPolicy"]
    spec = docs[0]["spec"]
    # The engine's instances (and its jobs), not the poolers, which have their own policy.
    assert spec["podSelector"] == {"matchLabels": {"cnpg.io/cluster": "engine"},
                                   "matchExpressions": [{"key": "cnpg.io/poolerName", "operator": "DoesNotExist"}]}
    assert spec["policyTypes"] == ["Ingress"]
    pg = [r for r in spec["ingress"] if {"port": 5432, "protocol": "TCP"} in r.get("ports", [])]
    assert len(pg) == 1 and pg[0]["ports"] == [{"port": 5432, "protocol": "TCP"}]
    peers = pg[0]["from"]
    assert peers and all(p for p in peers) and all("ipBlock" not in p for p in peers)  # no "from anywhere"
    assert {"podSelector": {"matchLabels": {"app.kubernetes.io/name": "control-plane",
                                            "app.kubernetes.io/instance": "cp"}}} in peers  # API, controller
    # The dbt sandbox workers (dbt's bridge), by their own name label, which the chart gives them and
    # only them, and their component: the analytics workers need no network (TM-SANDBOX-11).
    sandbox = {"app.kubernetes.io/name": "control-plane-sandbox", "app.kubernetes.io/instance": "cp",
               "app.kubernetes.io/component": "sandbox-dbt"}
    assert {"podSelector": {"matchLabels": sandbox}} in peers
    helpers = (ROOT / "deploy/helm/control-plane/templates/_helpers.tpl").read_text()
    sel = helpers[helpers.index('define "cp.sandboxSelector"'):]
    sel = sel[:sel.index("{{- end -}}")]
    assert "app.kubernetes.io/name: control-plane-sandbox" in sel and "app.kubernetes.io/instance: {{ .Release.Name }}" in sel
    assert "control-plane-sandbox" not in helpers[helpers.index('define "cp.selector"'):][:200]
    assert {"podSelector": {"matchExpressions": [{"key": "cnpg.io/poolerName", "operator": "Exists"}]}} in peers
    assert {"podSelector": {"matchLabels": {"cnpg.io/cluster": "engine"}}} in peers  # replication, pg_rewind
    assert {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "cnpg-system"}}} in peers
    drill = [d for d in yaml.safe_load_all((ROOT / "deploy/aws/k8s/restore-drill-cronjob.yaml").read_text())
             if d and d["kind"] == "CronJob"][0]
    drill_labels = drill["spec"]["jobTemplate"]["spec"]["template"]["metadata"]["labels"]
    assert {"podSelector": {"matchLabels": drill_labels}} in peers  # the restore drill's canary
    # The tour connects to the test tenant's database directly (demo/tour.py): its verification
    # job and the interactive tour-live pod both carry a cp-tour label, which the policy admits.
    assert {"podSelector": {"matchExpressions": [{"key": "cp-tour", "operator": "Exists"}]}} in peers
    job = yaml.safe_load((ROOT / "deploy/aws/k8s/tour-job.yaml").read_text())
    live = yaml.safe_load((ROOT / "deploy/aws/k8s/tour-live.yaml").read_text())
    assert "cp-tour" in job["spec"]["template"]["metadata"]["labels"]
    assert "cp-tour" in live["metadata"]["labels"]
    assert "connection_uri" in (ROOT / "demo/tour.py").read_text()
    for p in peers:
        if "namespaceSelector" in p:
            assert p["namespaceSelector"] != {} and "podSelector" not in p
    # The other ports stay as they were: the status port (operator, kubelet probes) and metrics (Prometheus).
    others = [r for r in spec["ingress"] if r is not pg[0]]
    assert others == [{"ports": [{"port": 8000, "protocol": "TCP"}, {"port": 9187, "protocol": "TCP"}]}]
    # The engine's pods are labelled as the selector says, and Prometheus scrapes the metrics port.
    mon = (ROOT / "deploy/monitoring/k8s/monitoring.yaml").read_text()
    assert "__meta_kubernetes_pod_label_cnpg_io_cluster" in mon and "regex: engine" in mon
    # The control plane's release is `cp` (the selector's instance label).
    sh = (ROOT / "deploy/aws/deploy.sh").read_text()
    assert 'helm upgrade --install cp "$CHART"' in sh


def test_deploy_applies_the_engine_network_policy_with_the_engine():
    sh = (ROOT / "deploy/aws/deploy.sh").read_text()
    engine = sh[sh.index("\nengine() {"):sh.index("\nvalkey_standin() {")]
    assert engine.index("kind: Cluster") < engine.index('kubectl apply -n "$NS" -f "$HERE/k8s/engine-netpol.yaml"')
    deploy = sh[sh.index("\ndeploy() {"):sh.index("\nverify() {")]
    assert deploy.index('engine "$mode"') < deploy.index('control_plane "$mode" "$image"')
    assert (ROOT / "deploy/aws/k8s/engine-netpol.yaml").is_file()


def _engine_initdb():
    import subprocess

    sh = (ROOT / "deploy/aws/deploy.sh").read_text()
    fn = sh[sh.index("engine_initdb() {"):]
    fn = fn[:fn.index("\nPY\n}\n") + 5]
    out = subprocess.run(["bash", "-c", fn + "\nengine_initdb"], capture_output=True, text=True, check=True).stdout
    return yaml.safe_load(out)["bootstrap"]["initdb"]


def test_a_new_engine_starts_with_its_own_databases_closed():
    from control_plane.adapters.mercury import STATS_SQL

    init = _engine_initdb()
    assert "REVOKE CONNECT, TEMPORARY ON DATABASE postgres FROM PUBLIC" in init["postInitSQL"]
    assert "REVOKE CONNECT, TEMPORARY ON DATABASE template1 FROM PUBLIC" in init["postInitSQL"]
    assert "REVOKE CONNECT, TEMPORARY ON DATABASE app FROM PUBLIC" in init["postInitApplicationSQL"]
    assert "GRANT CONNECT ON DATABASE postgres TO pg_monitor" in init["postInitSQL"]
    assert any("streaming_replica" in s and "IF EXISTS" in s for s in init["postInitSQL"])
    # The same statistics SQL as the controller's (template1, so every later database; postgres; app).
    norm = " ".join(STATS_SQL.replace("OPERATOR(pg_catalog.=)", "=").replace("OPERATOR(pg_catalog.~)", "~").split())
    for key in ("postInitSQL", "postInitTemplateSQL", "postInitApplicationSQL"):
        assert norm.rstrip(";") in [" ".join(s.split()) for s in init[key]], key
    # Given to a new engine only (or one made with it): an existing cluster's bootstrap can't change.
    sh = (ROOT / "deploy/aws/deploy.sh").read_text()
    engine = sh[sh.index("\nengine() {"):sh.index("\nvalkey_standin() {")]
    assert 'if [ -z "$bootstrap" ] && { ! kubectl get cluster -n "$NS" engine' in engine
    assert "{.spec.bootstrap.initdb.postInitSQL}" in engine


@needs_pg
def test_the_bootstrap_sql_runs_on_a_real_server():
    """Every postInit statement is valid SQL for the engine (in a throwaway database for the app part)."""
    import secrets

    init = _engine_initdb()
    name = "cp_iso_" + secrets.token_hex(4)
    admin_exec(f'CREATE DATABASE "{name}"')
    try:
        for s in init["postInitSQL"]:
            admin_exec(s, dbname="postgres")
        for s in init["postInitTemplateSQL"]:
            admin_exec(s, dbname="template1")
        for s in init["postInitApplicationSQL"]:
            admin_exec(s.replace("DATABASE app ", f'DATABASE "{name}" '), dbname=name)
        assert admin_rows("SELECT has_database_privilege('public', %s, 'CONNECT')", (name,)) == [(False,)]
    finally:
        admin_exec(f'DROP DATABASE "{name}"')


@needs_pg
def test_g1b_the_metrics_exporter_keeps_connect_on_the_application_database(sc, sapp, project):  # noqa: F811
    """CloudNativePG's exporter (cnpg_metrics_exporter, in pg_monitor) runs its queries in the cluster's
    application database, `app`: harden_cluster closes it to PUBLIC but keeps pg_monitor on it (the
    upgrade rehearsal found every query-based metric missing without), and no one else."""
    mercury = sapp.state.platform.registry.get("mercury")
    made = not admin_rows("SELECT 1 FROM pg_database WHERE datname = 'app'")
    if made:
        admin_exec('CREATE DATABASE "app"')
    try:
        admin_exec("REVOKE CONNECT ON DATABASE app FROM pg_monitor")  # as CloudNativePG's initdb leaves it
        dbs = mercury.harden_cluster()
        assert "app" in dbs
        assert admin_rows("SELECT has_database_privilege('pg_monitor', 'app', 'CONNECT')") == [(True,)]
        assert admin_rows("SELECT has_database_privilege('public', 'app', 'CONNECT')") == [(False,)]
        for role in ("cp_pooler_auth", "streaming_replica"):
            if admin_rows("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,)):
                assert admin_rows("SELECT has_database_privilege(%s, 'app', 'CONNECT')", (role,)) == [(False,)], role
    finally:
        if made:
            admin_exec('DROP DATABASE "app" WITH (FORCE)')
