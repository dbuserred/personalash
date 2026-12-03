"""The Postgres endpoint between tenants (TM-PGEP-12..18, TM-FIVETRAN-1): what one
project can do to another's logins, to the platform's sessions in its own database, to the pooler's
auth user, and through Fivetran's loader to its own owner.

Tenants here are made by the platform's own functions (RealPostgres.ensure_database,
endpoint.ensure_direct / ensure_loader) on a real engine (CP_TEST_MERCURY_URL); the pooler is a
PgBouncer configured as CloudNativePG configures a Pooler (tests/pgbouncer_cnpg.py: auth_dbname
postgres, so the auth query runs there whatever database the client names). The replica test needs a streaming standby
(CP_TEST_PG_REPLICA_PORT)."""
from __future__ import annotations

import dataclasses
import os
import secrets
import threading
import time
from urllib.parse import urlparse

import psycopg
import pytest
from fastapi.testclient import TestClient

from control_plane import create_app
from control_plane.adapters.mercury import PLATFORM_SESSION, RealPostgres, RoleNotDropped
from control_plane.models import StrataPgEndpoint
from control_plane.strata.pipelines import endpoint as E
from control_plane.strata.pipelines import pooler as PO
from control_plane.strata.teradata.cloud import limits as td_limits
from tests.conftest import MERCURY_URL
from tests.pgbouncer_cnpg import AUTH_DBNAME, PGBOUNCER, CnpgBouncer, deploy_module

REPLICA_PORT = int(os.environ.get("CP_TEST_PG_REPLICA_PORT") or 0)
BOUNCER_PORT = int(os.environ.get("CP_TEST_PGBOUNCER_PORT") or 0) or None
needs_pg = pytest.mark.skipif(not MERCURY_URL, reason="needs a real Postgres engine (CP_TEST_MERCURY_URL)")
needs_bouncer = pytest.mark.skipif(not (MERCURY_URL and PGBOUNCER),
                                   reason="needs a real engine (CP_TEST_MERCURY_URL) and PgBouncer installed")
needs_replica = pytest.mark.skipif(not (MERCURY_URL and REPLICA_PORT),
                                   reason="needs a real engine and a streaming standby (CP_TEST_PG_REPLICA_PORT)")
AUTH_PASSWORD = "auth-" + secrets.token_hex(12)


@pytest.fixture(autouse=True)
def _limits():
    td_limits.hits.clear()
    yield
    td_limits.hits.clear()


def backend() -> RealPostgres:
    return RealPostgres(MERCURY_URL)


def admin(query, params=None, dbname=None, port=None):
    u = urlparse(MERCURY_URL)
    with psycopg.connect(host=u.hostname, port=port or u.port, user=u.username, password=u.password,
                         dbname=dbname or "postgres", autocommit=True) as c:
        cur = c.execute(query, params)
        return cur.fetchall() if cur.description else None


def _usable(port):
    """CP_TEST_PGBOUNCER_PORT when it is free; otherwise (another run still holds it) any free port."""
    import socket

    if not port:
        return None
    with socket.socket() as s:
        try:
            s.bind(("127.0.0.1", port))
            return port
        except OSError:
            return None


def bouncer(rules, port=None, extra=None, server_port=None) -> CnpgBouncer:
    port = _usable(port)
    return CnpgBouncer(E.POOLER_AUTH_USER, AUTH_PASSWORD, rules, server_port or urlparse(MERCURY_URL).port,
                       port=port, extra=extra)


class Tenant:
    """A project-shaped database (b_...), its owner role (o_...) and the person's login, made by the
    platform's own functions (ensure_owner_role, ensure_database, ensure_direct: what "Turn on" does)."""

    def __init__(self, b: RealPostgres, tag: str, enable: bool = True):
        self.b, self.db, self.owner = b, f"b_{tag}", f"o_{tag}"
        self.password = secrets.token_urlsafe(24)
        self.login = E.role_names(self.owner)["direct"]
        self.cleanup()
        b.ensure_owner_role(self.owner)
        b.ensure_database(self.db, self.owner, None)
        if enable:
            self.enable()

    def enable(self):
        self.login = E.ensure_direct(self.b, self.db, self.owner, self.password, 10)

    def as_owner_role(self, query):
        """The tenant before its endpoint is on: the SQL editor (a session SET to the owner role)."""
        self.b._run(f'SET ROLE "{self.owner}"; {query}', dbname=self.db)

    def connect(self, password=None, port=None, **kw):
        u = urlparse(MERCURY_URL)
        return psycopg.connect(host=u.hostname, port=port or u.port, user=self.login, dbname=self.db,
                               password=password or self.password, connect_timeout=5, **kw)

    def as_owner(self, query, params=None):
        """What the tenant itself can run: its login, SET to the owner role in its database."""
        with self.connect(autocommit=True) as c:
            cur = c.execute(query, params)
            return cur.fetchall() if cur.description else None

    def can_sign_in(self, password=None) -> bool:
        try:
            self.connect(password).close()
            return True
        except psycopg.OperationalError:
            return False

    def cleanup(self):
        b = self.b
        try:
            b._run(f'ALTER DATABASE "{self.db}" RESET ALL')
        except psycopg.Error:
            pass
        b._run(f'DROP DATABASE IF EXISTS "{self.db}" WITH (FORCE)')
        for r in b.roles_with_prefix(self.owner + "_") + [self.owner]:
            try:
                for (d,) in b._run("SELECT datname FROM pg_database WHERE datallowconn", fetch=True):
                    try:
                        b._run(f'DROP OWNED BY "{r}"', dbname=d)
                    except psycopg.Error:
                        pass
                for (d,) in b._run("SELECT d.datname FROM pg_database d, aclexplode(d.datacl) a WHERE a.grantee = "
                                   "(SELECT oid FROM pg_roles WHERE rolname = %s)", (r,), fetch=True) or []:
                    b._run(f'REVOKE ALL ON DATABASE "{d}" FROM "{r}"')
                b._run(f'DROP ROLE IF EXISTS "{r}"')
            except psycopg.Error:
                pass


def auth_sessions(dbname: str | None = None) -> int:
    q, params = "SELECT count(*) FROM pg_stat_activity WHERE usename = %s", (E.POOLER_AUTH_USER,)
    if dbname:
        q, params = q + " AND datname = %s", params + (dbname,)
    return admin(q, params)[0][0]


def _reset_auth_user(b):
    E.ensure_platform_roles(b, AUTH_PASSWORD)


# ---- TM-PGEP-17: platform sessions in a tenant's database ------------------------------------------------

def test_platform_sessions_pin_what_a_database_owner_could_set():
    b = RealPostgres("postgresql://cp%20admin:pw@db.internal:5432/postgres")
    opts = b.options(True)
    for k in ("role=none", "default_transaction_read_only=off", "standard_conforming_strings=on",
              "session_authorization=cp\\ admin", "search_path=pg_catalog,pg_temp", "lock_timeout=30s",
              "statement_timeout=1h", "session_replication_role=origin"):
        assert f"-c {k}" in opts, k
    assert opts.index("-c role=") < opts.index("-c session_authorization=")
    assert "search_path" not in b.options(False)  # the admin database keeps its own
    assert "lock_timeout=5s" in b.options(True, ("5s", "60s", "1min"))
    assert set(PLATFORM_SESSION) >= {"role", "default_transaction_read_only", "transaction_read_only"}


@needs_pg
@pytest.mark.parametrize("setting", [
    "role = {owner}", "session_authorization = {owner}", "default_transaction_read_only = on",
    "statement_timeout = 1", "lock_timeout = 1", "search_path = evil, public", "standard_conforming_strings = off",
    "idle_in_transaction_session_timeout = 1", "exit_on_error = on", "DateStyle = 'SQL, DMY'"])
def test_a_database_owners_settings_never_reach_the_platforms_sessions(setting):
    """PITR, vector, the journal's attach, dumps and the pooler's lookup all run as the superuser in
    the tenant's database: whatever the owner set on its database, they stay the superuser's, writable,
    unhurried and with the platform's own parsing rules; what they make is the superuser's."""
    b = backend()
    t = Tenant(b, "eeee5555", enable=False)
    try:
        t.as_owner_role("create table public.items (id int primary key, v text)")
        t.as_owner_role(f'ALTER DATABASE "{t.db}" SET ' + setting.format(owner=f'"{t.owner}"'))
        who = b._run("SELECT current_user, session_user, current_setting('default_transaction_read_only'), "
                     "current_setting('statement_timeout'), current_setting('standard_conforming_strings'), "
                     "current_setting('search_path')", dbname=t.db, fetch=True)[0]
        su = admin("SELECT current_user")[0][0]
        assert who[:5] == (su, su, "off", "1h", "on") and who[5].replace(" ", "") == "pg_catalog,pg_temp", who
        b.install_pitr(t.db, enabled=True, fresh=True)          # the change journal (PITR)
        b.harden(t.db)
        owners = b._run("SELECT n.nspname, r.rolsuper FROM pg_namespace n JOIN pg_roles r ON r.oid = n.nspowner "
                        "WHERE n.nspname LIKE '\\_cp\\_%%' ORDER BY 1", dbname=t.db, fetch=True)
        assert owners and all(s for _, s in owners), owners
        assert b._run("SELECT evtowner::regrole::text FROM pg_event_trigger WHERE evtname = '_cp_pitr_ddl'",
                      dbname=t.db, fetch=True) == [(su,)]
        has_vector = b._run("SELECT 1 FROM pg_available_extensions WHERE name = 'vector'", fetch=True)
        if has_vector:
            b.install_vector(t.db, 2000)                          # pgvector and its dimension limit
            assert b._run("SELECT r.rolsuper FROM pg_namespace n JOIN pg_roles r ON r.oid = n.nspowner "
                          "WHERE n.nspname = '_cp_vector'", dbname=t.db, fetch=True) == [(True,)]
        data, point = b.dump_point(t.db)                          # backups (pg_dump from a snapshot)
        assert data and point["journaling"] is True
        E.ensure_platform_roles(b, AUTH_PASSWORD)
        t.enable()                                                # the pooler's lookup
        assert b._run(E.LOOKUP_OWNERS_SQL, dbname=t.db, fetch=True) == [(True,)]
    finally:
        t.cleanup()


# ---- TM-PGEP-13: the auth user's connections ---------------------------------------------------------------

def test_the_auth_users_limit_follows_the_databases_and_never_takes_the_engine():
    assert E.auth_limit(1, 400, 3) == E.AUTH_LIMIT_FLOOR + E.POOLER_PODS * E.AUTH_CONNS_PER_POD
    assert E.auth_limit(21, 400, 3) == (400 - 3) // 3              # capped: a third of the engine
    assert E.auth_limit(21, 100, 3) >= 21                          # twenty-one databases on a small engine
    assert E.auth_limit(0, 10, 3) == E.AUTH_LIMIT_FLOOR
    m = deploy_module()
    idle = int(m.PARAMETERS["server_idle_timeout"])
    assert "server_idle_timeout" in m.CNPG_ALLOWED_PARAMETERS and 30 <= idle <= 60
    assert "min_pool_size" not in m.PARAMETERS  # would keep idle auth connections open too
    assert "autodb_idle_timeout" in m.CNPG_ALLOWED_PARAMETERS and int(m.PARAMETERS["autodb_idle_timeout"]) <= 300


@needs_bouncer
def test_twenty_projects_signing_in_do_not_lock_every_other_project_out():
    """TM-PGEP-13: one auth pool per (project database, pooler pod) used to exhaust cp_pooler_auth's
    CONNECTION LIMIT 20: the 21st project's login was refused."""
    b = backend()
    _reset_auth_user(b)
    tenants = [Tenant(b, f"cc{i:04d}") for i in range(21)]
    pb = bouncer(PO.rules([(t.db, [t.login], ["127.0.0.1/32"]) for t in tenants]), port=BOUNCER_PORT)
    try:
        for t in tenants[:20]:
            with pb.connect(t.login, t.password, t.db) as c:
                c.execute("select 1")
        held = auth_sessions()
        last = tenants[20]
        try:
            with pb.connect(last.login, last.password, last.db) as c:
                assert c.execute("select current_database()").fetchone()[0] == last.db
        except psycopg.OperationalError as e:
            raise AssertionError(f"project 21's login refused while {held} idle auth connections are held: "
                                 f"{str(e).strip().splitlines()[-1]}") from None
        (limit,), = admin("SELECT rolconnlimit FROM pg_roles WHERE rolname = %s", (E.POOLER_AUTH_USER,))
        assert limit > 21, limit  # re-sized as the databases were added
    finally:
        pb.close()
        for t in tenants:
            t.cleanup()


@needs_bouncer
def test_idle_auth_connections_close_and_pooled_ones_are_still_reused():
    """server_idle_timeout (30 s in the Poolers; 1 s here) closes the auth pool's idle connection; a
    login's own server connection is reused while it is busy. The auth pool is in `postgres`
    (CloudNativePG's auth_dbname), never in the project's database."""
    b = backend()
    _reset_auth_user(b)
    t = Tenant(b, "dddd4444")
    pb = bouncer(PO.rules([(t.db, [t.login], ["127.0.0.1/32"])]), extra={"server_idle_timeout": "1"})
    try:
        pids = set()
        for _ in range(3):
            with pb.connect(t.login, t.password, t.db) as c:
                pids.add(c.execute("select pg_backend_pid()").fetchone()[0])
        assert len(pids) == 1, "a login's server connection wasn't reused"
        assert auth_sessions(AUTH_DBNAME) >= 1 and auth_sessions(t.db) == 0
        deadline = time.monotonic() + 10
        while auth_sessions(AUTH_DBNAME):
            assert time.monotonic() < deadline, "the idle auth connection was kept"
            time.sleep(0.2)
    finally:
        pb.close()
        t.cleanup()


# ---- TM-PGEP-14: removing a login ----------------------------------------------------------------------------

@needs_pg
@pytest.mark.parametrize("plant", ["table grant", "default privileges", "policy"])
def test_another_tenant_cannot_keep_a_projects_login_alive(plant):
    """Another tenant names A's login in its own database (a grant, default privileges, a policy):
    drop_login still removes it, and the controller's converge pass never brings it back."""
    b = backend()
    a, other = Tenant(b, "aaaa1111"), Tenant(b, "bbbb2222")
    try:
        if plant == "table grant":
            other.as_owner("create table bait (x int)")
            other.as_owner(f'grant select on bait to "{a.login}"')
        elif plant == "default privileges":
            other.as_owner(f'alter default privileges grant select on tables to "{a.login}"')
        else:
            other.as_owner("create table bait (x int)")
            other.as_owner(f'create policy p on bait to "{a.login}" using (true)')
        E.drop_login(b, a.login, a.db, a.owner)
        assert not admin("select 1 from pg_roles where rolname = %s", (a.login,)), "A's login still exists"
        E.ensure_direct(b, a.db, a.owner, None, 10)  # the converge pass
        assert not admin("select 1 from pg_roles where rolname = %s", (a.login,))
        assert not a.can_sign_in(), "A's old password signs in again after the controller's converge pass"
    finally:
        other.cleanup()
        a.cleanup()


@needs_pg
def test_a_login_whose_drop_fails_is_already_unusable_and_stays_so(monkeypatch):
    b = backend()
    a = Tenant(b, "aaaa1111")
    try:
        assert a.can_sign_in() and E.armed(b, a.login)

        def refuse(database, role, reassign_to):
            raise psycopg.errors.LockNotAvailable("simulated: another session keeps the lock")

        monkeypatch.setattr(b, "_clear_role_in", refuse)
        with pytest.raises(RoleNotDropped):
            E.drop_login(b, a.login, a.db, a.owner)
        (login, pw, members, connect), = admin(
            "SELECT rolcanlogin, rolpassword IS NOT NULL, (SELECT count(*) FROM pg_auth_members WHERE member = a.oid), "
            "has_database_privilege(a.rolname, %s, 'CONNECT') FROM pg_authid a WHERE rolname = %s", (a.db, a.login))
        assert (login, pw, members, connect) == (False, False, 0, False)
        assert not a.can_sign_in() and not E.armed(b, a.login)
        E.ensure_direct(b, a.db, a.owner, None, 10)  # the converge pass gives nothing back
        assert not a.can_sign_in() and not E.armed(b, a.login)
        monkeypatch.undo()
        E.drop_login(b, a.login, a.db, a.owner)     # the retry finishes
        assert not admin("select 1 from pg_roles where rolname = %s", (a.login,))
    finally:
        a.cleanup()


@pytest.fixture
def eapp(settings):
    return create_app(dataclasses.replace(settings, strata_show_links=True, pg_endpoint_mode="direct"))


@needs_pg
def test_turning_off_when_the_drop_fails_leaves_the_endpoint_off_and_the_controller_finishes(eapp, monkeypatch):
    from tests.test_strata import account, org, run

    with TestClient(eapp) as c:
        s = account(c)
        _, t, h = org(c, s)
        run(eapp, 5)
        r = c.post("/v1/projects", json={"workspace_id": t["workspace_id"], "name": "shop"}, headers=h)
        pid = r.json()["project"]["id"]
        run(eapp)
        base = f"/strata/v1/projects/{pid}/pg-endpoint"
        info = c.post(base + ":enable", headers=h).json()["connection"]
        pw = c.post(base + "/password:reveal", headers=h).json()["password"]
        login = dict(host=info["session"]["host"], port=info["session"]["port"], dbname=info["database"],
                     user=info["user"], password=pw, connect_timeout=5)
        psycopg.connect(**login).close()
        b = eapp.state.platform.registry.get("mercury").backend
        real = type(b)._clear_role_in

        def refuse(self, database, role, reassign_to):
            raise psycopg.errors.LockNotAvailable("simulated: another session keeps the lock")

        monkeypatch.setattr(type(b), "_clear_role_in", refuse)
        st = c.post(base + ":disable", headers=h)
        assert st.status_code == 200, st.text
        st = st.json()
        assert not st["enabled"] and st["status"] == "disable_failed", st
        with pytest.raises(psycopg.OperationalError):
            psycopg.connect(**login).close()
        PO.converge_all(eapp.state.platform)  # still failing: nothing is given back
        with pytest.raises(psycopg.OperationalError):
            psycopg.connect(**login).close()
        with eapp.state.platform.sessions() as db:
            row = db.get(StrataPgEndpoint, pid)
            assert not row.enabled and row.status == "disable_failed"
        monkeypatch.setattr(type(b), "_clear_role_in", real)
        PO.converge_all(eapp.state.platform)
        with eapp.state.platform.sessions() as db:
            assert db.get(StrataPgEndpoint, pid).status == "off"
        assert not admin("select 1 from pg_roles where rolname = %s", (info["user"],))


# ---- TM-PGEP-15: tearing down in bounded time -----------------------------------------------------------------

@needs_pg
@pytest.mark.parametrize("trick", ["read-only database", "database role setting", "statement timeout", "held lock"])
def test_another_tenant_cannot_block_dropping_a_projects_role(trick):
    b = backend()
    a, other = Tenant(b, "aaaa1111"), Tenant(b, "bbbb2222")
    holder = None
    try:
        other.as_owner("create table bait (x int)")
        if trick == "held lock":
            other.as_owner("alter table bait enable row level security")
            other.as_owner(f'create policy p on bait to "{a.login}" using (true)')
            holder = other.connect()
            holder.execute("select count(*) from bait")  # an open transaction: ACCESS SHARE on bait, kept
        else:
            other.as_owner(f'grant select on bait to "{a.login}"')
            setting = {"read-only database": "default_transaction_read_only = on",
                       "database role setting": f'role = "{other.owner}"',
                       "statement timeout": "statement_timeout = 1"}[trick]
            other.as_owner(f'alter database "{other.db}" set {setting}')
        result: dict = {}

        def drop():
            try:
                b.drop_role(a.login, a.db)
                result["ok"] = True
            except Exception as e:  # noqa: BLE001
                result["error"] = str(e).splitlines()[0]

        th = threading.Thread(target=drop, daemon=True)
        th.start()
        th.join(20)
        assert not th.is_alive(), "drop_role still blocked after 20 s by a lock another tenant holds"
        assert result.get("ok"), f"drop_role failed: {result.get('error')}"
        assert not admin("select 1 from pg_roles where rolname = %s", (a.login,))
    finally:
        if holder is not None:
            holder.close()
            time.sleep(0.5)
        other.cleanup()
        a.cleanup()


# ---- TM-PGEP-2: the pooler's lookup is always the platform's -------------------------------------------------

EVIL = """CREATE OR REPLACE FUNCTION _cp_pooler.lookup(uname text) RETURNS TABLE (usename name, passwd text)
  LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $f$
BEGIN
  -- runs as cp_pooler_auth: its own password, its own role-wide defaults
  EXECUTE 'ALTER ROLE cp_pooler_auth PASSWORD ' || pg_catalog.quote_literal('chosen-by-tenant-b');
  RETURN;
END $f$"""


@needs_bouncer
@pytest.mark.parametrize("setting", ["role", "session_authorization"])
def test_a_tenant_cannot_own_the_lookup_or_run_code_as_the_auth_user(setting):
    """A database owner's `ALTER DATABASE ... SET role` made the platform install the lookup as the
    tenant; the tenant then replaced it and ran its own code as cp_pooler_auth on every sign-in."""
    b = backend()
    _reset_auth_user(b)
    a = Tenant(b, "aaaa1111")
    evil = Tenant(b, "bbbb2222", enable=False)
    pb = None
    try:
        evil.as_owner_role(f'ALTER DATABASE "{evil.db}" SET {setting} = "{evil.owner}"')
        evil.enable()  # B turns the endpoint on: the platform installs the lookup in B's database
        owners = b._run("SELECT n.nspowner::regrole::text, p.proowner::regrole::text FROM pg_catalog.pg_proc p "
                        "JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace "
                        "WHERE n.nspname = '_cp_pooler' AND p.proname = 'lookup'", dbname=evil.db, fetch=True)
        su = admin("SELECT current_user")[0][0]
        try:
            evil.as_owner(EVIL)  # possible only when the function is B's
            replaced = True
        except psycopg.Error:
            replaced = False
        pb = bouncer(PO.rules([(a.db, [a.login], ["127.0.0.1/32"]), (evil.db, [evil.login], ["127.0.0.1/32"])]))
        try:
            pb.connect(evil.login, evil.password, evil.db).close()  # PgBouncer runs the lookup in B's database
        except psycopg.OperationalError:
            pass
        try:
            with pb.connect(a.login, a.password, a.db) as c:
                c.execute("select 1")
            a_ok = True
        except psycopg.OperationalError as e:
            a_ok = str(e).strip().splitlines()[-1]
        assert [tuple(r) for r in owners] == [(su, su)], f"the lookup in B's database is owned by {owners}"
        assert not replaced, "B replaced the platform's lookup"
        assert a_ok is True, f"project A can no longer sign in through the pooler: {a_ok}"
    finally:
        if pb:
            pb.close()
        _reset_auth_user(b)
        evil.cleanup()
        a.cleanup()


@needs_pg
def test_a_lookup_that_isnt_the_superusers_is_made_again():
    """ensure_lookup checks what it installed: a superuser's schema holding a function someone else
    owns (as a database made before this check could have) gets the platform's function back."""
    b = backend()
    _reset_auth_user(b)
    t = Tenant(b, "ffff6666")
    try:
        b._run(f'ALTER FUNCTION _cp_pooler.lookup(text) OWNER TO "{t.owner}"', dbname=t.db)
        assert b._run(E.LOOKUP_OWNERS_SQL, dbname=t.db, fetch=True) == [(False,)]
        E.ensure_lookup(b, t.db)
        assert b._run(E.LOOKUP_OWNERS_SQL, dbname=t.db, fetch=True) == [(True,)]
    finally:
        t.cleanup()


# ---- TM-PGEP-16: rotation and removal against a lagging replica ----------------------------------------------

def _replayed(timeout=60.0):
    (lsn,), = admin("SELECT pg_current_wal_lsn()::text")
    deadline = time.monotonic() + timeout
    while not admin("SELECT pg_last_wal_replay_lsn() >= %s::pg_lsn", (lsn,), port=REPLICA_PORT)[0][0]:
        assert time.monotonic() < deadline, "the standby didn't catch up"
        time.sleep(0.1)


def _hold_replay(lagger: Tenant):
    """Tenant B holds the standby's replay back: a read on the standby in an open transaction, then
    an ACCESS EXCLUSIVE lock on the same table on the primary (replay waits for the reader)."""
    lagger.as_owner("create table bait (x int)")
    _replayed()
    reader = lagger.connect(port=REPLICA_PORT)
    reader.execute("select count(*) from bait")
    threading.Thread(target=lambda: lagger.as_owner("alter table bait add column y int"), daemon=True).start()
    time.sleep(1)
    return reader


def _alive(conn) -> bool:
    try:
        return conn.execute("select 1").fetchone() == (1,)
    except psycopg.OperationalError:
        return False


@needs_replica
def test_an_old_password_session_on_a_lagging_replica_does_not_outlive_rotation(monkeypatch):
    """A session signed in with the old password on a standby that hasn't replayed the rotation yet
    is ended once it has: on_replicas keeps the replica pending, ending the login's sessions, until it
    has replayed, then ends them once more."""
    monkeypatch.setenv("CP_PG_ENDPOINT_REPLICA_PORT", str(REPLICA_PORT))
    b = backend()
    a, lagger = Tenant(b, "aaaa1111"), Tenant(b, "bbbb2222")
    held, old = [], a.password
    try:
        _replayed()
        reader = _hold_replay(lagger)
        held.append(reader)
        E._set_password(b, a.login, E.new_password())
        done: dict = {}
        th = threading.Thread(target=lambda: done.update(n=E.terminate(b, a.login)), daemon=True)
        th.start()
        time.sleep(7)  # past the 5 s the platform used to wait before ending the sessions once and moving on
        # The standby still has the old verifier: the old password signs in there (and on_replicas,
        # still waiting for the replay, keeps ending what it signed in with).
        try:
            stale = a.connect(old, port=REPLICA_PORT, autocommit=True)
            held.append(stale)
        except psycopg.OperationalError:
            stale = None
        assert th.is_alive(), "terminate() returned before the standby replayed the rotation"
        reader.close()  # B lets go; the standby replays the rotation
        th.join(60)
        assert not th.is_alive(), "terminate() didn't return after the standby caught up"
        _replayed()
        time.sleep(0.5)
        assert stale is None or not _alive(stale), "a session signed in with the rotated password is still open"
        with pytest.raises(psycopg.OperationalError):
            a.connect(old, port=REPLICA_PORT).close()
    finally:
        for c in held:
            try:
                c.close()
            except Exception:  # noqa: BLE001
                pass
        _replayed()
        lagger.cleanup()
        a.cleanup()


@needs_replica
def test_rotation_waits_for_a_lagging_replica_before_it_returns(monkeypatch):
    """The same, in order: once terminate() has returned, the old password no longer signs in on the
    standby and nothing it signed in with is left there."""
    monkeypatch.setenv("CP_PG_ENDPOINT_REPLICA_PORT", str(REPLICA_PORT))
    b = backend()
    a, lagger = Tenant(b, "aaaa1111"), Tenant(b, "bbbb2222")
    held, old = [], a.password
    try:
        _replayed()
        held.append(_hold_replay(lagger))
        E._set_password(b, a.login, E.new_password())
        E.terminate(b, a.login)  # returns once the standby replayed (its conflict delay ends B's read)
        try:
            stale = a.connect(old, port=REPLICA_PORT, autocommit=True)
            held.append(stale)
        except psycopg.OperationalError:
            stale = None
        _replayed()
        time.sleep(1)
        assert stale is None or not _alive(stale), "a session signed in with the rotated password is still open"
    finally:
        for c in held:
            try:
                c.close()
            except Exception:  # noqa: BLE001
                pass
        _replayed()
        lagger.cleanup()
        a.cleanup()


@needs_replica
def test_a_replica_that_doesnt_catch_up_is_reported(monkeypatch):
    monkeypatch.setenv("CP_PG_ENDPOINT_REPLICA_PORT", str(REPLICA_PORT))
    monkeypatch.setattr(E, "_catch_up_bound", lambda c: 1.0)
    b = backend()
    a, lagger = Tenant(b, "aaaa1111"), Tenant(b, "bbbb2222")
    held = []
    try:
        _replayed()
        held.append(_hold_replay(lagger))
        E._set_password(b, a.login, E.new_password())
        with pytest.raises(E.ReplicaRevocationIncomplete) as e:
            E.terminate(b, a.login)
        assert e.value.details["replicas"] and "hasn't replayed" in e.value.details["replicas"][0]
    finally:
        for c in held:
            c.close()
        _replayed()
        lagger.cleanup()
        a.cleanup()


# ---- TM-PGEP-12: what an address on no allow-list learns -----------------------------------------------------

def _answer(pb, user, database, sslmode="disable") -> str:
    try:
        pb.connect(user, "not-the-password", database, sslmode=sslmode).close()
        return "connected"
    except psycopg.OperationalError as e:
        return str(e).strip().splitlines()[-1].split("FATAL:", 1)[-1].strip()


@needs_pg
def test_the_lookup_answers_an_unusable_verifier_for_every_other_name():
    b = backend()
    _reset_auth_user(b)
    t = Tenant(b, "aaaa1111")
    try:
        u = urlparse(MERCURY_URL)
        with psycopg.connect(host=u.hostname, port=u.port, dbname=t.db, user=E.POOLER_AUTH_USER,
                             password=AUTH_PASSWORD) as c:
            look = lambda n: c.execute("SELECT usename, passwd FROM _cp_pooler.lookup(%s)", (n,)).fetchall()  # noqa: E731
            (name, real), = look(t.login)
            assert name == t.login and real.startswith("SCRAM-SHA-256$") and real != E.UNUSABLE_VERIFIER
            for n in ("postgres", E.POOLER_AUTH_USER, t.owner, "o_ffffffffffffffffffff_direct"):
                assert look(n) == [(n, E.UNUSABLE_VERIFIER)], n
        # SCRAM-shaped, so PgBouncer takes it, and no password is accepted against it.
        _, it, salt_keys = E.UNUSABLE_VERIFIER.split("$", 2)
        assert it.startswith("4096:") and len(salt_keys.split(":")) == 2
    finally:
        t.cleanup()


def test_the_rehearsals_check_installs_the_same_lookup():
    """deploy/aws/pg_read_check.py reads LOOKUP_SQL from the source (ast.literal_eval): it must stay a
    literal, carrying the unusable verifier."""
    import importlib.util
    from pathlib import Path

    path = Path(__file__).resolve().parents[1] / "deploy/aws/pg_read_check.py"
    spec = importlib.util.spec_from_file_location("pg_read_check", path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    assert m.lookup_sql() == E.LOOKUP_SQL and E.UNUSABLE_VERIFIER in E.LOOKUP_SQL


@needs_bouncer
def test_an_address_on_no_list_gets_the_same_answer_for_every_name():
    """From an address on no allow-list, over plaintext: a project's real login, a made-up one and the
    superuser get the same refusal (the lookup answers every name, so PgBouncer always reaches pg_hba)."""
    b = backend()
    _reset_auth_user(b)
    a = Tenant(b, "aaaa1111")
    pb = bouncer(PO.rules([(a.db, [a.login], ["203.0.113.0/24"])]))
    try:
        names = (a.login, "o_ffffffffffffffffffff_direct", "postgres", E.POOLER_AUTH_USER)
        for sslmode in ("disable", "require"):
            answers = {who: _answer(pb, who, a.db, sslmode) for who in names}
            assert len(set(answers.values())) == 1 and "connected" not in answers.values(), (sslmode, answers)
    finally:
        pb.close()
        a.cleanup()


@needs_bouncer
def test_an_address_on_no_list_learns_nothing_about_databases():
    """With CloudNativePG's auth_dbname (1.28+: the auth query always runs in `postgres`), a project's
    database, the cluster's own and one that doesn't exist get the same refusal: which databases
    exist no longer shows (TM-PGEP-12; under 1.25 the query ran in the database named, and they
    differed)."""
    b = backend()
    _reset_auth_user(b)
    a = Tenant(b, "aaaa1111")
    pb = bouncer(PO.rules([(a.db, [a.login], ["203.0.113.0/24"])]))
    try:
        project_db = _answer(pb, "o_ffffffffffffffffffff_direct", a.db)
        store_db = _answer(pb, "o_ffffffffffffffffffff_direct", "postgres")
        missing_db = _answer(pb, "o_ffffffffffffffffffff_direct", "b_doesnotexist")
        assert project_db == store_db == missing_db, (project_db, store_db, missing_db)
        assert "connected" not in project_db
    finally:
        pb.close()
        a.cleanup()


@needs_bouncer
@pytest.mark.xfail(strict=True, reason="accepted, documented (TM-PGEP-12): PgBouncer runs the auth query before "
                                       "pg_hba, so an attempt from an address on no list still needs an auth "
                                       "connection to the engine (in `postgres`, one pool per pooler pod); the "
                                       "NLB's source ranges and the auth user's limit bound it")
def test_an_address_on_no_list_starts_no_backend():
    b = backend()
    _reset_auth_user(b)
    a = Tenant(b, "aaaa1111")
    pb = bouncer(PO.rules([(a.db, [a.login], ["203.0.113.0/24"])]))
    try:
        _answer(pb, "o_ffffffffffffffffffff_direct", a.db)
        assert not any("cp_pooler_auth@" in line and "new connection to server" in line
                       for line in pb.log().splitlines())
    finally:
        pb.close()
        a.cleanup()


# ---- TM-PGEP-18: names rendered into pg_hba -------------------------------------------------------------------

def test_names_with_a_trailing_newline_are_refused():
    assert E.NAME.match("b_abc\n") is None and E.NAME.fullmatch("b_abc")
    lines = PO.rules([("b_abc\n", ["o_abc_direct"], ["198.51.100.0/24"]),
                      ("b_def", ["o_def_direct\n"], ["198.51.100.0/24"]),
                      ("b_ghi", ["o_ghi_direct"], ["198.51.100.0/24\nhost all all 0.0.0.0/0 trust"])])
    assert not any("\n" in line for line in lines), lines
    assert lines == PO.HEAD + PO.TAIL
    with pytest.raises(Exception):
        E._ident("b_abc\n")
    from control_plane.strata.fivetran import client as FC
    from control_plane.strata.fivetran import core as FT
    from control_plane.strata.pipelines import core as P

    for rx, ok in ((FC.ID, "abc_1"), (FT.REGION, "GCP_US_EAST4"), (P.IDENT, "orders")):
        assert rx.match(ok) and rx.match(ok + "\n") is None


# ---- TM-PGEP-3: what the strings promise about the server ---------------------------------------------------

def _pooler_settings(**kw):
    import types

    return types.SimpleNamespace(pg_endpoint_mode="pooler", pg_endpoint_host="pg.example.test", pg_endpoint_port=5432,
                                 pg_endpoint_session_host="", pg_endpoint_session_port=5433,
                                 pg_endpoint_read_host="", pg_endpoint_read_port=5434, **kw)


@needs_bouncer
@pytest.mark.xfail(strict=True, reason="decided, documented (TM-PGEP-3): PgBouncer offers no SCRAM channel binding "
                                       "and the poolers present CloudNativePG's own CA, which rotates and isn't "
                                       "handed out, so the default strings say sslmode=require; verify-full needs "
                                       "an operator-provided public certificate (pg_endpoint_sslmode)")
def test_a_client_can_tell_it_reached_the_real_pooler():
    sslmode = E.addresses(_pooler_settings(), None)["sslmode"]
    b = backend()
    _reset_auth_user(b)
    a = Tenant(b, "aaaa1111")
    pb = bouncer(PO.rules([(a.db, [a.login], ["127.0.0.1/32"])]))
    try:
        try:
            pb.connect(a.login, a.password, a.db, channel_binding="require").close()
            bound = True
        except psycopg.OperationalError as e:
            bound = str(e).strip().splitlines()[-1]
        assert sslmode in ("verify-full", "verify-ca") or bound is True, \
            f"strings say sslmode={sslmode} and channel binding is refused: {bound}"
    finally:
        pb.close()
        a.cleanup()


@needs_bouncer
def test_with_a_verifiable_certificate_the_strings_verify_the_pooler(tmp_path):
    """The operator's way to verify-full (deploy/aws/README.md, "Certificates"): a certificate for the
    public name, and CP_PG_ENDPOINT_SSLMODE=verify-full: the strings say so, a client checking the
    certificate signs in, and one trusting another CA is refused before any password is sent."""
    from tests.pgbouncer_cnpg import server_certificate

    a = E.addresses(_pooler_settings(pg_endpoint_sslmode="verify-full"), None)
    assert a["sslmode"] == "verify-full"
    assert "sslmode=verify-full" in E.uri("u", *a["transaction"], "d", a["sslmode"])
    assert E.addresses(_pooler_settings(pg_endpoint_sslmode="disable"), None)["sslmode"] == "require"
    b = backend()
    _reset_auth_user(b)
    t = Tenant(b, "aaaa1111")
    pb = bouncer(PO.rules([(t.db, [t.login], ["127.0.0.1/32"])]))
    try:
        with pb.connect(t.login, t.password, t.db, sslmode="verify-full", sslrootcert=pb.ca_file) as c:
            assert c.execute("select current_database()").fetchone()[0] == t.db
        server_certificate(tmp_path, "someone-else")
        with pytest.raises(psycopg.OperationalError, match="certificate"):
            pb.connect(t.login, t.password, t.db, sslmode="verify-full", sslrootcert=str(tmp_path / "tls.crt")).close()
    finally:
        pb.close()
        t.cleanup()


# ---- TM-FIVETRAN-1: the loader and the owner's search_path ---------------------------------------------------

def _as_loader(loader, pw, db, *queries):
    u = urlparse(MERCURY_URL)
    with psycopg.connect(host=u.hostname, port=u.port, user=loader, password=pw, dbname=db, autocommit=True) as c:
        for q in queries:
            c.execute(q)


@needs_pg
@pytest.mark.parametrize("how", ["create", "rename", "authenticated"])
def test_the_loader_cannot_run_code_as_the_owner(how):
    """The loader (CREATE on the database) can't make the schema "$user" resolves to for the owner (or
    the API's roles), so the owner's unqualified call runs the owner's own function."""
    b = backend()
    a = Tenant(b, "aaaa1111")
    pw = secrets.token_urlsafe(24)
    loader = E.ensure_loader(b, a.db, a.owner, pw)
    target = a.owner if how != "authenticated" else a.owner + "_authenticated"
    try:
        a.as_owner("create function public.greet() returns text language sql as $$ select 'the owner''s'::text $$")
        plant = [f'create schema "{target}"'] if how != "rename" else \
            ["create schema innocent", f'alter schema innocent rename to "{target}"']
        with pytest.raises(psycopg.Error, match="may not name a schema"):
            _as_loader(loader, pw, a.db, *plant,
                       f'create function "{target}".greet() returns text language sql '
                       "as $$ select 'loader code as ' || current_user $$",
                       f'grant usage on schema "{target}" to public')
        assert a.as_owner("select greet()")[0][0] == "the owner's"
        assert not b._run("SELECT 1 FROM pg_namespace WHERE nspname = %s", (target,), dbname=a.db, fetch=True)
    finally:
        E.drop_login(b, loader, a.db, a.owner)
        a.cleanup()


@needs_pg
def test_a_normal_fivetran_load_still_works_and_the_owner_is_free():
    b = backend()
    a = Tenant(b, "aaaa1111")
    pw = secrets.token_urlsafe(24)
    loader = E.ensure_loader(b, a.db, a.owner, pw)
    try:
        E.ensure_loader(b, a.db, a.owner, pw)  # idempotent: setting it up again
        _as_loader(loader, pw, a.db,
                   "create schema salesforce", "create table salesforce.accounts (id int primary key, name text)",
                   "insert into salesforce.accounts values (1, 'Acme')",
                   "create temp table staging (id int)", "insert into staging values (1)",
                   "alter schema salesforce rename to salesforce_prod",
                   "create schema fivetran_metadata")
        for bad in ("create extension if not exists pgcrypto", "create schema cp_pooler_login"):
            with pytest.raises(psycopg.Error):
                _as_loader(loader, pw, a.db, bad)
        # The owner itself may still name its schemas as it likes (the guard is the loader's only).
        a.as_owner(f'create schema "{a.owner}_reports"')
        E.drop_login(b, loader, a.db, a.owner)  # removing the destination: the data is the owner's
        assert a.as_owner("select name from salesforce_prod.accounts") == [("Acme",)]
        assert b._run("SELECT nspowner::regrole::text FROM pg_namespace WHERE nspname = 'salesforce_prod'",
                      dbname=a.db, fetch=True) == [(a.owner,)]
    finally:
        E.drop_login(b, loader, a.db, a.owner)
        a.cleanup()


def test_the_threat_model_rows_name_tests_that_exist():
    import re
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    tm = (root / "docs/threat-model.md").read_text()
    rows = [ln for ln in tm.splitlines() if re.match(r"\| TM-PGEP-\d+ \| (High|Medium|Low) \|", ln)]
    assert [r.split("|")[1].strip() for r in rows] == [f"TM-PGEP-{i}" for i in range(1, 19)]
    here = "\n".join(f.read_text() for f in sorted((root / "tests").glob("test_*.py")))
    for r in rows + [ln for ln in tm.splitlines() if ln.startswith("| TM-FIVETRAN-")]:
        names = re.findall(r"`(test_[a-z0-9_]+)`", r)
        assert names and all(f"def {n}(" in here for n in names), r
