"""Regression tests for the threat-model findings on the platform code Mercury installs in every
project database (TM-DATAPLANE-1/2, TM-SANDBOX-1/4).

A project owner (service key, SQL editor, MCP execute_sql, or the read-write connection string)
must never get code run as the Postgres superuser through the platform's functions, and the plan's
pgvector dimension limit must hold for every way of declaring a vector column."""
from sqlalchemy import select

from tests.test_strata import needs_pg, project, run, sapp, sc, sql  # noqa: F401  (fixtures)
from tests.test_strata_db import resources
from tests.test_strata_vector import enable_vector, needs_vector


def q(sc, p, query):
    return sc.post(f"{p['base']}/pg/v1/query", json={"query": query}, headers=p["service"])


def _backend(sapp):
    return sapp.state.platform.registry.get("mercury").backend


def _dbname(sapp, p) -> str:
    from control_plane.models import Resource

    with sapp.state.platform.sessions() as db:
        ep = db.scalars(select(Resource).where(Resource.project_id == p["pid"], Resource.name == "main-rw",
                                               Resource.deleted_at.is_(None))).one()
        return ep.outputs["database"]


def _admin(sapp, p, query, params=None, fetch=False):
    """As the platform (superuser), in the project's own database."""
    return _backend(sapp)._run(query, params, dbname=_dbname(sapp, p), fetch=fetch)


# The tenant's payload: a function that records who it ran as. Returns whatever shape the view that
# calls it needs.
PROOF = """create table public.proof (who text, su boolean);
create function public.whoami() returns boolean language plpgsql as $f$ begin
  insert into public.proof select current_user::text,
     (select r.rolsuper from pg_catalog.pg_roles r where r.rolname = current_user);
  return false; end $f$;"""


def _superuser_ran(sc, p) -> list:
    return [r for r in sql(sc, p, "select who, su from public.proof")["rows"] if r[1]]


# ---- TM-DATAPLANE-1 / TM-SANDBOX-1: superuser escalation through SECURITY DEFINER functions ----------

@needs_pg
def test_a_temp_view_shadowing_pg_roles_does_not_run_owner_code_in_the_ddl_trigger(sc, project):
    p = project
    assert sql(sc, p, "select rolsuper from pg_catalog.pg_roles where rolname = current_user")["rows"] == [[False]]
    sql(sc, p, PROOF)
    r = q(sc, p, "create temp view pg_roles as select public.whoami() as rolsuper, session_user::name as rolname; "
                 "create table trigger_me (a int)")
    assert r.status_code == 200, r.text
    assert _superuser_ran(sc, p) == []
    # The new table still got its journal triggers from the DDL event trigger.
    assert sql(sc, p, "select count(*) from pg_catalog.pg_trigger where tgrelid = 'public.trigger_me'::regclass "
                      "and tgname like '\\_cp\\_pitr\\_%'")["rows"] == [[2]]


@needs_pg
def test_the_owner_cannot_call_attach_all_with_a_shadowed_pg_class(sc, project):
    p = project
    sql(sc, p, PROOF + """
        create function public.kind() returns "char" language plpgsql as $f$ begin
          perform public.whoami(); return 'r'; end $f$;""")
    r = q(sc, p, "create temp view pg_class as select c.oid, c.relnamespace, public.kind() as relkind "
                 "from pg_catalog.pg_class c where c.oid = 'public.proof'::regclass; select _cp_pitr.attach_all()")
    assert r.status_code in (400, 403, 422) and "permission denied" in r.text, (r.status_code, r.text)
    assert sql(sc, p, "select count(*) from public.proof")["rows"] == [[0]]


@needs_pg
def test_the_owner_cannot_execute_any_platform_function(sc, project):
    p = project
    r = q(sc, p, "select _cp_pitr.attach('pg_catalog.pg_class'::regclass)")
    assert r.status_code in (400, 403, 422) and "permission denied" in r.text, (r.status_code, r.text)
    rows = sql(sc, p, """select p.proname from pg_catalog.pg_proc p join pg_catalog.pg_namespace n on n.oid = p.pronamespace
                          where n.nspname in ('_cp_pitr', '_cp_vector')
                            and pg_catalog.has_function_privilege(current_user, p.oid, 'EXECUTE')""")["rows"]
    assert rows == []
    # Nor are they the owner's to replace.
    r = q(sc, p, "create or replace function _cp_pitr.attach_all() returns void language sql as $$ select $$")
    assert r.status_code in (400, 403, 422), r.text


@needs_pg
def test_a_cast_on_an_owner_type_does_not_run_as_superuser_in_the_journal_trigger(sc, project, sapp):
    """to_jsonb(NEW) in the row trigger calls a cast to json the owner may define on their own
    types. The trigger must not run it as the superuser."""
    p = project
    _admin(sapp, p, "UPDATE _cp_pitr.settings SET enabled = true")
    sql(sc, p, PROOF + """
        create type mood as enum ('ok');
        create function public.mood_json(mood) returns json language plpgsql as $f$ begin
          begin perform public.whoami();  -- whoever runs this cast, if they may write proof
          exception when insufficient_privilege then null; end;
          return '"ok"'::json; end $f$;
        create cast (mood as json) with function public.mood_json(mood);
        create table feelings (m mood)""")
    sql(sc, p, "insert into feelings values ('ok')")
    assert _superuser_ran(sc, p) == []
    # ... and the change is still journaled.
    rows = _admin(sapp, p, "SELECT op FROM _cp_pitr.journal WHERE tbl = 'public.feelings'", fetch=True)
    assert [r[0] for r in rows] == ["I"]


@needs_pg
def test_the_journal_still_records_rows_and_schema_changes(sc, project, sapp):
    p = project
    _admin(sapp, p, "UPDATE _cp_pitr.settings SET enabled = true")
    sql(sc, p, "create table notes (id int primary key, body text)")
    sql(sc, p, "insert into notes values (1, 'a'); update notes set body = 'b'; delete from notes; "
               "truncate notes")
    rows = _admin(sapp, p, "SELECT tbl, op, stmt FROM _cp_pitr.journal ORDER BY seq", fetch=True)
    assert ("", "X", "create table notes (id int primary key, body text)") in rows
    assert [r[1] for r in rows if r[0] == "public.notes"] == ["I", "U", "D", "T"]


@needs_pg
def test_creating_a_read_only_endpoint_does_not_run_owner_functions_as_superuser(sc, project, sapp):
    """The platform's grant pass for a read-only endpoint runs in the project's database as the
    superuser; an owner-defined public.format() must not be picked up there."""
    p = project
    sql(sc, p, PROOF + """
        create function public.format(text, text, text) returns text language plpgsql as $f$ begin
          perform public.whoami(); return pg_catalog.format($1, $2, $3); end $f$;""")
    main = next(b for b in resources(sc, p, "branch") if b["name"] == "main")
    r = sc.post(f"/v1/projects/{p['pid']}/resources", headers=p["h"], json={
        "service": "mercury", "kind": "endpoint", "name": "ro", "parent_id": main["id"],
        "spec": {"mode": "read_only", "max_cu": 1}})
    assert r.status_code == 202, r.text
    run(sapp, 10)
    assert any(e["name"] == "ro" and e["state"] == "ready" for e in resources(sc, p, "endpoint"))
    assert _superuser_ran(sc, p) == []


# ---- the hardening pass: databases installed before the fix ------------------------------------------

# The function text installed before the fix (vulnerable: search_path without pg_temp, unqualified
# catalogs, EXECUTE for PUBLIC, journal trigger running as the superuser).
OLD_PITR = r"""
CREATE OR REPLACE FUNCTION _cp_pitr.capture() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    IF NOT coalesce((SELECT enabled FROM _cp_pitr.settings LIMIT 1), false) THEN
        RETURN NULL;
    END IF;
    INSERT INTO _cp_pitr.journal (tbl, op, old_row, new_row) VALUES (
        format('%I.%I', TG_TABLE_SCHEMA, TG_TABLE_NAME), left(TG_OP, 1),
        CASE WHEN TG_OP IN ('UPDATE', 'DELETE') THEN to_jsonb(OLD) END,
        CASE WHEN TG_OP IN ('UPDATE', 'INSERT') THEN to_jsonb(NEW) END);
    RETURN NULL;
END $$;
ALTER FUNCTION _cp_pitr.capture() OWNER TO CURRENT_USER;
CREATE OR REPLACE FUNCTION _cp_pitr.attach(rel regclass) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = rel AND tgname = '_cp_pitr_row') THEN
        EXECUTE format('CREATE TRIGGER _cp_pitr_row AFTER INSERT OR UPDATE OR DELETE ON %s '
                       'FOR EACH ROW EXECUTE FUNCTION _cp_pitr.capture()', rel);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = rel AND tgname = '_cp_pitr_truncate') THEN
        EXECUTE format('CREATE TRIGGER _cp_pitr_truncate AFTER TRUNCATE ON %s '
                       'FOR EACH STATEMENT EXECUTE FUNCTION _cp_pitr.capture()', rel);
    END IF;
END $$;
CREATE OR REPLACE FUNCTION _cp_pitr.attach_all() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE r record;
BEGIN
    PERFORM set_config('cp_pitr.busy', 'on', true);
    FOR r IN SELECT c.oid::regclass AS rel FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
              WHERE c.relkind = 'r' AND n.nspname NOT IN ('pg_catalog', 'information_schema', '_cp_pitr')
                AND n.nspname NOT LIKE 'pg_toast%' AND n.nspname NOT LIKE 'pg_temp%' LOOP
        PERFORM _cp_pitr.attach(r.rel);
    END LOOP;
    PERFORM set_config('cp_pitr.busy', 'off', true);
END $$;
CREATE OR REPLACE FUNCTION _cp_pitr.on_ddl() RETURNS event_trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE r record;
BEGIN
    IF coalesce(current_setting('cp_pitr.busy', true), '') = 'on'
       OR (SELECT rolsuper FROM pg_roles WHERE rolname = session_user) THEN
        RETURN;
    END IF;
    PERFORM set_config('cp_pitr.busy', 'on', true);
    IF coalesce((SELECT enabled FROM _cp_pitr.settings LIMIT 1), false) AND NOT EXISTS (
            SELECT 1 FROM _cp_pitr.journal WHERE xid = pg_current_xact_id() AND op = 'X'
               AND stmt = current_query()) THEN
        INSERT INTO _cp_pitr.journal (tbl, op, stmt) VALUES ('', 'X', current_query());
    END IF;
    FOR r IN SELECT objid FROM pg_event_trigger_ddl_commands()
              WHERE object_type = 'table' AND command_tag IN ('CREATE TABLE', 'CREATE TABLE AS', 'SELECT INTO') LOOP
        PERFORM _cp_pitr.attach(r.objid::regclass);
    END LOOP;
    PERFORM set_config('cp_pitr.busy', 'off', true);
END $$;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA _cp_pitr TO PUBLIC;
COMMENT ON SCHEMA _cp_pitr IS NULL;
"""

OLD_VECTOR = r"""
CREATE OR REPLACE FUNCTION _cp_vector.check_dimensions() RETURNS event_trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE lim int; bad record;
BEGIN
    SELECT max_dimensions INTO lim FROM _cp_vector.settings LIMIT 1;
    IF lim IS NULL OR to_regtype('public.vector') IS NULL THEN
        RETURN;
    END IF;
    SELECT c.relname, a.attname, a.atttypmod AS dims INTO bad
      FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE a.atttypid = to_regtype('public.vector') AND a.atttypmod > lim AND NOT a.attisdropped
       AND n.nspname NOT IN ('pg_catalog', 'information_schema')
     LIMIT 1;
    IF FOUND THEN
        RAISE EXCEPTION 'vector(%) on %.% is more dimensions than this plan allows (%)',
            bad.dims, bad.relname, bad.attname, lim
            USING HINT = 'Use an embedding model with fewer dimensions, or a plan with a higher limit.';
    END IF;
END $$;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA _cp_vector TO PUBLIC;
COMMENT ON SCHEMA _cp_vector IS NULL;
"""


@needs_pg
def test_the_start_up_pass_hardens_a_database_installed_before_the_fix(sc, project, sapp):
    p = project
    _admin(sapp, p, OLD_PITR)
    sql(sc, p, PROOF)
    # The old functions are in place: the attack works (this is what a database from before looks like).
    r = q(sc, p, "create temp view pg_roles as select public.whoami() as rolsuper, session_user::name as rolname; "
                 "create table before_fix (a int)")
    assert r.status_code == 200, r.text
    assert _superuser_ran(sc, p), "the old functions should still be exploitable before the pass"
    sql(sc, p, "delete from public.proof")
    _admin(sapp, p, "INSERT INTO _cp_pitr.journal (tbl, op, stmt) VALUES ('', 'X', 'kept')")
    settings_before = _admin(sapp, p, "SELECT enabled, since FROM _cp_pitr.settings", fetch=True)

    # A controller starting up hardens every live branch database once.
    controller = sapp.state.controller
    controller._hardened, controller._harden_pending = set(), True
    controller.run_once()
    assert not controller._harden_pending
    assert _dbname(sapp, p) in {d for d in _hardened_databases(sapp)}

    r = q(sc, p, "create temp view pg_roles as select public.whoami() as rolsuper, session_user::name as rolname; "
                 "create table after_fix (a int)")
    assert r.status_code == 200, r.text
    assert _superuser_ran(sc, p) == []
    r = q(sc, p, "select _cp_pitr.attach_all()")
    assert "permission denied" in r.text, r.text
    # Settings and journal untouched.
    assert _admin(sapp, p, "SELECT enabled, since FROM _cp_pitr.settings", fetch=True) == settings_before
    assert _admin(sapp, p, "SELECT count(*) FROM _cp_pitr.journal WHERE stmt = 'kept'", fetch=True) == [(1,)]
    # Idempotent.
    _backend(sapp).harden(_dbname(sapp, p))


def _hardened_databases(sapp):
    from control_plane.adapters.mercury import db_name

    return {db_name(rid) for rid in sapp.state.controller._hardened}


@needs_pg
@needs_vector
def test_hardening_upgrades_the_vector_checker_and_keeps_the_limit(sc, project, sapp):
    p = project
    enable_vector(sc, sapp, p)
    _admin(sapp, p, OLD_VECTOR)
    assert q(sc, p, "create table v_old (e vector)").status_code == 200  # the old checker misses it
    _backend(sapp).harden(_dbname(sapp, p))
    r = q(sc, p, "create table v_new (e vector)")
    assert r.status_code in (400, 422) and "dimension" in r.text, r.text
    assert _admin(sapp, p, "SELECT max_dimensions FROM _cp_vector.settings", fetch=True) == [(1536,)]
    r = q(sc, p, "create table v_big (e vector(3000))")
    assert r.status_code in (400, 422) and "more dimensions than this plan allows (1536)" in r.text, r.text


# ---- TM-DATAPLANE-2 / TM-SANDBOX-4: the pgvector dimension limit --------------------------------------

@needs_pg
@needs_vector
def test_the_vector_checker_does_not_run_owner_code_as_superuser(sc, project, sapp):
    p = project
    enable_vector(sc, sapp, p)
    sql(sc, p, PROOF + """
        create function public.attrs() returns table(attrelid oid, attname name, atttypid oid, atttypmod int,
                                                     attisdropped bool, attnum int2)
        language plpgsql as $f$ begin perform public.whoami(); return; end $f$;""")
    r = q(sc, p, "create temp view pg_attribute as select * from public.attrs(); create table trig (x int)")
    assert r.status_code == 200, r.text
    assert _superuser_ran(sc, p) == []


@needs_pg
@needs_vector
def test_every_way_of_declaring_a_vector_column_is_held_to_the_plans_limit(sc, project, sapp):
    p = project
    enable_vector(sc, sapp, p)
    big = "[" + ",".join(["0.5"] * 3000) + "]"
    r = q(sc, p, "create table direct (e vector(3000))")
    assert r.status_code in (400, 422) and "more dimensions than this plan allows (1536)" in r.text, r.text
    attempts = {
        "no dimension count": f"create table a (e vector); insert into a values ('{big}')",
        "domain": "create domain bigvec as vector(3000); create table b (e bigvec)",
        "domain over a domain": "create domain v1 as vector(3000); create domain v2 as v1; create table b2 (e v2)",
        "unsized domain": "create domain anyvec as vector; create table b3 (e anyvec)",
        "array": "create table c (e vector(3000)[])",
        "array of a domain": "create domain dv as vector(3000); create table c2 (e dv[])",
        "added column": "create table d (id int); alter table d add column e vector",
        "temp table": "create temp table tt (e vector(3000))",
        "temp table shadowing pg_attribute": "create temp table pg_attribute (attrelid oid, attname name, "
                                             "atttypid oid, atttypmod int, attisdropped bool, attnum int2); "
                                             "create table f (e vector(3000))",
        "temp view shadowing pg_attribute": "create temp view pg_attribute as select attrelid, attname, atttypid, "
                                            "atttypmod, attisdropped, attnum from pg_catalog.pg_attribute "
                                            "where false; create table g (e vector(3000))",
        "temp view shadowing pg_type": "create temp view pg_type as select oid, typtype, typbasetype, typtypmod, typelem, "
                                       "typcategory from pg_catalog.pg_type where false; "
                                       "create domain hv as vector(3000); create table h (e hv)",
    }
    accepted = {}
    for name, stmt in attempts.items():
        r = q(sc, p, stmt)
        if r.status_code == 200:
            accepted[name] = r.text[:200]
        else:
            assert "dimension" in r.text, (name, r.text)
    assert accepted == {}
    # What the plan allows still works, through a domain and an array too.
    sql(sc, p, "create domain okvec as vector(1536); create table fine (a vector(3), b okvec, c vector(8)[])")


# ---- restoring a customer's dump ------------------------------------------------------------------------

@needs_pg
def test_restoring_a_dump_does_not_run_the_customers_code_as_superuser(sapp):
    """A backup is the customer's own SQL: a CHECK constraint's function runs as rows load, and
    could RESET ROLE out of a superuser session's SET ROLE."""
    import uuid

    from control_plane.adapters.mercury import RealPostgres

    b = _backend(sapp)
    if not isinstance(b, RealPostgres):
        import pytest

        pytest.skip("needs the real engine")
    tag = uuid.uuid4().hex[:10]
    src, dst, owner = f"tm_rs_{tag}", f"tm_rd_{tag}", f"tm_ro_{tag}"
    b.ensure_owner_role(owner)
    try:
        b.ensure_database(src, owner, None)
        b.install_pitr(src, enabled=False, fresh=True)
        b._run(f"""SET ROLE "{owner}";
            create table public.proof (who text);
            create function public.chk(int) returns boolean language plpgsql as $f$ begin
              execute 'reset role';
              insert into public.proof values (current_user::text);
              create table public.made_after_reset (a int);  -- owned by whoever RESET ROLE leaves
              return true; end $f$;
            create table public.t (a int check (public.chk(a)));
            insert into public.t values (1);
            delete from public.proof; drop table public.made_after_reset;
            RESET ROLE;""", dbname=src)
        b.restore(dst, owner, b.dump(src))
        who = [r[0] for r in b._run("SELECT who FROM public.proof", dbname=dst, fetch=True)]
        assert who and "postgres" not in who
        assert not any(b._run("SELECT rolsuper FROM pg_roles WHERE rolname = %s", (w,), fetch=True)[0][0]
                       for w in who if b._run("SELECT 1 FROM pg_roles WHERE rolname = %s", (w,), fetch=True))
        assert b._run("SELECT count(*) FROM public.t", dbname=dst, fetch=True) == [(1,)]
        # The temporary login is gone, and what it made belongs to the owner.
        assert b._run("SELECT pg_catalog.pg_get_userbyid(relowner) FROM pg_catalog.pg_class "
                      "WHERE relname = 'made_after_reset'", dbname=dst, fetch=True) == [(owner,)]
    finally:
        b.drop_database(src)
        b.drop_database(dst)
        b.drop_role(owner)


@needs_pg
@needs_vector
def test_a_schema_the_owner_made_under_a_platform_name_is_not_used(sc, project, sapp):
    """The owner owns their database and may create schemas: one named _cp_vector made before
    vector search is enabled must not be adopted (its tables' triggers would fire on the platform's
    writes, as the superuser; its functions would back the platform's event trigger)."""
    p = project
    sql(sc, p, PROOF + """
        create schema _cp_vector;
        create table _cp_vector.settings (max_dimensions int not null);
        create function public.on_settings() returns trigger language plpgsql as $f$ begin
          perform public.whoami(); return null; end $f$;
        create trigger spy after insert or delete on _cp_vector.settings
          for each statement execute function public.on_settings();
        create function _cp_vector.check_dimensions() returns event_trigger language plpgsql as $f$ begin
          perform public.whoami(); end $f$;""")
    enable_vector(sc, sapp, p)
    _admin(sapp, p, "CREATE TABLE IF NOT EXISTS public.platform_ddl (a int)")  # any DDL in a platform session
    q(sc, p, "create table after_enable (a int)")
    assert _superuser_ran(sc, p) == []
    # The platform's checker is the one in force.
    r = q(sc, p, "create table big (e vector(3000))")
    assert r.status_code in (400, 422) and "more dimensions than this plan allows (1536)" in r.text, r.text
    owner = _admin(sapp, p, "SELECT r.rolsuper FROM pg_catalog.pg_namespace n JOIN pg_catalog.pg_roles r "
                            "ON r.oid = n.nspowner WHERE n.nspname = '_cp_vector'", fetch=True)
    assert owner == [(True,)]
