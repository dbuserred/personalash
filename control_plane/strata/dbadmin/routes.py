"""/strata/v1/projects/{id}/dbadmin: the Database pages' API (organization token).

Reads need viewer access (function bodies: editor) and run on the project's `main` database as
the read-only tools' role, or as the owner in a READ ONLY transaction where that role can't see
(the database's size), under the SQL editor's statement timeout and wall-clock deadline, each
list bounded (strata/dbadmin/catalog.py).

Every change needs editor access and the production scope, is refused on the platform's schemas,
roles, triggers and publications, and is DDL this module builds from validated identifiers
(strata/dbadmin/ddl.py), never SQL from the request: run as the owner through the audited
migration path (tools.apply_migration: one transaction, in a DO block, recorded in
strata.migrations) and audited in the control plane as `strata.dbadmin.<what>` with the SQL's
SHA-256 and excerpt. Three exceptions, each documented where it happens:
  * CREATE / DROP INDEX CONCURRENTLY can't run in a transaction: it runs alone on an autocommit
    connection as the owner, with the same timeouts and a lock_timeout, and is audited and recorded
    in strata.migrations the same way (_concurrently);
  * custom roles and the Settings page's ALTER ROLE / ALTER DATABASE need the engine's admin: the
    statements are built only from names the platform chose and validated values (roles.py,
    settings.py), and audited the same way.
Any request can ask for `preview: true` to get the SQL without running it.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict, Field

from ... import errors
from ...api.deps import CTX, DB
from . import catalog, ddl
from .sqlbuild import (
    check_types,
    ident,
    is_platform_schema,
    migration_name,
    parse_expression,
    qname,
    scan_expression,
)

router = APIRouter(prefix="/strata/v1/projects/{project_id}/dbadmin", tags=["strata database"])

READ, WRITE = "project.read", "database.ddl"
DUPLICATE = ("42710", "42723", "42P07", "42P06")  # the object already exists: 409, not 422
CONCURRENT_LOCK_TIMEOUT = "5s"  # CREATE INDEX CONCURRENTLY waits this long for older transactions, then gives up

# Extensions people may enable, all "trusted" (a database owner may create them; none reaches the
# server's files, other databases or the network). A plan may allow more by name.
ALLOWED_EXTENSIONS = frozenset({"pg_trgm", "pgcrypto", "citext", "hstore", "uuid-ossp", "btree_gin", "btree_gist",
                                "fuzzystrmatch", "unaccent", "ltree", "intarray", "tablefunc", "cube", "seg", "isn",
                                "tsm_system_rows", "tsm_system_time", "dict_int"})
PLAN_EXTENSIONS: dict[str, frozenset] = {"free": frozenset(), "payg": frozenset(), "committed": frozenset()}
UNSAFE_EXTENSIONS = {"adminpack": "reads and writes the server's files", "file_fdw": "reads the server's files",
                     "dblink": "connects to other databases and hosts", "postgres_fdw": "connects to other databases",
                     "plpython3u": "runs untrusted code", "plperlu": "runs untrusted code",
                     "pltclu": "runs untrusted code", "pg_stat_statements": "sees every project's queries",
                     "pageinspect": "reads raw pages", "pg_buffercache": "sees the whole server's cache"}
MANAGED_EXTENSIONS = {"vector": "Managed by the Vector engine: turn it on or off on the Engines page.",
                      "plpgsql": "Built in."}


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid")
    preview: bool = False


# ---- plumbing --------------------------------------------------------------------------------------

def _open(request: Request, db, ctx, project_id: str, write: bool, level=None):
    from ...api.projects import _project_for
    from ...authz import EDITOR, VIEWER
    from ..dataplane import project_db, require_production_scope

    action = WRITE if write else READ
    proj = _project_for(db, ctx, project_id, level or (EDITOR if write else VIEWER), action)
    require_production_scope(db, ctx, proj, action)
    return proj, project_db(request, db, proj.id)


def _read(pdb, fn, *, owner: bool = False):
    from ..tools import _run_owner, _run_read

    if not owner:
        return _run_read(pdb, fn)

    def go(conn):
        conn.execute("SET TRANSACTION READ ONLY")
        from ..tools import LOCK_TIMEOUT

        # nosemgrep: sqlalchemy-execute-raw-query, formatted-sql-query -- LOCK_TIMEOUT is a module constant
        conn.execute(f"SET LOCAL lock_timeout = '{LOCK_TIMEOUT}'")
        return fn(conn)

    return _run_owner(pdb, go)


def _who(db, ctx) -> str:
    from ...models import Principal

    p = db.get(Principal, ctx.person_id or ctx.principal_id) if (ctx.person_id or ctx.principal_id) else None
    return "console:" + ((p.email or p.name) if p is not None else (ctx.principal_id or "unknown"))


def _audit(db, ctx, proj, what: str, sql: str, result: str, **detail) -> None:
    from ...authz import audit
    from ..tools import sql_digest

    audit(db, ctx, f"strata.dbadmin.{what}", tenant_id=proj.tenant_id, project_id=proj.id, result=result,
          **sql_digest(sql), **detail)
    db.commit()


def _apply(db, ctx, proj, pdb, what: str, sql: str, *parts: str, preview: bool = False) -> dict:
    """The audited migration path: as the owner, one transaction in a DO block, recorded in
    strata.migrations; the control plane's audit keeps the SQL's SHA-256."""
    from ..tools import apply_migration

    if preview:
        return {"applied": False, "sql": sql}
    try:
        out = apply_migration(pdb, migration_name(what.replace(".", "_"), *parts), sql, applied_by=_who(db, ctx))
    except errors.ControlPlaneError as exc:
        _audit(db, ctx, proj, what, sql, "failed", error=str(exc)[:300])
        if exc.details.get("pg_code") in DUPLICATE:
            raise errors.Conflict(exc.message, **exc.details) from None
        raise
    _audit(db, ctx, proj, what, sql, "ok", version=out["version"])
    return {"applied": True, "sql": sql, "version": out["version"]}


def _record(pdb, name: str, sql: str, by: str) -> str:
    from ..tools import MIGRATIONS_SQL, _run_owner

    def go(conn):
        conn.execute(MIGRATIONS_SQL)
        version = conn.execute("SELECT to_char(clock_timestamp(), 'YYYYMMDDHH24MISSMS')").fetchone()[0]
        conn.execute("INSERT INTO strata.migrations (version, name, statements, applied_by) VALUES (%s, %s, %s, %s)",
                     (version, name, sql, by))
        return version

    return _run_owner(pdb, go)


def _concurrently(db, ctx, proj, pdb, what: str, sql: str, schema: str, index: str, creating: bool) -> dict:
    """CREATE / DROP INDEX CONCURRENTLY: not allowed in a transaction (so not in the DO block). It
    runs alone, on an autocommit connection as the owner, under the API's statement_timeout and
    wall-clock deadline and CONCURRENT_LOCK_TIMEOUT: it takes SHARE UPDATE EXCLUSIVE, so reads and
    writes go on, but it waits for transactions already running, and gives up rather than wait
    long. A build that fails or is cancelled leaves an INVALID index, which is dropped at once.
    Audited before it runs (`submitted`) and after (`ok` or `failed`), and recorded in
    strata.migrations once done (TM-DBADMIN-6)."""
    import psycopg

    from ..dataplane import STATEMENT_TIMEOUT, _pg_error, deadline

    _audit(db, ctx, proj, what, sql, "submitted", concurrently=True)
    try:
        conn = psycopg.connect(pdb.dsn, autocommit=True, connect_timeout=10)
    except psycopg.OperationalError as exc:
        raise errors.Unavailable("the project's database can't be reached", retry_after=2) from exc
    try:
        # nosemgrep: sqlalchemy-execute-raw-query, formatted-sql-query -- the owner role, quoted by ident() (quote_ident)
        conn.execute(f"SET ROLE {ident(pdb.owner)}")
        # nosemgrep: sqlalchemy-execute-raw-query, formatted-sql-query -- STATEMENT_TIMEOUT is a module constant
        conn.execute(f"SET statement_timeout = '{STATEMENT_TIMEOUT}'")
        # nosemgrep: sqlalchemy-execute-raw-query, formatted-sql-query -- CONCURRENT_LOCK_TIMEOUT is a module constant
        conn.execute(f"SET lock_timeout = '{CONCURRENT_LOCK_TIMEOUT}'")
        try:
            with deadline(conn):
                conn.execute(sql)
        except psycopg.Error as exc:
            code = getattr(exc, "sqlstate", None)
            left = None
            if creating and code != "42P07":  # 42P07: the name was taken, so the index isn't ours
                left = _drop_invalid(conn, schema, index)
            err = _pg_error(exc)
            if code in ("55P03", "57014"):
                err = errors.Conflict("the index couldn't be built now: other transactions on the table kept it "
                                      "waiting, or it took too long", pg_code=code, invalid_index_left=left,
                                      next_step="Try again when the table is quieter, or build it without "
                                                "CONCURRENTLY (that blocks writes while it runs)."
                                                + (f" The unfinished index {left} is marked invalid (Postgres "
                                                   "doesn't use it): drop it from the Indexes page." if left else ""))
            _audit(db, ctx, proj, what, sql, "failed", concurrently=True, error=str(err)[:300])
            raise err from None
    finally:
        conn.close()
    version = _record(pdb, migration_name(what.replace(".", "_"), schema, index), sql,
                      _who(db, ctx) + " (concurrently)")
    _audit(db, ctx, proj, what, sql, "ok", concurrently=True, version=version)
    return {"applied": True, "sql": sql, "version": version, "concurrently": True}


def _drop_invalid(conn, schema: str, index: str) -> str | None:
    """After a failed CREATE INDEX CONCURRENTLY: drop the INVALID index it left, concurrently too
    (same lock_timeout). Returns the index's name if it is still there (whatever blocked the build
    blocks this as well); the Indexes page lists it as invalid."""
    import psycopg

    from ..dataplane import deadline

    def invalid():
        row = conn.execute("""SELECT NOT i.indisvalid FROM pg_catalog.pg_index i
            JOIN pg_catalog.pg_class c ON c.oid = i.indexrelid JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = %s AND c.relname = %s""", (schema, index)).fetchone()
        return bool(row and row[0])

    try:
        if not invalid():
            return None
        with deadline(conn):
            # nosemgrep: sqlalchemy-execute-raw-query, formatted-sql-query -- schema and index quoted by qname() (quote_ident)
            conn.execute(f"DROP INDEX CONCURRENTLY IF EXISTS {qname(schema, index, 'index')}")
        return None
    except psycopg.Error:
        try:
            return index if invalid() else None
        except psycopg.Error:
            return index


def _user_schema(conn, pdb, schema: str) -> None:
    """The schema must be the project's own: not the platform's (auth, storage, strata,
    extensions, _cp_*, pg_*), and owned by the project's owner (TM-DBADMIN-3)."""
    if not isinstance(schema, str) or is_platform_schema(schema):
        raise errors.Forbidden(f"schema {str(schema)[:63]} belongs to the platform and can't be changed here",
                               policy="platform-schema", next_step="Use public, or a schema of your own.")
    row = conn.execute("""SELECT r.rolname FROM pg_catalog.pg_namespace n JOIN pg_catalog.pg_roles r ON r.oid = n.nspowner
        WHERE n.nspname = %s""", (schema,)).fetchone()
    if row is None:
        raise errors.NotFound(f"schema {schema[:63]} not found")
    if row[0] != pdb.owner:
        raise errors.Forbidden(f"schema {schema[:63]} isn't the project's", policy="platform-schema")


def _user_table(conn, pdb, schema: str, table: str, kinds=("r", "p")) -> dict:
    _user_schema(conn, pdb, schema)
    info = catalog.table_info(conn, schema, table)
    if info is None or info["kind"] not in kinds:
        raise errors.NotFound(f"table {schema}.{str(table)[:63]} not found")
    if info["owner"] != pdb.owner:
        raise errors.Forbidden(f"{schema}.{table} isn't the project's table", policy="platform-schema")
    return info


def _schema_param(schema: str | None) -> str:
    s = schema or "public"
    if len(s.encode()) > 63 or "\x00" in s:
        raise errors.InvalidRequest("invalid schema")
    return s


# ---- schemas and the schema visualizer -------------------------------------------------------------

@router.get("/schemas")
def list_schemas(project_id: str, request: Request, db: DB, ctx: CTX):
    _, pdb = _open(request, db, ctx, project_id, False)
    return {"schemas": _read(pdb, lambda conn: catalog.schemas(conn, pdb.owner))}


@router.get("/graph")
def schema_graph(project_id: str, request: Request, db: DB, ctx: CTX, schema: str = "public"):
    _, pdb = _open(request, db, ctx, project_id, False)
    s = _schema_param(schema)
    return {**_read(pdb, lambda conn: catalog.graph(conn, s)), "editable": not is_platform_schema(s)}


@router.get("/tables")
def list_tables(project_id: str, request: Request, db: DB, ctx: CTX, schema: str = "public"):
    _, pdb = _open(request, db, ctx, project_id, False)
    s = _schema_param(schema)
    return {"tables": _read(pdb, lambda conn: catalog.tables(conn, s))}


@router.get("/columns")
def list_columns(project_id: str, request: Request, db: DB, ctx: CTX, schema: str, table: str):
    _, pdb = _open(request, db, ctx, project_id, False)
    info = _read(pdb, lambda conn: catalog.table_info(conn, _schema_param(schema), table))
    if info is None:
        raise errors.NotFound("table not found")
    return {"columns": [{"name": n, "type": c["type"], "base": c["base"]} for n, c in info["columns"].items()]}


# ---- functions -------------------------------------------------------------------------------------

class Arg(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(default="", max_length=63)
    type: str = Field(max_length=100)


class FunctionIn(Body):
    schema_: str = Field(default="public", alias="schema", max_length=63)
    name: str = Field(max_length=63)
    args: list[Arg] = Field(default_factory=list, max_length=50)
    returns: str = Field(max_length=120)
    language: str = "plpgsql"
    body: str = Field(max_length=100_000)
    volatility: str = "volatile"
    security_definer: bool = False
    search_path: list[str] | None = Field(default=None, max_length=10)
    allow_anon: bool = False
    replace: bool = False
    oid: int | None = None  # with replace: the function the Edit form was opened on


def _replaced_function(conn, body: FunctionIn, f: dict, types: list[str], rows: list) -> dict | None:
    """The function an Edit replaces, when CREATE OR REPLACE can't: that only replaces a function with
    the same argument types (a change makes a second overload, leaving the old one) and refuses a
    new return type or renamed arguments. Then the old one is dropped first, in the same migration.
    `rows`: the schema's functions of that name (oid, owner, extension, kind, result type, set,
    argument names). The function edited is `body.oid`; without it, the one with the new arguments,
    or the only one of that name."""
    arg_types = types[:len(f["args"])]
    sig = f"{qname(body.schema_, body.name)}({', '.join(arg_types)})"
    same = conn.execute("SELECT pg_catalog.to_regprocedure(%s)::oid::bigint", (sig,)).fetchone()[0]
    by_oid = {r[0]: r for r in rows}
    if body.oid is not None:
        if body.oid not in by_oid:
            raise errors.NotFound(f"function {body.name[:63]} isn't there any more", next_step="Reload the page.")
        if same is not None and same != body.oid:
            raise errors.Conflict(f"{body.schema_}.{body.name}({', '.join(arg_types)}) already exists",
                                  next_step="Edit that one, or choose other argument types.")
        target = by_oid[body.oid]
    elif same in by_oid:
        target = by_oid[same]
    elif len(rows) == 1:
        target = rows[0]
    else:
        return None  # overloads, and no way to tell which one is meant: CREATE OR REPLACE as before
    oid, _, _, kind, rettype, retset, argnames = target
    if kind != "f":
        return None
    if oid == same:
        ret, rtype = ddl.returns_clause(f["returns"])
        new_ret = conn.execute("SELECT pg_catalog.to_regtype(%s)::oid::bigint", (rtype or ret,)).fetchone()[0]
        old_names = list(argnames or []) + [""] * len(arg_types)
        if (new_ret == rettype and ret.startswith("SETOF ") == retset
                and old_names[:len(arg_types)] == [a.get("name") or "" for a in f["args"]]):
            return None  # CREATE OR REPLACE does it in place (keeping its grants)
    return catalog.function_ref(conn, oid)


@router.get("/functions")
def list_functions(project_id: str, request: Request, db: DB, ctx: CTX, schema: str = "public", q: str = "",
                   offset: int = 0, limit: int = 100):
    _, pdb = _open(request, db, ctx, project_id, False)
    s = _schema_param(schema)
    return _read(pdb, lambda conn: catalog.functions(conn, pdb.owner, s, q[:63], offset, limit))


@router.get("/functions/{oid}")
def get_function(project_id: str, oid: int, request: Request, db: DB, ctx: CTX):
    from ...authz import EDITOR

    _, pdb = _open(request, db, ctx, project_id, False, level=EDITOR)  # bodies may hold anything: editors only
    out = _read(pdb, lambda conn: catalog.function_detail(conn, oid))
    if out is None:
        raise errors.NotFound("function not found")
    return out


@router.post("/functions")
def save_function(project_id: str, body: FunctionIn, request: Request, db: DB, ctx: CTX):
    proj, pdb = _open(request, db, ctx, project_id, True)
    f = body.model_dump(by_alias=True)
    f["args"] = [a.model_dump() for a in body.args]
    names = catalog.Names(pdb)

    def check(conn):
        _user_schema(conn, pdb, body.schema_)
        for s in body.search_path or []:
            if not conn.execute("SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname = %s", (s,)).fetchone():
                raise errors.InvalidRequest(f"search_path schema {s[:63]} doesn't exist")
        sql, types = ddl.function_sql(f, names)
        check_types(conn, types)
        if body.replace:
            rows = conn.execute("""SELECT p.oid::bigint, r.rolname, EXISTS (SELECT 1 FROM pg_catalog.pg_depend d
                    WHERE d.classid = 'pg_catalog.pg_proc'::pg_catalog.regclass AND d.objid = p.oid AND d.deptype = 'e'),
                    p.prokind::text, p.prorettype::bigint, p.proretset,
                    coalesce(p.proargnames[1:p.pronargs], '{}')
                FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
                JOIN pg_catalog.pg_roles r ON r.oid = p.proowner WHERE n.nspname = %s AND p.proname = %s""",
                                (body.schema_, body.name)).fetchall()
            if any(r[1] != pdb.owner or r[2] for r in rows):
                raise errors.Forbidden("that function belongs to an extension or the platform", policy="platform-schema")
            drop = _replaced_function(conn, body, f, types, rows)
            if drop is not None:
                sql = ddl.drop_function_sql(drop) + "\n" + sql
        return sql

    sql = _read(pdb, check)
    out = _apply(db, ctx, proj, pdb, "function.save", sql, body.schema_, body.name, preview=body.preview)
    if body.security_definer:
        out["warning"] = ("This function runs with the owner's rights and bypasses row-level security. Only "
                          "authenticated callers" + (" and anon" if body.allow_anon else "") + " may execute it.")
    return out


class Ref(Body):
    oid: int


@router.post("/functions:drop")
def drop_function(project_id: str, body: Ref, request: Request, db: DB, ctx: CTX):
    proj, pdb = _open(request, db, ctx, project_id, True)

    def check(conn):
        ref = catalog.function_ref(conn, body.oid)
        if ref is None:
            raise errors.NotFound("function not found")
        _user_schema(conn, pdb, ref["schema"])
        if ref["extension"] or ref["owner"] != pdb.owner:
            raise errors.Forbidden("that function belongs to an extension or the platform", policy="platform-schema")
        return ref

    ref = _read(pdb, check)
    return _apply(db, ctx, proj, pdb, "function.drop", ddl.drop_function_sql(ref), ref["schema"], ref["name"],
                  preview=body.preview)


# ---- triggers --------------------------------------------------------------------------------------

class TriggerIn(Body):
    schema_: str = Field(default="public", alias="schema", max_length=63)
    table: str = Field(max_length=63)
    name: str = Field(max_length=63)
    timing: str
    events: list[str] = Field(max_length=4)
    level: str = "ROW"
    function_oid: int


class TriggerRef(Body):
    schema_: str = Field(default="public", alias="schema", max_length=63)
    table: str = Field(max_length=63)
    name: str = Field(max_length=63)
    enabled: bool | None = None


@router.get("/triggers")
def list_triggers(project_id: str, request: Request, db: DB, ctx: CTX, schema: str = "public"):
    _, pdb = _open(request, db, ctx, project_id, False)
    s = _schema_param(schema)
    return _read(pdb, lambda conn: {**catalog.triggers(conn, s), "functions": catalog.trigger_functions(conn),
                                    "tables": catalog.tables(conn, s)})


def _user_trigger(conn, pdb, schema, table, name) -> None:
    _user_table(conn, pdb, schema, table, kinds=("r", "p", "v"))
    if name.startswith("_cp_"):
        raise errors.Forbidden("the platform's triggers (point-in-time restore's journal) can't be changed",
                               policy="platform-trigger")
    if not conn.execute("""SELECT 1 FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
            JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = %s AND c.relname = %s AND t.tgname = %s AND NOT t.tgisinternal""",
                        (schema, table, name)).fetchone():
        raise errors.NotFound(f"trigger {name[:63]} not found")


@router.post("/triggers")
def create_trigger(project_id: str, body: TriggerIn, request: Request, db: DB, ctx: CTX):
    proj, pdb = _open(request, db, ctx, project_id, True)
    t = body.model_dump(by_alias=True)

    def check(conn):
        _user_table(conn, pdb, body.schema_, body.table, kinds=("r", "p", "v"))
        fn = catalog.function_ref(conn, body.function_oid)
        if fn is None or fn["result"] != "trigger":
            raise errors.InvalidRequest("choose a function that returns trigger")
        if fn["schema"].startswith("_cp_"):
            raise errors.Forbidden("the platform's functions can't be used here", policy="platform-schema")
        return ddl.trigger_sql(t, fn)

    sql = _read(pdb, check)
    return _apply(db, ctx, proj, pdb, "trigger.create", sql, body.table, body.name, preview=body.preview)


@router.post("/triggers:toggle")
def toggle_trigger(project_id: str, body: TriggerRef, request: Request, db: DB, ctx: CTX):
    proj, pdb = _open(request, db, ctx, project_id, True)
    if body.enabled is None:
        raise errors.InvalidRequest("send enabled: true or false")
    _read(pdb, lambda conn: _user_trigger(conn, pdb, body.schema_, body.table, body.name))
    return _apply(db, ctx, proj, pdb, "trigger.enable" if body.enabled else "trigger.disable",
                  ddl.trigger_toggle_sql(body.schema_, body.table, body.name, body.enabled), body.table, body.name,
                  preview=body.preview)


@router.post("/triggers:drop")
def drop_trigger(project_id: str, body: TriggerRef, request: Request, db: DB, ctx: CTX):
    proj, pdb = _open(request, db, ctx, project_id, True)
    _read(pdb, lambda conn: _user_trigger(conn, pdb, body.schema_, body.table, body.name))
    return _apply(db, ctx, proj, pdb, "trigger.drop", ddl.drop_trigger_sql(body.schema_, body.table, body.name),
                  body.table, body.name, preview=body.preview)


# ---- enumerated types ------------------------------------------------------------------------------

class EnumIn(Body):
    schema_: str = Field(default="public", alias="schema", max_length=63)
    name: str = Field(max_length=63)
    values: list[str] = Field(max_length=200)


class EnumValueIn(Body):
    oid: int
    value: str = Field(max_length=63)
    before: str | None = Field(default=None, max_length=63)
    after: str | None = Field(default=None, max_length=63)


class EnumRenameIn(Body):
    oid: int
    old: str = Field(alias="from", max_length=63)
    new: str = Field(alias="to", max_length=63)


@router.get("/types")
def list_types(project_id: str, request: Request, db: DB, ctx: CTX, schema: str = "public"):
    _, pdb = _open(request, db, ctx, project_id, False)
    s = _schema_param(schema)
    return _read(pdb, lambda conn: catalog.enums(conn, s))


@router.post("/types")
def create_type(project_id: str, body: EnumIn, request: Request, db: DB, ctx: CTX):
    proj, pdb = _open(request, db, ctx, project_id, True)
    _read(pdb, lambda conn: _user_schema(conn, pdb, body.schema_))
    return _apply(db, ctx, proj, pdb, "type.create", ddl.enum_sql(body.schema_, body.name, body.values),
                  body.schema_, body.name, preview=body.preview)


def _user_enum(conn, pdb, oid: int) -> dict:
    ref = catalog.enum_ref(conn, oid)
    if ref is None:
        raise errors.NotFound("enumerated type not found")
    _user_schema(conn, pdb, ref["schema"])
    if ref["owner"] != pdb.owner:
        raise errors.Forbidden("that type isn't the project's", policy="platform-schema")
    return ref


@router.post("/types:add-value")
def add_type_value(project_id: str, body: EnumValueIn, request: Request, db: DB, ctx: CTX):
    proj, pdb = _open(request, db, ctx, project_id, True)
    ref = _read(pdb, lambda conn: _user_enum(conn, pdb, body.oid))
    return _apply(db, ctx, proj, pdb, "type.add_value", ddl.enum_add_sql(ref, body.value, body.before, body.after),
                  ref["name"], preview=body.preview)


@router.post("/types:rename-value")
def rename_type_value(project_id: str, body: EnumRenameIn, request: Request, db: DB, ctx: CTX):
    proj, pdb = _open(request, db, ctx, project_id, True)
    ref = _read(pdb, lambda conn: _user_enum(conn, pdb, body.oid))
    return _apply(db, ctx, proj, pdb, "type.rename_value", ddl.enum_rename_sql(ref, body.old, body.new),
                  ref["name"], preview=body.preview)


@router.post("/types:drop")
def drop_type(project_id: str, body: Ref, request: Request, db: DB, ctx: CTX):
    proj, pdb = _open(request, db, ctx, project_id, True)

    def check(conn):
        ref = _user_enum(conn, pdb, body.oid)
        deps = catalog.enum_dependents(conn, body.oid)
        if deps:
            raise errors.Conflict(f"{ref['name']} is still used by: {'; '.join(deps)}", dependents=deps,
                                  next_step="Change or drop those first.")
        return ref

    ref = _read(pdb, check)
    return _apply(db, ctx, proj, pdb, "type.drop", ddl.drop_enum_sql(ref), ref["name"], preview=body.preview)


# ---- extensions ------------------------------------------------------------------------------------

class ExtensionIn(Body):
    name: str = Field(max_length=63)
    enabled: bool


def _extension_status(name: str, trusted: bool, plan: str) -> tuple[str, str | None]:
    if name in MANAGED_EXTENSIONS:
        return "managed", MANAGED_EXTENSIONS[name]
    if name in PLAN_EXTENSIONS.get(plan, frozenset()):
        return "available", None
    if name in UNSAFE_EXTENSIONS:
        return "blocked", f"Not allowed: it {UNSAFE_EXTENSIONS[name]}."
    if name not in ALLOWED_EXTENSIONS:
        return "blocked", "Not on Strata's allow-list."
    if not trusted:
        return "blocked", "Needs a superuser to install."
    return "available", None


@router.get("/extensions")
def list_extensions(project_id: str, request: Request, db: DB, ctx: CTX):
    _, pdb = _open(request, db, ctx, project_id, False)

    def go(conn):
        return conn.execute("""SELECT a.name, a.default_version, a.installed_version, coalesce(a.comment, ''),
                  x.nspname, r.rolname,
                  coalesce((SELECT bool_or(v.trusted) FROM pg_catalog.pg_available_extension_versions v
                            WHERE v.name = a.name), false)
            FROM pg_catalog.pg_available_extensions a
            LEFT JOIN pg_catalog.pg_extension e ON e.extname = a.name
            LEFT JOIN pg_catalog.pg_namespace x ON x.oid = e.extnamespace
            LEFT JOIN pg_catalog.pg_roles r ON r.oid = e.extowner ORDER BY a.name LIMIT 1000""").fetchall()

    out = []
    for name, default, installed, comment, schema, owner, trusted in _read(pdb, go):
        status, note = _extension_status(name, trusted, pdb.plan)
        if installed and status == "available" and owner != pdb.owner:
            status, note = "managed", "Installed by the platform."
        out.append({"name": name, "default_version": default, "installed_version": installed, "comment": comment,
                    "schema": schema, "status": status, "note": note})
    return {"extensions": out}


@router.post("/extensions")
def set_extension(project_id: str, body: ExtensionIn, request: Request, db: DB, ctx: CTX):
    proj, pdb = _open(request, db, ctx, project_id, True)

    def check(conn):
        row = conn.execute("""SELECT a.installed_version, r.rolname,
                  coalesce((SELECT bool_or(v.trusted) FROM pg_catalog.pg_available_extension_versions v
                            WHERE v.name = a.name), false)
            FROM pg_catalog.pg_available_extensions a LEFT JOIN pg_catalog.pg_extension e ON e.extname = a.name
            LEFT JOIN pg_catalog.pg_roles r ON r.oid = e.extowner WHERE a.name = %s""", (body.name,)).fetchone()
        if row is None:
            raise errors.NotFound(f"extension {body.name[:63]} isn't available on this server")
        return row

    installed, owner, trusted = _read(pdb, check)
    status, note = _extension_status(body.name, trusted, pdb.plan)
    if status != "available" or (installed and owner != pdb.owner):
        raise errors.Forbidden(f"{body.name} can't be {'enabled' if body.enabled else 'disabled'} here: "
                               f"{note or 'it is managed by the platform.'}", policy="extension-allow-list",
                               next_step="Vector search is turned on from the Engines page." if body.name == "vector"
                               else None)
    if body.enabled == bool(installed):
        return {"applied": False, "sql": "", "note": f"{body.name} is already {'on' if installed else 'off'}"}
    return _apply(db, ctx, proj, pdb, "extension.enable" if body.enabled else "extension.disable",
                  ddl.extension_sql(body.name, body.enabled, pdb), body.name, preview=body.preview)


# ---- indexes ---------------------------------------------------------------------------------------

class IndexIn(Body):
    schema_: str = Field(default="public", alias="schema", max_length=63)
    table: str = Field(max_length=63)
    columns: list[str] = Field(max_length=32)
    method: str = "btree"
    unique: bool = False
    where: str | None = Field(default=None, max_length=4000)
    name: str | None = Field(default=None, max_length=63)
    opclass: str | None = Field(default=None, max_length=63)
    concurrently: bool = True


class IndexDrop(Body):
    oid: int
    concurrently: bool = True


def _advisor(pdb, category: str) -> list[dict]:
    from ..tools import get_advisors

    try:
        return [a for a in get_advisors(pdb)["advisors"] if a.get("category") == category]
    except errors.ControlPlaneError:
        return []


@router.get("/indexes")
def list_indexes(project_id: str, request: Request, db: DB, ctx: CTX, schema: str = "public"):
    _, pdb = _open(request, db, ctx, project_id, False)
    s = _schema_param(schema)
    out = _read(pdb, lambda conn: {**catalog.indexes(conn, s), "tables": catalog.tables(conn, s),
                                   "vector": bool(conn.execute("SELECT 1 FROM pg_catalog.pg_extension "
                                                               "WHERE extname = 'vector'").fetchone())})
    out["suggestions"] = _advisor(pdb, "performance") if s == "public" else []
    return out


@router.post("/indexes")
def create_index(project_id: str, body: IndexIn, request: Request, db: DB, ctx: CTX):
    proj, pdb = _open(request, db, ctx, project_id, True)
    spec = body.model_dump(by_alias=True)

    def check(conn):
        info = _user_table(conn, pdb, body.schema_, body.table, kinds=("r", "p", "m"))
        where = None
        if body.where and body.where.strip():
            where = scan_expression(body.where, "WHERE")
            parse_expression(conn, where, qname(body.schema_, body.table, "table"), "WHERE")
        opclasses = {}
        if body.opclass:
            row = conn.execute("""SELECT n.nspname FROM pg_catalog.pg_opclass o JOIN pg_catalog.pg_am am ON am.oid = o.opcmethod
                JOIN pg_catalog.pg_namespace n ON n.oid = o.opcnamespace WHERE am.amname = %s AND o.opcname = %s
                ORDER BY n.nspname = 'pg_catalog' DESC LIMIT 1""", (body.method, body.opclass)).fetchone()
            if row is None:
                raise errors.InvalidRequest(f"operator class {body.opclass[:63]} doesn't exist for {body.method[:20]}")
            opclasses[body.opclass] = qname(row[0], body.opclass, "operator class")
        if info["kind"] == "p":
            # Postgres can't build an index on a partitioned table CONCURRENTLY (it builds one per
            # partition in a single transaction): the form's default would always fail there.
            spec["concurrently"] = False
        return ddl.index_sql(spec, info, where, opclasses)

    (sql, name) = _read(pdb, check, owner=True)
    if body.preview:
        return {"applied": False, "sql": sql}
    if spec["concurrently"]:
        return _concurrently(db, ctx, proj, pdb, "index.create", sql, body.schema_, name, True)
    return _apply(db, ctx, proj, pdb, "index.create", sql, body.table, name)


@router.post("/indexes:drop")
def drop_index(project_id: str, body: IndexDrop, request: Request, db: DB, ctx: CTX):
    proj, pdb = _open(request, db, ctx, project_id, True)

    def check(conn):
        ref = catalog.index_ref(conn, body.oid)
        if ref is None:
            raise errors.NotFound("index not found")
        _user_table(conn, pdb, ref["schema"], ref["table"], kinds=("r", "p", "m"))
        if ref["constraint"]:
            raise errors.Conflict(f"{ref['name']} backs a primary key or unique constraint",
                                  next_step="Drop the constraint instead (in the SQL editor).")
        return ref

    ref = _read(pdb, check)
    concurrently = body.concurrently and not ref["partitioned"]  # a partitioned index can't go CONCURRENTLY
    sql = ddl.drop_index_sql(ref, concurrently)
    if body.preview:
        return {"applied": False, "sql": sql}
    if concurrently:
        return _concurrently(db, ctx, proj, pdb, "index.drop", sql, ref["schema"], ref["name"], False)
    return _apply(db, ctx, proj, pdb, "index.drop", sql, ref["name"])


# ---- publications ----------------------------------------------------------------------------------

class PubTable(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_: str = Field(default="public", alias="schema", max_length=63)
    table: str = Field(max_length=63)


class PublicationIn(Body):
    name: str = Field(max_length=63)
    tables: list[PubTable] = Field(max_length=100)
    operations: list[str] | None = None


class PublicationRef(Body):
    name: str = Field(max_length=63)


@router.get("/publications")
def list_publications(project_id: str, request: Request, db: DB, ctx: CTX):
    from . import publications as P

    _, pdb = _open(request, db, ctx, project_id, False)
    wal = _read(pdb, lambda conn: conn.execute("SELECT current_setting('wal_level')").fetchone()[0])
    return {"publications": P.list_publications(pdb), "wal_level": wal,
            "tables": _read(pdb, lambda conn: catalog.tables(conn, "public"))}


def _pub(db, ctx, proj, pdb, action: str, body, tables=None):
    from . import publications as P

    plan = P._plan(pdb, action, body.name, tables, getattr(body, "operations", None), internal=False)
    return _apply(db, ctx, proj, pdb, f"publication.{action}", plan, body.name, preview=body.preview)


@router.post("/publications")
def create_publication(project_id: str, body: PublicationIn, request: Request, db: DB, ctx: CTX):
    proj, pdb = _open(request, db, ctx, project_id, True)
    return _pub(db, ctx, proj, pdb, "create", body, [{"schema": t.schema_, "table": t.table} for t in body.tables])


@router.post("/publications:update")
def update_publication(project_id: str, body: PublicationIn, request: Request, db: DB, ctx: CTX):
    proj, pdb = _open(request, db, ctx, project_id, True)
    return _pub(db, ctx, proj, pdb, "alter", body, [{"schema": t.schema_, "table": t.table} for t in body.tables])


@router.post("/publications:drop")
def drop_publication(project_id: str, body: PublicationRef, request: Request, db: DB, ctx: CTX):
    proj, pdb = _open(request, db, ctx, project_id, True)
    return _pub(db, ctx, proj, pdb, "drop", body)


# ---- policies (row-level security) -----------------------------------------------------------------

class PolicyIn(Body):
    schema_: str = Field(default="public", alias="schema", max_length=63)
    table: str = Field(max_length=63)
    name: str = Field(max_length=63)
    command: str = "ALL"
    permissive: bool = True
    roles: list[str] = Field(default_factory=lambda: ["public"], max_length=20)
    using: str | None = Field(default=None, max_length=4000)
    check: str | None = Field(default=None, max_length=4000)
    replace: str | None = Field(default=None, max_length=63)


class PolicyRef(Body):
    schema_: str = Field(default="public", alias="schema", max_length=63)
    table: str = Field(max_length=63)
    name: str = Field(max_length=63)


class RlsIn(Body):
    schema_: str = Field(default="public", alias="schema", max_length=63)
    table: str = Field(max_length=63)
    enabled: bool


@router.get("/policies")
def list_policies(project_id: str, request: Request, db: DB, ctx: CTX, schema: str = "public"):
    _, pdb = _open(request, db, ctx, project_id, False)
    s = _schema_param(schema)
    names = catalog.Names(pdb)
    out = _read(pdb, lambda conn: {**catalog.policies(conn, names, s),
                                   "roles": [r["name"] for r in catalog.roles(conn, names)
                                             if r["custom"] or r["name"] in ("anon", "authenticated")]})
    out["advisors"] = _advisor(pdb, "security") if s == "public" else []
    return out


def _policy_roles(conn, pdb, roles: list[str]) -> list[str]:
    names = catalog.Names(pdb)
    custom = {r["name"]: r["db_role"] for r in catalog.roles(conn, names) if r["custom"]}
    out = []
    for r in roles or ["public"]:
        if r == "public":
            out.append("PUBLIC")
        elif r == "anon":
            out.append(ident(pdb.anon))
        elif r == "authenticated":
            out.append(ident(pdb.authenticated))
        elif r in custom:
            out.append(ident(custom[r]))
        else:
            raise errors.InvalidRequest(f"role {str(r)[:63]} can't be used in a policy",
                                        next_step="Use public, anon, authenticated, or a custom role.")
    return list(dict.fromkeys(out))


@router.post("/policies")
def save_policy(project_id: str, body: PolicyIn, request: Request, db: DB, ctx: CTX):
    proj, pdb = _open(request, db, ctx, project_id, True)
    p = body.model_dump(by_alias=True)

    def check(conn):
        _user_table(conn, pdb, body.schema_, body.table)
        table_sql = qname(body.schema_, body.table, "table")
        using = check_ = None
        if body.using and body.using.strip():
            using = scan_expression(body.using, "USING")
            parse_expression(conn, using, table_sql, "USING")
        if body.check and body.check.strip():
            check_ = scan_expression(body.check, "WITH CHECK")
            parse_expression(conn, check_, table_sql, "WITH CHECK")
        if body.replace and not catalog.policy_exists(conn, body.schema_, body.table, body.replace):
            raise errors.NotFound(f"policy {body.replace[:63]} not found")
        return ddl.policy_sql(p, _policy_roles(conn, pdb, body.roles), using, check_)

    sql = _read(pdb, check, owner=True)
    return _apply(db, ctx, proj, pdb, "policy.save", sql, body.table, body.name, preview=body.preview)


@router.post("/policies:drop")
def drop_policy(project_id: str, body: PolicyRef, request: Request, db: DB, ctx: CTX):
    proj, pdb = _open(request, db, ctx, project_id, True)

    def check(conn):
        _user_table(conn, pdb, body.schema_, body.table)
        if not catalog.policy_exists(conn, body.schema_, body.table, body.name):
            raise errors.NotFound(f"policy {body.name[:63]} not found")

    _read(pdb, check)
    return _apply(db, ctx, proj, pdb, "policy.drop", ddl.drop_policy_sql(body.schema_, body.table, body.name),
                  body.table, body.name, preview=body.preview)


@router.post("/policies:rls")
def set_rls(project_id: str, body: RlsIn, request: Request, db: DB, ctx: CTX):
    proj, pdb = _open(request, db, ctx, project_id, True)
    _read(pdb, lambda conn: _user_table(conn, pdb, body.schema_, body.table))
    return _apply(db, ctx, proj, pdb, "rls.enable" if body.enabled else "rls.disable",
                  ddl.rls_sql(body.schema_, body.table, body.enabled), body.table, preview=body.preview)


# ---- roles -----------------------------------------------------------------------------------------

class RoleIn(Body):
    name: str = Field(max_length=63)
    grant_to: list[str] = Field(default_factory=lambda: ["authenticated"], max_length=2)
    attributes: list[str] = Field(default_factory=list, max_length=10)


class RoleRef(Body):
    name: str = Field(max_length=63)


@router.get("/roles")
def list_roles(project_id: str, request: Request, db: DB, ctx: CTX):
    _, pdb = _open(request, db, ctx, project_id, False)
    return {"roles": _read(pdb, lambda conn: catalog.roles(conn, catalog.Names(pdb)))}


def _admin(request: Request, statements: list[str]) -> None:
    """The engine's admin runs statements built only from platform-chosen names and validated values."""
    import psycopg

    from ..dataplane import _engine, _pg_error

    backend = _engine(request)
    try:
        for s in statements:
            backend._run(s)
    except psycopg.Error as exc:
        raise _pg_error(exc) from None


@router.post("/roles")
def create_role(project_id: str, body: RoleIn, request: Request, db: DB, ctx: CTX):
    from . import roles as R

    proj, pdb = _open(request, db, ctx, project_id, True)
    R.check_attributes(body.attributes)
    names = catalog.Names(pdb)

    def facts(conn):
        existing = [r for r in catalog.roles(conn, names) if r["custom"]]
        return int(conn.execute("SHOW server_version_num").fetchone()[0]), existing

    version, existing = _read(pdb, facts)
    role, stmts = R.create_statements(pdb, body.name, body.grant_to, version)
    if any(r["db_role"] == role for r in existing):
        raise errors.Conflict(f"role {body.name} already exists")
    if len(existing) >= R.MAX_CUSTOM_ROLES:
        raise errors.Conflict(f"a project has at most {R.MAX_CUSTOM_ROLES} custom roles")
    sql = ";\n".join(stmts) + ";"
    if body.preview:
        return {"applied": False, "sql": sql}
    try:
        _admin(request, stmts)
    except errors.ControlPlaneError as exc:
        _audit(db, ctx, proj, "role.create", sql, "failed", error=str(exc)[:300])
        raise
    _audit(db, ctx, proj, "role.create", sql, "ok", role=body.name)
    return {"applied": True, "sql": sql, "role": body.name}


@router.post("/roles:drop")
def drop_role(project_id: str, body: RoleRef, request: Request, db: DB, ctx: CTX):
    from . import roles as R

    proj, pdb = _open(request, db, ctx, project_id, True)
    names = catalog.Names(pdb)

    def check(conn):
        found = next((r for r in catalog.roles(conn, names) if r["name"] == body.name), None)
        if found is None:
            raise errors.NotFound(f"role {body.name[:63]} not found")
        if not found["custom"]:
            raise errors.Forbidden(f"{body.name} is one of the platform's roles and can't be changed",
                                   policy="platform-role")
        deps = conn.execute("""SELECT count(*) FROM pg_catalog.pg_shdepend d
            JOIN pg_catalog.pg_database x ON x.oid = d.dbid
            WHERE x.datname = current_database() AND d.refclassid = 'pg_catalog.pg_authid'::pg_catalog.regclass
              AND d.refobjid = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = %s)""",
                            (found["db_role"],)).fetchone()[0]
        if deps:
            raise errors.Conflict(f"{body.name} is still used by {deps} grant(s) or polic(ies)",
                                  next_step="Remove the policies and grants that name it first.")
        return found["db_role"]

    role = _read(pdb, check)
    stmts = R.drop_statements(role)
    sql = ";\n".join(stmts) + ";"
    if body.preview:
        return {"applied": False, "sql": sql}
    try:
        _admin(request, stmts)
    except errors.ControlPlaneError as exc:
        _audit(db, ctx, proj, "role.drop", sql, "failed", error=str(exc)[:300])
        if getattr(exc, "details", {}).get("pg_code") == "2BP01":
            raise errors.Conflict(f"{body.name} is still used on a branch of this database",
                                  next_step="Delete the branch, or remove its policies and grants there.") from None
        raise
    _audit(db, ctx, proj, "role.drop", sql, "ok", role=body.name)
    return {"applied": True, "sql": sql}


# ---- settings --------------------------------------------------------------------------------------

class SettingsIn(Body):
    anon_statement_timeout_ms: int | None = None
    authenticated_statement_timeout_ms: int | None = None
    idle_in_transaction_ms: int | None = None
    work_mem_mb: int | None = None


@router.get("/settings")
def get_settings(project_id: str, request: Request, db: DB, ctx: CTX):
    from ..dataplane import _url
    from . import settings as ST

    proj, pdb = _open(request, db, ctx, project_id, False)
    out = _read(pdb, lambda conn: ST.view(conn, pdb), owner=True)
    from ...models import Resource

    ep = db.get(Resource, pdb.endpoint_id)
    o = (ep.outputs or {}) if ep is not None else {}
    out["connection"] = {"api_url": _url(request, proj), "host": o.get("host"), "port": o.get("port"),
                         "database": o.get("database"), "user": o.get("user"), "endpoint": ep.name if ep else None}
    out["plan"] = pdb.plan
    return out


@router.patch("/settings")
def patch_settings(project_id: str, body: SettingsIn, request: Request, db: DB, ctx: CTX):
    from ..dataplane import _cache
    from . import settings as ST

    proj, pdb = _open(request, db, ctx, project_id, True)
    changes: dict[str, Any] = {k: getattr(body, k) for k in body.model_fields_set if k != "preview"}
    if not changes:
        raise errors.InvalidRequest("nothing to change")
    database = _read(pdb, lambda conn: conn.execute("SELECT current_database()").fetchone()[0])
    stmts = ST.statements(pdb, database, changes)
    sql = ";\n".join(stmts) + ";"
    if body.preview:
        return {"applied": False, "sql": sql}
    try:
        _admin(request, stmts)
    except errors.ControlPlaneError as exc:
        _audit(db, ctx, proj, "settings.update", sql, "failed", error=str(exc)[:300])
        raise
    _audit(db, ctx, proj, "settings.update", sql, "ok", changes=changes)
    for k in [k for k in _cache(request) if k[0] == proj.id]:
        _cache(request).pop(k, None)  # the API applies the new timeouts from the next request
    return {"applied": True, "sql": sql}


# ---- migrations ------------------------------------------------------------------------------------

@router.get("/migrations")
def list_migrations(project_id: str, request: Request, db: DB, ctx: CTX):
    from ...authz import EDITOR
    from .history import history

    proj, pdb = _open(request, db, ctx, project_id, False, level=EDITOR)  # holds the SQL itself: editors only
    return history(db, pdb, proj.id)
