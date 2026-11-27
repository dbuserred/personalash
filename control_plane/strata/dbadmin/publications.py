"""Publications (logical replication): an internal API the Database page and Pipelines share.

  list_publications(pdb)                                  every publication, its tables and operations
  create_publication(pdb, name, tables, operations, ...)  CREATE PUBLICATION ... FOR TABLE ...
  set_publication(pdb, name, tables, operations, ...)     ALTER PUBLICATION ... SET TABLE ..., SET (publish)
  drop_publication(pdb, name, ...)                        DROP PUBLICATION
  publication_sql(...)                                    the DDL, without running it

`tables` is a list of (schema, table). Each must be an ordinary table the project's owner owns,
outside the platform's schemas (auth, storage, strata, extensions, _cp_*): a publication of
auth.users would stream password hashes to whoever subscribes (TM-DBADMIN-3). FOR ALL TABLES and
FOR TABLES IN SCHEMA need a superuser and would include the platform's tables, so neither is
offered. Names starting with `_cp_` or `strata_` belong to the platform: only callers that pass
`internal=True` (Pipelines) may create or change them, and the Database page never does.

The DDL runs as the owner through the audited migration path (strata/tools.py apply_migration: one
transaction, in a DO block, recorded in strata.migrations). The caller writes the control plane's
audit event (it has the person's context): routes.py does, with the SQL's SHA-256.
"""
from __future__ import annotations

from ... import errors
from .sqlbuild import (
    NEW_NAME,
    ident,
    is_platform_schema,
    migration_name,
    new_name,
    qname,
)

PLATFORM_PREFIXES = ("_cp_", "strata_")
OPERATIONS = ("insert", "update", "delete", "truncate")
MAX_TABLES = 100


def is_platform_publication(name: str) -> bool:
    return name.startswith(PLATFORM_PREFIXES)


def _name(name: str, internal: bool) -> str:
    if internal:  # Pipelines: its own names may use the platform's prefixes
        if not isinstance(name, str) or not NEW_NAME.match(name):
            raise errors.InvalidRequest("publication name must be lower case letters, digits and underscores")
        return name
    name = new_name(name, "publication name")
    if is_platform_publication(name):
        raise errors.Forbidden(f"publication {name} belongs to the platform", policy="platform-publication",
                               next_step="Choose a name that doesn't start with _cp_ or strata_.")
    return name


def _ops(operations) -> list[str]:
    ops = list(OPERATIONS) if operations is None else [str(o).lower() for o in operations]
    if not ops or any(o not in OPERATIONS for o in ops) or len(set(ops)) != len(ops):
        raise errors.InvalidRequest("operations are some of insert, update, delete, truncate")
    return ops


def _check_tables(conn, owner: str, tables) -> list[tuple[str, str]]:
    if not isinstance(tables, list) or not tables or len(tables) > MAX_TABLES:
        raise errors.InvalidRequest(f"choose 1 to {MAX_TABLES} tables")
    out = []
    for t in tables:
        schema, table = (t.get("schema", "public"), t.get("table")) if isinstance(t, dict) else (t[0], t[1])
        if not isinstance(schema, str) or not isinstance(table, str):
            raise errors.InvalidRequest("each table is {schema, table}")
        if is_platform_schema(schema):
            raise errors.Forbidden(f"{schema}.{table} is a platform table and can't be published",
                                   policy="platform-schema")
        row = conn.execute("""SELECT c.relkind::text, r.rolname FROM pg_catalog.pg_class c
            JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace JOIN pg_catalog.pg_roles r ON r.oid = c.relowner
            WHERE n.nspname = %s AND c.relname = %s""", (schema, table)).fetchone()
        if row is None or row[0] not in ("r", "p"):
            raise errors.NotFound(f"table {schema}.{table} not found")
        if row[1] != owner:
            raise errors.Forbidden(f"{schema}.{table} isn't the project's table", policy="platform-schema")
        out.append((schema, table))
    if len(set(out)) != len(out):
        raise errors.InvalidRequest("a table is listed twice")
    return out


def _existing(conn, name: str, owner: str) -> dict | None:
    row = conn.execute("""SELECT r.rolname, p.puballtables FROM pg_catalog.pg_publication p
        JOIN pg_catalog.pg_roles r ON r.oid = p.pubowner WHERE p.pubname = %s""", (name,)).fetchone()
    return None if row is None else {"owner": row[0], "all_tables": row[1], "own": row[0] == owner}


def publication_sql(action: str, name: str, tables: list[tuple[str, str]] | None = None,
                    operations: list[str] | None = None) -> str:
    n = ident(name)
    if action == "drop":
        return f"DROP PUBLICATION {n};"
    tl = ", ".join(qname(s, t, "table") for s, t in tables or [])
    publish = ", ".join(operations or OPERATIONS)
    if action == "create":
        return f"CREATE PUBLICATION {n} FOR TABLE {tl} WITH (publish = '{publish}');"
    return f"ALTER PUBLICATION {n} SET TABLE {tl};\nALTER PUBLICATION {n} SET (publish = '{publish}');"


def list_publications(pdb) -> list[dict]:
    from ..tools import _run_read
    from . import catalog

    return _run_read(pdb, lambda conn: catalog.publications(conn, pdb.owner))


def _plan(pdb, action: str, name: str, tables, operations, internal: bool) -> str:
    from ..tools import _run_read

    name = _name(name, internal)
    ops = _ops(operations) if action != "drop" else None

    def check(conn):
        cur = _existing(conn, name, pdb.owner)
        if action == "create" and cur is not None:
            raise errors.Conflict(f"publication {name} already exists")
        if action != "create":
            if cur is None:
                raise errors.NotFound(f"publication {name} not found")
            if not cur["own"]:
                raise errors.Forbidden(f"publication {name} belongs to the platform", policy="platform-publication")
        return _check_tables(conn, pdb.owner, tables) if action != "drop" else None

    tl = _run_read(pdb, check)
    return publication_sql(action, name, tl, ops)


def run(pdb, sql: str, name: str, action: str, applied_by: str) -> dict:
    from ..tools import apply_migration

    out = apply_migration(pdb, migration_name(action, "publication", name), sql, applied_by)
    return {**out, "sql": sql}


def create_publication(pdb, name: str, tables, operations=None, *, applied_by: str, internal: bool = False) -> dict:
    return run(pdb, _plan(pdb, "create", name, tables, operations, internal), name, "create", applied_by)


def set_publication(pdb, name: str, tables, operations=None, *, applied_by: str, internal: bool = False) -> dict:
    return run(pdb, _plan(pdb, "alter", name, tables, operations, internal), name, "alter", applied_by)


def drop_publication(pdb, name: str, *, applied_by: str, internal: bool = False) -> dict:
    return run(pdb, _plan(pdb, "drop", name, None, None, internal), name, "drop", applied_by)
