"""What AI clients can do with a Strata project: the tools behind the project's MCP server and the
dashboard's assistant.

Every tool works on the project's own Postgres through `ProjectDB`, as the project's owner.
Read-only tools run one statement at a time (a prepared statement, so no `; COMMIT; ...` tail)
inside a READ ONLY transaction: they can't change anything, whatever the SQL says. Writes are a
separate tool (`apply_migration`) that only read-write agents get, and every migration is
recorded in the project's `strata.migrations` table.
"""
from __future__ import annotations

import json
import re
from typing import Any

from sqlalchemy import select

from .. import errors
from .dataplane import MAX_ROWS, ProjectDB, _cell, _pg_error, _tables, column_types

ROW_LIMIT = 200          # rows a tool returns to a model (it can always ask for fewer)
TEXT_LIMIT = 20_000      # characters of a tool result


def _run_owner(pdb: ProjectDB, fn):
    import psycopg

    try:
        conn = pdb.connect("service_role", {"role": "service_role"})
    except psycopg.OperationalError as exc:
        raise errors.Unavailable("the project's database can't be reached", retry_after=2) from exc
    try:
        with conn:
            return fn(conn)
    except psycopg.Error as exc:
        raise _pg_error(exc) from None
    finally:
        conn.close()


def run_sql(pdb: ProjectDB, query: str, *, read_only: bool) -> dict:
    """One statement. Read-only: in a READ ONLY transaction, as a prepared statement."""
    if not isinstance(query, str) or not query.strip():
        raise errors.InvalidRequest("query is empty")
    if len(query) > 100_000:
        raise errors.InvalidRequest("query is too long")

    def go(conn):
        if read_only:
            conn.execute("SET TRANSACTION READ ONLY")
            cur = conn.execute(query, prepare=True)
        else:
            cur = conn.execute(query)
            while cur.nextset():
                pass
        out: dict[str, Any] = {"command": cur.statusmessage, "rowcount": cur.rowcount}
        if cur.description:
            rows = cur.fetchmany(ROW_LIMIT + 1)
            out["columns"] = [c.name for c in cur.description]
            out["types"] = column_types(conn, cur)
            out["rows"] = [[_cell(v) for v in r] for r in rows[:ROW_LIMIT]]
            out["truncated"] = len(rows) > ROW_LIMIT
        return out

    return _run_owner(pdb, go)


MIGRATIONS_SQL = """
CREATE SCHEMA IF NOT EXISTS strata;
CREATE TABLE IF NOT EXISTS strata.migrations (
  version text PRIMARY KEY,
  name text NOT NULL,
  statements text NOT NULL,
  applied_by text,
  applied_at timestamptz NOT NULL DEFAULT now()
)"""


def apply_migration(pdb: ProjectDB, name: str, query: str, applied_by: str) -> dict:
    """DDL and data changes, in one transaction, recorded with a version."""
    if not re.match(r"^[a-z0-9_]{1,80}$", name or ""):
        raise errors.InvalidRequest("name the migration in snake_case, e.g. create_todos")
    if not isinstance(query, str) or not query.strip():
        raise errors.InvalidRequest("query is empty")

    def go(conn):
        conn.execute(MIGRATIONS_SQL)
        version = conn.execute("SELECT to_char(clock_timestamp(), 'YYYYMMDDHH24MISSMS')").fetchone()[0]
        cur = conn.execute(query)
        while cur.nextset():
            pass
        conn.execute("INSERT INTO strata.migrations (version, name, statements, applied_by) VALUES (%s, %s, %s, %s)",
                     (version, name, query, applied_by))
        return {"version": version, "name": name, "applied": True}

    return _run_owner(pdb, go)


def list_migrations(pdb: ProjectDB) -> dict:
    def go(conn):
        if not conn.execute("SELECT to_regclass('strata.migrations')").fetchone()[0]:
            return {"migrations": []}
        rows = conn.execute("SELECT version, name, applied_by, applied_at FROM strata.migrations ORDER BY version").fetchall()
        return {"migrations": [{"version": v, "name": n, "applied_by": b, "applied_at": a.isoformat()}
                               for v, n, b, a in rows]}

    return _run_owner(pdb, go)


def list_tables(pdb: ProjectDB) -> dict:
    tables = _run_owner(pdb, lambda conn: _tables(conn))
    return {"tables": [{"name": t["name"], "rls_enabled": t["rls_enabled"], "policies": t["policies"],
                        "rows_estimate": t["rows_estimate"],
                        "columns": [{k: c[k] for k in ("name", "type", "nullable", "default", "primary_key")}
                                    for c in t["columns"]]} for t in tables]}


OWNER_NAMES = ("user_id", "owner_id", "owner", "created_by", "author_id")


def _own_rows_fix(conn, table: str, cmd: str) -> str:
    """A policy that lets each signed-in user reach their own rows, written for the table as it is:
    on its owner column if it has one (a uuid defaulting to auth.uid(), or a usual name), otherwise
    adding user_id first. INSERT policies take WITH CHECK; SELECT and DELETE take USING."""
    cols = conn.execute("""SELECT a.attname, format_type(a.atttypid, a.atttypmod), pg_get_expr(d.adbin, d.adrelid)
          FROM pg_attribute a LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
          WHERE a.attrelid = ('public.' || quote_ident(%s))::regclass AND a.attnum > 0 AND NOT a.attisdropped""",
                        (table,)).fetchall()
    uuid_cols = [(n, dflt) for n, typ, dflt in cols if typ == "uuid"]
    col = next((n for n, dflt in uuid_cols if dflt and "auth.uid()" in dflt), None) \
        or next((n for n in OWNER_NAMES for c, _ in uuid_cols if c == n), None)
    pre = ""
    if col is None:
        col = "user_id" if "user_id" not in {c[0] for c in cols} else "owner_id"
        pre = f"alter table public.{table} add column {col} uuid default auth.uid(); -- existing rows get NULL\n"
    cond = f"({col} = auth.uid())"
    clause = {"insert": f"with check {cond}", "select": f"using {cond}", "delete": f"using {cond}"}.get(
        cmd, f"using {cond} with check {cond}")
    return f"{pre}create policy \"own rows{'' if cmd == 'all' else ' ' + cmd}\" on public.{table} for {cmd} {clause};"


def get_advisors(pdb: ProjectDB) -> dict:
    """Security and performance findings, like a linter for the schema."""

    def go(conn):
        found = []
        for name, rls, policies in conn.execute("""SELECT c.relname, c.relrowsecurity,
                (SELECT count(*) FROM pg_policy p WHERE p.polrelid = c.oid)
              FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
              WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') ORDER BY 1""").fetchall():
            if not rls:
                found.append({"level": "error", "category": "security", "table": name,
                              "title": "Row-level security is off",
                              "detail": f"Anyone with the anon key can read and change public.{name}.",
                              "fix": f"alter table public.{name} enable row level security; -- then add policies"})
            elif policies == 0:
                found.append({"level": "info", "category": "security", "table": name,
                              "title": "Row-level security is on, with no policies",
                              "detail": f"Only the service key can reach public.{name} until a policy allows more.",
                              "fix": _own_rows_fix(conn, name, "all")})
        # Policies: which commands they cover, and the columns they filter on.
        CMD = {"r": "SELECT", "a": "INSERT", "w": "UPDATE", "d": "DELETE"}
        pol: dict[str, dict] = {}
        for tbl, cmd, qual, check in conn.execute("""SELECT c.relname, p.polcmd::text,
                pg_get_expr(p.polqual, p.polrelid), pg_get_expr(p.polwithcheck, p.polrelid)
              FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid JOIN pg_namespace n ON n.oid = c.relnamespace
              WHERE n.nspname = 'public' AND c.relrowsecurity""").fetchall():
            t = pol.setdefault(tbl, {"cmds": set(), "exprs": []})
            t["cmds"] |= set(CMD.values()) if cmd == "*" else {CMD.get(cmd, cmd)}
            t["exprs"] += [e for e in (qual, check) if e]
        for tbl, t in sorted(pol.items()):
            missing = [c for c in CMD.values() if c not in t["cmds"]]
            if missing:
                found.append({"level": "info", "category": "security", "table": tbl,
                              "title": f"No policy allows {', '.join(missing)}",
                              "detail": f"Signed-in users and anon can't {'/'.join(m.lower() for m in missing)} "
                                        f"rows in public.{tbl}; only the service key can. Fine if intended.",
                              "fix": _own_rows_fix(conn, tbl, missing[0].lower())})
            cols = [r[0] for r in conn.execute("""SELECT a.attname FROM pg_attribute a
                  WHERE a.attrelid = ('public.' || quote_ident(%s))::regclass AND a.attnum > 0 AND NOT a.attisdropped""",
                                               (tbl,)).fetchall()]
            lead = {r[0] for r in conn.execute("""SELECT a.attname FROM pg_index i
                  JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0]
                  WHERE i.indrelid = ('public.' || quote_ident(%s))::regclass""", (tbl,)).fetchall()}
            text = " ".join(t["exprs"])
            for col in cols:
                if col not in lead and re.search(rf"\b{re.escape(col)}\b", text):
                    found.append({"level": "info", "category": "performance", "table": tbl,
                                  "title": f"Policy column {col} has no index",
                                  "detail": f"Every query on public.{tbl} filters on {col} through its policy; "
                                            f"without an index that scans the table as it grows.",
                                  "fix": f"create index on public.{tbl} ({col});"})
        for fn, in conn.execute("""SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
              WHERE n.nspname = 'public' AND p.prosecdef
                AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e')""").fetchall():
            found.append({"level": "warn", "category": "security", "function": fn,
                          "title": "SECURITY DEFINER function in public",
                          "detail": f"public.{fn} runs with its owner's rights and anon can call it over RPC.",
                          "fix": f"revoke execute on function public.{fn} from public; -- or make it SECURITY INVOKER"})
        for tbl, col in conn.execute("""SELECT c.conrelid::regclass::text, a.attname
              FROM pg_constraint c JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = c.conkey[1]
              JOIN pg_namespace n ON n.oid = c.connamespace
              WHERE c.contype = 'f' AND n.nspname = 'public' AND NOT EXISTS (
                SELECT 1 FROM pg_index i WHERE i.indrelid = c.conrelid AND i.indkey[0] = c.conkey[1])""").fetchall():
            found.append({"level": "info", "category": "performance", "table": tbl,
                          "title": "Foreign key without an index",
                          "detail": f"Joins and deletes on {tbl}.{col} scan the whole table.",
                          "fix": f"create index on {tbl} ({col});"})
        # Vector search: a similarity query on a vector column with no HNSW or IVFFlat index reads
        # every row.
        for tbl, col, est in conn.execute("""SELECT c.relname, a.attname,
                greatest(c.reltuples, coalesce((SELECT s.n_live_tup FROM pg_stat_user_tables s WHERE s.relid = c.oid), 0))
              FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace
              WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') AND NOT a.attisdropped
                AND a.atttypid = to_regtype('public.vector')
                AND NOT EXISTS (SELECT 1 FROM pg_index i JOIN pg_class ic ON ic.oid = i.indexrelid
                                JOIN pg_am am ON am.oid = ic.relam
                                WHERE i.indrelid = c.oid AND a.attnum = ANY(i.indkey) AND am.amname IN ('hnsw', 'ivfflat'))
              ORDER BY 1, 2""").fetchall():
            found.append({"level": "info", "category": "performance", "table": tbl,
                          "title": f"Vector column {col} has no similarity index",
                          "detail": f"Nearest-neighbour queries on public.{tbl}.{col} read every row "
                                    f"(about {int(est)} now). An HNSW index makes them fast as the table grows.",
                          "fix": f"create index on public.{tbl} using hnsw ({col} vector_cosine_ops);"})
        return {"advisors": found}

    return _run_owner(pdb, go)


TS_TYPES = {"integer": "number", "bigint": "number", "smallint": "number", "numeric": "number", "real": "number",
            "double precision": "number", "boolean": "boolean", "json": "Json", "jsonb": "Json"}


def generate_typescript_types(pdb: ProjectDB) -> dict:
    lines = ["export type Json = string | number | boolean | null | { [key: string]: Json } | Json[];", "",
             "export interface Database {", "  public: {", "    Tables: {"]
    for t in list_tables(pdb)["tables"]:
        lines.append(f"      {t['name']}: {{")
        lines.append("        Row: {")
        for c in t["columns"]:
            base = TS_TYPES.get(c["type"].split("(")[0], "string")
            base = base + "[]" if c["type"].endswith("[]") else base
            lines.append(f"          {c['name']}: {base}{' | null' if c['nullable'] else ''};")
        lines += ["        };", "      };"]
    lines += ["    };", "  };", "}"]
    return {"types": "\n".join(lines)}


def list_storage_buckets(pdb: ProjectDB) -> dict:
    return _run_owner(pdb, lambda conn: {"buckets": conn.execute(
        """SELECT coalesce(json_agg(json_build_object('name', b.id, 'public', b.public,
             'objects', (SELECT count(*) FROM storage.objects o WHERE o.bucket_id = b.id)) ORDER BY b.id), '[]'::json)
           FROM storage.buckets b""").fetchone()[0]})


def get_logs(db, project_id: str, limit: int = 50, level: str | None = None) -> dict:
    """The project's recent logs from the control plane (API requests, connections, operations)."""
    from ..models import LogEntry

    q = select(LogEntry).where(LogEntry.project_id == project_id).order_by(LogEntry.id.desc()).limit(min(limit, 200))
    if level:
        q = q.where(LogEntry.level == level)
    return {"logs": [{"at": e.created_at.isoformat(), "level": e.level, "service": e.service, "message": e.message}
                     for e in db.scalars(q)]}


def clip(result: dict) -> str:
    """A tool result as text for a model, cut to a size it can use."""
    text = json.dumps(result, default=str)
    return text if len(text) <= TEXT_LIMIT else text[:TEXT_LIMIT] + "... (truncated)"


assert MAX_ROWS >= ROW_LIMIT
