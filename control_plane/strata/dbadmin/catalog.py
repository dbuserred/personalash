"""What the Database pages show: catalog reads, each bounded.

Every function takes a connection already in a READ ONLY transaction (the read-only tools' role,
or the owner for what that role can't see, such as the database's size), under the data plane's
statement timeout and wall-clock deadline. Each query has a LIMIT one above what is shown, so a
schema with a hundred thousand tables costs no more than one with a few hundred, and the reply
says when a list was cut (`truncated`) (TM-DBADMIN-5).
"""
from __future__ import annotations

from .sqlbuild import is_platform_schema

MAX_TABLES = 300       # tables in one diagram, or one Policies page
MAX_COLUMNS = 6000     # columns across those tables
MAX_LIST = 500         # functions, triggers, types, indexes per page
MAX_FKS = 2000

TG_ROW, TG_BEFORE, TG_INSERT, TG_DELETE, TG_UPDATE, TG_TRUNCATE, TG_INSTEAD = 1, 2, 4, 8, 16, 32, 64
VOLATILITY = {"i": "immutable", "s": "stable", "v": "volatile"}
POLICY_CMD = {"r": "SELECT", "a": "INSERT", "w": "UPDATE", "d": "DELETE", "*": "ALL"}


def _like(q: str) -> str:
    return "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def _cut(rows: list, limit: int) -> tuple[list, bool]:
    return rows[:limit], len(rows) > limit


class Names:
    """The project's database roles under the names people use: `anon`, `authenticated`,
    `service_role` (the owner), `readonly`, and custom roles without their prefix."""

    def __init__(self, pdb):
        self.pdb = pdb
        self.custom_prefix = f"{pdb.owner}_c_"
        self.to_logical = {pdb.owner: "service_role", pdb.anon: "anon", pdb.authenticated: "authenticated",
                           pdb.readonly: "readonly"}

    def logical(self, rolname: str) -> str:
        if rolname in self.to_logical:
            return self.to_logical[rolname]
        if rolname.startswith(self.custom_prefix):
            return rolname[len(self.custom_prefix):]
        return rolname

    def custom(self, name: str) -> str:
        return self.custom_prefix + name


def schemas(conn, owner: str) -> list[dict]:
    rows = conn.execute("""SELECT n.nspname, r.rolname = %s
        FROM pg_catalog.pg_namespace n JOIN pg_catalog.pg_roles r ON r.oid = n.nspowner
        WHERE n.nspname NOT LIKE 'pg\\_%%' AND n.nspname <> 'information_schema'
        ORDER BY n.nspname = 'public' DESC, n.nspname LIMIT 200""", (owner,)).fetchall()
    return [{"name": n, "platform": is_platform_schema(n), "editable": bool(own) and not is_platform_schema(n)}
            for n, own in rows]


def graph(conn, schema: str) -> dict:
    """Tables, their columns (type, primary key, nullable) and foreign keys: the ER diagram."""
    rows = conn.execute("""SELECT c.oid::bigint, c.relname, c.relkind::text, c.relrowsecurity
        FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = %s AND c.relkind IN ('r', 'p', 'v', 'm', 'f') AND NOT c.relispartition
        ORDER BY c.relname LIMIT %s""", (schema, MAX_TABLES + 1)).fetchall()
    rows, cut = _cut(rows, MAX_TABLES)
    oids = [r[0] for r in rows]
    tables = {r[0]: {"name": r[1], "kind": {"r": "table", "p": "table", "v": "view", "m": "materialized view",
                                            "f": "foreign table"}[r[2]], "rls": r[3], "columns": []} for r in rows}
    cols = conn.execute("""SELECT a.attrelid::bigint, a.attname, pg_catalog.format_type(a.atttypid, a.atttypmod),
              a.attnotnull, coalesce(a.attnum = ANY(i.indkey), false)
        FROM pg_catalog.pg_attribute a
        LEFT JOIN pg_catalog.pg_index i ON i.indrelid = a.attrelid AND i.indisprimary
        WHERE a.attrelid = ANY(%s::oid[]) AND a.attnum > 0 AND NOT a.attisdropped
        ORDER BY a.attrelid, a.attnum LIMIT %s""", (oids, MAX_COLUMNS + 1)).fetchall()
    cols, cols_cut = _cut(cols, MAX_COLUMNS)
    for rel, name, typ, notnull, pk in cols:
        tables[rel]["columns"].append({"name": name, "type": typ, "nullable": not notnull, "pk": pk})
    fks = conn.execute("""SELECT con.conname, con.conrelid::bigint, fn.nspname, fc.relname,
          (SELECT array_agg(a.attname ORDER BY k.i) FROM unnest(con.conkey) WITH ORDINALITY k(n, i)
             JOIN pg_catalog.pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = k.n),
          (SELECT array_agg(a.attname ORDER BY k.i) FROM unnest(con.confkey) WITH ORDINALITY k(n, i)
             JOIN pg_catalog.pg_attribute a ON a.attrelid = con.confrelid AND a.attnum = k.n)
        FROM pg_catalog.pg_constraint con
        JOIN pg_catalog.pg_class fc ON fc.oid = con.confrelid JOIN pg_catalog.pg_namespace fn ON fn.oid = fc.relnamespace
        WHERE con.contype = 'f' AND con.conparentid = 0 AND con.conrelid = ANY(%s::oid[])
        ORDER BY con.conname LIMIT %s""",
                       (oids, MAX_FKS)).fetchall()
    out_fks = []
    for name, rel, fschema, ftable, fcols, tcols in fks:
        for c in tables[rel]["columns"]:
            if c["name"] in (fcols or []):
                c["fk"] = True
        out_fks.append({"name": name, "from": tables[rel]["name"], "columns": list(fcols or []),
                        "to_schema": fschema, "to": ftable, "to_columns": list(tcols or [])})
    return {"schema": schema, "tables": list(tables.values()), "foreign_keys": out_fks,
            "truncated": cut or cols_cut, "limits": {"tables": MAX_TABLES, "columns": MAX_COLUMNS}}


def functions(conn, owner: str, schema: str, q: str = "", offset: int = 0, limit: int = 100) -> dict:
    limit = max(1, min(limit, MAX_LIST))
    rows = conn.execute("""SELECT p.oid::bigint, p.proname, pg_catalog.pg_get_function_arguments(p.oid),
              pg_catalog.pg_get_function_result(p.oid), l.lanname, p.prosecdef, p.provolatile::text, p.prokind::text,
              r.rolname = %s, EXISTS (SELECT 1 FROM pg_catalog.pg_depend d WHERE d.classid = 'pg_catalog.pg_proc'::pg_catalog.regclass
                                       AND d.objid = p.oid AND d.deptype = 'e'),
              coalesce(pg_catalog.array_to_string(p.proconfig, ', '), '')
        FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
        JOIN pg_catalog.pg_language l ON l.oid = p.prolang JOIN pg_catalog.pg_roles r ON r.oid = p.proowner
        WHERE n.nspname = %s AND p.prokind IN ('f', 'p') AND (%s = '' OR p.proname ILIKE %s)
        ORDER BY p.proname, p.oid OFFSET %s LIMIT %s""",
                        (owner, schema, q, _like(q), max(0, offset), limit + 1)).fetchall()
    rows, cut = _cut(rows, limit)
    plat = is_platform_schema(schema)
    return {"functions": [{"oid": o, "schema": schema, "name": n, "arguments": a, "returns": res, "language": lang,
                           "security_definer": sd, "volatility": VOLATILITY.get(v, v),
                           "kind": "procedure" if k == "p" else "function", "config": cfg,
                           "extension": ext, "editable": bool(own) and not ext and not plat}
                          for o, n, a, res, lang, sd, v, k, own, ext, cfg in rows],
            "truncated": cut, "offset": offset, "limit": limit}


def function_detail(conn, oid: int) -> dict | None:
    row = conn.execute("""SELECT n.nspname, p.proname, pg_catalog.pg_get_functiondef(p.oid), p.prosrc, l.lanname,
              p.prosecdef, p.provolatile::text, pg_catalog.pg_get_function_result(p.oid), p.proargnames,
              (SELECT array_agg(pg_catalog.format_type(t, NULL) ORDER BY i)
                 FROM unnest(p.proargtypes::oid[]) WITH ORDINALITY u(t, i)),
              p.proargmodes IS NOT NULL, p.proconfig, p.prokind::text
        FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
        JOIN pg_catalog.pg_language l ON l.oid = p.prolang WHERE p.oid = %s""", (oid,)).fetchone()
    if row is None:
        return None
    nsp, name, definition, src, lang, sd, vol, result, argnames, argtypes, modes, config, kind = row
    types = list(argtypes or [])
    names = list(argnames or [])
    search_path = next((c.split("=", 1)[1] for c in (config or []) if c.startswith("search_path=")), None)
    form_ok = kind == "f" and not modes and lang in ("sql", "plpgsql") and not result.upper().startswith("TABLE(")
    # The form's schemas: pg_temp isn't one of them, the save adds it last on its own (ddl.function_sql),
    # so a SECURITY DEFINER function saved here comes back as it was saved and can be saved again.
    path = [s.strip().strip('"') for s in search_path.split(",")] if search_path else []
    return {"oid": oid, "schema": nsp, "name": name, "definition": definition, "body": src, "language": lang,
            "security_definer": sd, "volatility": VOLATILITY.get(vol, vol), "returns": result,
            "args": [{"name": names[i] if i < len(names) else "", "type": t} for i, t in enumerate(types)],
            "search_path": [s for s in path if s and s != "pg_temp"],
            "form_editable": form_ok}


def function_ref(conn, oid: int) -> dict | None:
    """What it takes to name a function in DDL: its schema, name and identity arguments (as
    Postgres prints them, already quoted), and who owns it."""
    row = conn.execute("""SELECT n.nspname, p.proname, pg_catalog.pg_get_function_identity_arguments(p.oid),
              pg_catalog.pg_get_function_result(p.oid),
              EXISTS (SELECT 1 FROM pg_catalog.pg_depend d WHERE d.classid = 'pg_catalog.pg_proc'::pg_catalog.regclass
                      AND d.objid = p.oid AND d.deptype = 'e'), r.rolname, p.prokind::text
        FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
        JOIN pg_catalog.pg_roles r ON r.oid = p.proowner WHERE p.oid = %s""", (oid,)).fetchone()
    if row is None:
        return None
    nsp, name, args, result, ext, rolname, kind = row
    return {"schema": nsp, "name": name, "args": args, "result": result, "extension": ext, "owner": rolname,
            "kind": kind}


def triggers(conn, schema: str) -> dict:
    rows = conn.execute("""SELECT t.oid::bigint, c.relname, t.tgname, t.tgenabled::text, t.tgtype::int, pn.nspname,
              p.proname, pg_catalog.pg_get_triggerdef(t.oid)
        FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        JOIN pg_catalog.pg_proc p ON p.oid = t.tgfoid JOIN pg_catalog.pg_namespace pn ON pn.oid = p.pronamespace
        WHERE NOT t.tgisinternal AND t.tgparentid = 0 AND n.nspname = %s ORDER BY c.relname, t.tgname LIMIT %s""",
                        (schema, MAX_LIST + 1)).fetchall()
    rows, cut = _cut(rows, MAX_LIST)
    out = []
    for oid, tbl, name, enabled, tgtype, fschema, fname, definition in rows:
        timing = "INSTEAD OF" if tgtype & TG_INSTEAD else "BEFORE" if tgtype & TG_BEFORE else "AFTER"
        events = [e for bit, e in ((TG_INSERT, "INSERT"), (TG_UPDATE, "UPDATE"), (TG_DELETE, "DELETE"),
                                   (TG_TRUNCATE, "TRUNCATE")) if tgtype & bit]
        platform = name.startswith("_cp_") or is_platform_schema(schema)
        out.append({"oid": oid, "table": tbl, "name": name, "enabled": enabled != "D", "timing": timing,
                    "events": events, "level": "ROW" if tgtype & TG_ROW else "STATEMENT",
                    "function": f"{fschema}.{fname}", "definition": definition, "platform": platform})
    return {"triggers": out, "truncated": cut}


def trigger_functions(conn, schema_filter: bool = True) -> list[dict]:
    rows = conn.execute("""SELECT p.oid::bigint, n.nspname, p.proname FROM pg_catalog.pg_proc p
        JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
        WHERE p.prorettype = 'pg_catalog.trigger'::pg_catalog.regtype AND n.nspname NOT LIKE 'pg\\_%%'
          AND n.nspname NOT LIKE '\\_cp\\_%%' AND n.nspname <> 'information_schema'
        ORDER BY 2, 3 LIMIT %s""", (MAX_LIST,)).fetchall()
    return [{"oid": o, "schema": s, "name": n} for o, s, n in rows]


def tables(conn, schema: str) -> list[dict]:
    rows = conn.execute("""SELECT c.relname, c.relkind::text FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = %s AND c.relkind IN ('r', 'p', 'v') ORDER BY 1 LIMIT %s""", (schema, MAX_TABLES)).fetchall()
    return [{"name": n, "kind": "view" if k == "v" else "table"} for n, k in rows]


def table_info(conn, schema: str, table: str) -> dict | None:
    """The table's kind and owner, and its columns' names and types."""
    row = conn.execute("""SELECT c.oid::bigint, c.relkind::text, r.rolname FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace JOIN pg_catalog.pg_roles r ON r.oid = c.relowner
        WHERE n.nspname = %s AND c.relname = %s""", (schema, table)).fetchone()
    if row is None:
        return None
    cols = conn.execute("""SELECT a.attname, pg_catalog.format_type(a.atttypid, a.atttypmod), t.typname
        FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_type t ON t.oid = a.atttypid
        WHERE a.attrelid = %s AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum""", (row[0],)).fetchall()
    return {"oid": row[0], "kind": row[1], "owner": row[2],
            "columns": {n: {"type": t, "base": b} for n, t, b in cols}}


def enums(conn, schema: str) -> dict:
    rows = conn.execute("""SELECT t.oid::bigint, t.typname,
              coalesce(array_agg(e.enumlabel ORDER BY e.enumsortorder) FILTER (WHERE e.enumlabel IS NOT NULL), '{}'),
              (SELECT count(*) FROM pg_catalog.pg_depend d WHERE d.refclassid = 'pg_catalog.pg_type'::pg_catalog.regclass
                 AND d.refobjid IN (t.oid, t.typarray) AND d.deptype = 'n')
        FROM pg_catalog.pg_type t JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
        LEFT JOIN pg_catalog.pg_enum e ON e.enumtypid = t.oid
        WHERE t.typtype = 'e' AND n.nspname = %s GROUP BY t.oid, t.typname, t.typarray ORDER BY t.typname LIMIT %s""",
                        (schema, MAX_LIST + 1)).fetchall()
    rows, cut = _cut(rows, MAX_LIST)
    return {"types": [{"oid": o, "schema": schema, "name": n, "values": list(v), "used_by": int(u),
                       "editable": not is_platform_schema(schema)} for o, n, v, u in rows], "truncated": cut}


def enum_ref(conn, oid: int) -> dict | None:
    row = conn.execute("""SELECT n.nspname, t.typname, t.typtype::text, r.rolname,
              coalesce((SELECT array_agg(e.enumlabel ORDER BY e.enumsortorder) FROM pg_catalog.pg_enum e
                        WHERE e.enumtypid = t.oid), '{}')
        FROM pg_catalog.pg_type t JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
        JOIN pg_catalog.pg_roles r ON r.oid = t.typowner WHERE t.oid = %s""", (oid,)).fetchone()
    if row is None or row[2] != "e":
        return None
    return {"schema": row[0], "name": row[1], "owner": row[3], "values": list(row[4])}


def enum_dependents(conn, oid: int) -> list[str]:
    return [r[0] for r in conn.execute("""SELECT pg_catalog.pg_describe_object(d.classid, d.objid, d.objsubid)
        FROM pg_catalog.pg_depend d JOIN pg_catalog.pg_type t ON t.oid = %s
        WHERE d.refclassid = 'pg_catalog.pg_type'::pg_catalog.regclass AND d.refobjid IN (t.oid, t.typarray)
          AND d.deptype = 'n' ORDER BY 1 LIMIT 20""", (oid,)).fetchall()]


def indexes(conn, schema: str) -> dict:
    rows = conn.execute("""SELECT i.indexrelid::bigint, c.relname, ic.relname, am.amname, i.indisunique, i.indisprimary,
              i.indisvalid, pg_catalog.pg_get_indexdef(i.indexrelid), pg_catalog.pg_relation_size(i.indexrelid),
              coalesce(s.idx_scan, 0), con.conname IS NOT NULL,
              i.indrelid::text || '|' || i.indkey::text || '|' || i.indclass::text || '|' ||
                i.indcollation::text || '|' || i.indoption::text || '|' ||
                coalesce(pg_catalog.pg_get_expr(i.indexprs, i.indrelid), '') || '|' ||
                coalesce(pg_catalog.pg_get_expr(i.indpred, i.indrelid), '')
        FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class ic ON ic.oid = i.indexrelid
        JOIN pg_catalog.pg_class c ON c.oid = i.indrelid JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        JOIN pg_catalog.pg_am am ON am.oid = ic.relam
        LEFT JOIN pg_catalog.pg_stat_user_indexes s ON s.indexrelid = i.indexrelid
        LEFT JOIN pg_catalog.pg_constraint con ON con.conindid = i.indexrelid AND con.contype IN ('p', 'u', 'x')
                                                AND con.conrelid = i.indrelid
        WHERE n.nspname = %s ORDER BY c.relname, ic.relname LIMIT %s""", (schema, MAX_LIST + 1)).fetchall()
    rows, cut = _cut(rows, MAX_LIST)
    seen: dict[str, list[str]] = {}
    for r in rows:
        seen.setdefault(r[11], []).append(r[2])
    out = []
    for oid, tbl, name, am, uniq, prim, valid, definition, size, scans, constraint, key in rows:
        dup = [x for x in seen[key] if x != name]
        out.append({"oid": oid, "table": tbl, "name": name, "method": am, "unique": uniq, "primary": prim,
                    "valid": valid, "definition": definition, "size_bytes": int(size), "scans": int(scans),
                    "constraint": constraint, "unused": int(scans) == 0 and not uniq and not prim and not constraint,
                    "duplicate_of": dup, "platform": is_platform_schema(schema)})
    return {"indexes": out, "truncated": cut}


def index_ref(conn, oid: int) -> dict | None:
    row = conn.execute("""SELECT n.nspname, ic.relname, ic.relkind::text, c.relname,
              EXISTS (SELECT 1 FROM pg_catalog.pg_constraint con WHERE con.conindid = ic.oid AND con.contype IN ('p','u','x'))
        FROM pg_catalog.pg_class ic JOIN pg_catalog.pg_namespace n ON n.oid = ic.relnamespace
        JOIN pg_catalog.pg_index i ON i.indexrelid = ic.oid JOIN pg_catalog.pg_class c ON c.oid = i.indrelid
        WHERE ic.oid = %s""", (oid,)).fetchone()
    if row is None:
        return None
    return {"schema": row[0], "name": row[1], "table": row[3], "constraint": row[4], "partitioned": row[2] == "I"}


def publications(conn, owner: str) -> list[dict]:
    from .publications import is_platform_publication

    rows = conn.execute("""SELECT p.pubname, p.puballtables, p.pubinsert, p.pubupdate, p.pubdelete, p.pubtruncate,
              r.rolname = %s,
              coalesce((SELECT json_agg(json_build_object('schema', pt.schemaname, 'table', pt.tablename)
                                        ORDER BY pt.schemaname, pt.tablename)
                        FROM pg_catalog.pg_publication_tables pt WHERE pt.pubname = p.pubname), '[]'::json)
        FROM pg_catalog.pg_publication p JOIN pg_catalog.pg_roles r ON r.oid = p.pubowner
        ORDER BY p.pubname LIMIT %s""", (owner, MAX_LIST)).fetchall()
    return [{"name": n, "all_tables": allt, "operations": [op for op, on in (("insert", i), ("update", u),
                                                                              ("delete", d), ("truncate", t)) if on],
             "tables": tbls, "platform": is_platform_publication(n) or not own}
            for n, allt, i, u, d, t, own, tbls in rows]


def policies(conn, names: Names, schema: str) -> dict:
    rows = conn.execute("""SELECT c.oid::bigint, c.relname, c.relrowsecurity, c.relforcerowsecurity
        FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = %s AND c.relkind IN ('r', 'p') ORDER BY c.relname LIMIT %s""",
                        (schema, MAX_TABLES + 1)).fetchall()
    rows, cut = _cut(rows, MAX_TABLES)
    tbl = {o: {"table": n, "rls": rls, "force_rls": force, "policies": []} for o, n, rls, force in rows}
    for rel, name, cmd, permissive, roles, using, check in conn.execute("""SELECT pol.polrelid::bigint, pol.polname,
              pol.polcmd::text, pol.polpermissive,
              (SELECT array_agg(CASE WHEN x = 0 THEN 'public' ELSE pg_catalog.pg_get_userbyid(x)::text END)
                 FROM unnest(pol.polroles) x),
              pg_catalog.pg_get_expr(pol.polqual, pol.polrelid), pg_catalog.pg_get_expr(pol.polwithcheck, pol.polrelid)
        FROM pg_catalog.pg_policy pol WHERE pol.polrelid = ANY(%s::oid[]) ORDER BY pol.polname""",
                                                                      (list(tbl),)).fetchall():
        tbl[rel]["policies"].append({"name": name, "command": POLICY_CMD.get(cmd, cmd),
                                     "permissive": permissive, "roles": [names.logical(r) for r in roles or []],
                                     "using": using, "check": check})
    helpers = conn.execute("""SELECT pg_catalog.to_regprocedure('auth.has_scope(text)') IS NOT NULL,
                                     pg_catalog.to_regprocedure('auth.aal()') IS NOT NULL,
                                     pg_catalog.to_regprocedure('auth.uid()') IS NOT NULL""").fetchone()
    return {"schema": schema, "tables": list(tbl.values()), "truncated": cut,
            "helpers": {"has_scope": helpers[0], "aal": helpers[1], "uid": helpers[2]},
            "editable": not is_platform_schema(schema)}


def policy_exists(conn, schema: str, table: str, name: str) -> bool:
    return bool(conn.execute("""SELECT 1 FROM pg_catalog.pg_policy pol JOIN pg_catalog.pg_class c ON c.oid = pol.polrelid
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = %s AND c.relname = %s AND pol.polname = %s""", (schema, table, name)).fetchone())


def roles(conn, names: Names) -> list[dict]:
    pdb = names.pdb
    like = pdb.owner.replace("\\", "\\\\").replace("_", "\\_").replace("%", "\\%") + "\\_%"
    rows = conn.execute("""SELECT r.rolname, r.rolcanlogin, r.rolinherit, r.rolbypassrls, r.rolsuper, r.rolcreaterole,
              r.rolcreatedb, r.rolreplication,
              ARRAY(SELECT b.rolname::text FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles b ON b.oid = m.roleid
                    WHERE m.member = r.oid ORDER BY 1),
              ARRAY(SELECT b.rolname::text FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles b ON b.oid = m.member
                    WHERE m.roleid = r.oid ORDER BY 1)
        FROM pg_catalog.pg_roles r WHERE r.rolname = %s OR r.rolname LIKE %s ORDER BY r.rolname LIMIT 200""",
                        (pdb.owner, like)).fetchall()
    platform = {pdb.owner, pdb.anon, pdb.authenticated, pdb.readonly}
    from ..dataplane import ISOLATED_LOGINS, isolated_login

    isolated = {isolated_login(pdb.owner, r) for r in ISOLATED_LOGINS}  # TM-DATAPLANE-13
    out = []
    for name, login, inherit, bypass, sup, createrole, createdb, repl, member_of, members in rows:
        custom = name.startswith(names.custom_prefix)
        if name not in platform and not custom:
            continue  # another role derived from the owner's name: not something this page manages
        out.append({"name": names.logical(name), "db_role": name, "platform": not custom, "custom": custom,
                    "attributes": {"login": login, "inherit": inherit, "bypassrls": bypass, "superuser": sup,
                                   "createrole": createrole, "createdb": createdb, "replication": repl},
                    "member_of": [names.logical(m) for m in member_of if m in platform or m.startswith(names.custom_prefix)],
                    "members": [names.logical(m) if (m in platform or m.startswith(names.custom_prefix))
                                else "login (read-only SQL)" if m in isolated else "login (endpoint)"
                                for m in members]})
    return out


def _monitor(conn, view: str) -> str:
    """Where this database's own sessions and settings are read: the platform's `_cp_monitor` view
    (mercury.MONITOR_SQL) once the engine's shared catalogs are closed to projects (TM-ENGINE-6,
    -7); pg_catalog's in a database made before that, until the controller's next pass."""
    ours = conn.execute(
        "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
        "JOIN pg_catalog.pg_roles r ON r.oid = c.relowner WHERE n.nspname = '_cp_monitor' AND c.relname = %s "
        "AND r.rolsuper)", (view,)).fetchone()[0]
    return f"_cp_monitor.{view}" if ours else f"pg_catalog.{view}"


def role_settings(conn, roles_: list[str]) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {r: {} for r in roles_}
    # nosemgrep: sqlalchemy-execute-raw-query, formatted-sql-query -- _monitor returns one of two constant relation names
    for rol, config in conn.execute(f"""SELECT r.rolname, s.setconfig FROM {_monitor(conn, "pg_db_role_setting")} s
        JOIN pg_catalog.pg_roles r ON r.oid = s.setrole
        WHERE s.setdatabase = (SELECT oid FROM pg_catalog.pg_database WHERE datname = current_database())
          AND r.rolname = ANY(%s)""", (roles_,)).fetchall():
        for c in config or []:
            k, _, v = c.partition("=")
            out[rol][k] = v
    return out


def database_settings(conn) -> dict[str, str]:
    # nosemgrep: sqlalchemy-execute-raw-query, formatted-sql-query -- _monitor returns one of two constant relation names
    row = conn.execute(f"""SELECT s.setconfig FROM {_monitor(conn, "pg_db_role_setting")} s
        WHERE s.setrole = 0 AND s.setdatabase = (SELECT oid FROM pg_catalog.pg_database
                                                 WHERE datname = current_database())""").fetchone()
    return dict(c.partition("=")[::2] for c in (row[0] if row else None) or [])


def database_facts(conn) -> dict:
    # nosemgrep: sqlalchemy-execute-raw-query, formatted-sql-query -- _monitor returns one of two constant relation names
    v, size, conns, maxc, wal, name = conn.execute(f"""SELECT current_setting('server_version'),
          pg_catalog.pg_database_size(current_database()),
          (SELECT count(*) FROM {_monitor(conn, "pg_stat_activity")} WHERE datname = current_database()),
          current_setting('max_connections')::int, current_setting('wal_level'), current_database()""").fetchone()
    return {"version": v, "size_bytes": int(size), "connections": int(conns), "max_connections": maxc,
            "wal_level": wal, "database": name}
