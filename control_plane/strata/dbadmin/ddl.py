"""The DDL each Database page form produces, built from validated parts (strata/dbadmin/sqlbuild.py).

These functions only build text; strata/dbadmin/routes.py checks the objects against the catalog
first (that a schema is the project's own, that a column exists, that a function returns trigger),
then runs the text through the audited migration path. They never take SQL from the caller except
an expression that sqlbuild has scanned and Postgres has parsed alone, or a function body inside
dollar quotes whose tag the body doesn't contain.
"""
from __future__ import annotations

from ... import errors
from .sqlbuild import dollar_quote, ident, literal, new_name, qname, type_name

LANGUAGES = ("sql", "plpgsql")
VOLATILITIES = ("volatile", "stable", "immutable")
MAX_ARGS = 50
MAX_BODY = 100_000


# ---- functions -------------------------------------------------------------------------------------

def returns_clause(returns) -> tuple[str, str | None]:
    """(the RETURNS text, the type to check exists or None)."""
    r = (returns or "").strip().lower() if isinstance(returns, str) else ""
    if r in ("void", "trigger"):
        return r, None
    if r.startswith("setof "):
        t = type_name(r[6:], "return type")
        return "SETOF " + t, t
    t = type_name(r, "return type")
    return t, t


def function_sql(f: dict, names) -> tuple[str, list[str]]:
    """CREATE [OR REPLACE] FUNCTION from the form; returns (sql, types to check exist)."""
    schema, name = f["schema"], new_name(f["name"], "function name")
    lang = f.get("language")
    if lang not in LANGUAGES:
        raise errors.InvalidRequest("language must be sql or plpgsql")
    vol = f.get("volatility") or "volatile"
    if vol not in VOLATILITIES:
        raise errors.InvalidRequest("volatility must be volatile, stable or immutable")
    args = f.get("args") or []
    if not isinstance(args, list) or len(args) > MAX_ARGS:
        raise errors.InvalidRequest(f"at most {MAX_ARGS} arguments")
    parts, types = [], []
    for i, a in enumerate(args):
        if not isinstance(a, dict):
            raise errors.InvalidRequest("each argument is {name, type}")
        t = type_name(a.get("type"), f"argument {i + 1}'s type")
        types.append(t)
        an = a.get("name") or ""
        parts.append((new_name(an, f"argument {i + 1}'s name") + " " if an else "") + t)
    ret, rtype = returns_clause(f.get("returns"))
    if rtype:
        types.append(rtype)
    if ret == "trigger" and (lang != "plpgsql" or args):
        raise errors.InvalidRequest("a trigger function is written in plpgsql and takes no arguments")
    body = f.get("body")
    if not isinstance(body, str) or not body.strip() or len(body) > MAX_BODY:
        raise errors.InvalidRequest("the function needs a body (at most 100,000 characters)")
    sig = f"{qname(schema, name)}({', '.join(parts)})"
    out = [f"CREATE {'OR REPLACE ' if f.get('replace') else ''}FUNCTION {sig}",
           f"  RETURNS {ret}", f"  LANGUAGE {lang}", f"  {vol.upper()}"]
    definer = bool(f.get("security_definer"))
    if definer:
        sp = f.get("search_path")
        if not isinstance(sp, list):
            raise errors.InvalidRequest("a SECURITY DEFINER function needs a fixed search_path",
                                        next_step="Choose the schemas it may use (or none, and qualify every name).")
        if any(s in ("pg_temp", "$user") for s in sp) or len(sp) > 10:
            raise errors.InvalidRequest("search_path can't list pg_temp or $user: pg_temp is added last on its own")
        path = ", ".join([ident(s, "schema") for s in sp] + ["pg_temp"])
        out += ["  SECURITY DEFINER", f"  SET search_path = {path}"]
    out.append("AS " + dollar_quote(body) + ";")
    sql = "\n".join(out)
    if definer:
        # Runs with the owner's rights, past row-level security: nobody may call it unless chosen
        # (TM-DBADMIN-2). Default privileges would grant anon and authenticated EXECUTE.
        target = f"{qname(schema, name)}({', '.join(types[:len(args)])})"
        callers = [ident(names.pdb.authenticated)] + ([ident(names.pdb.anon)] if f.get("allow_anon") else [])
        sql += f"\nREVOKE ALL ON FUNCTION {target} FROM PUBLIC, {ident(names.pdb.anon)}, {ident(names.pdb.authenticated)};"
        sql += f"\nGRANT EXECUTE ON FUNCTION {target} TO {', '.join(callers)};"
    return sql, types


def drop_function_sql(ref: dict) -> str:
    kind = "PROCEDURE" if ref["kind"] == "p" else "FUNCTION"
    return f"DROP {kind} {qname(ref['schema'], ref['name'])}({ref['args']});"


# ---- triggers --------------------------------------------------------------------------------------

TIMINGS = ("BEFORE", "AFTER", "INSTEAD OF")
EVENTS = ("INSERT", "UPDATE", "DELETE", "TRUNCATE")


def trigger_sql(t: dict, fn: dict) -> str:
    name = new_name(t.get("name"), "trigger name")
    timing = str(t.get("timing") or "").upper()
    if timing not in TIMINGS:
        raise errors.InvalidRequest("timing must be BEFORE, AFTER or INSTEAD OF")
    events = [str(e).upper() for e in (t.get("events") or [])]
    if not events or any(e not in EVENTS for e in events) or len(set(events)) != len(events):
        raise errors.InvalidRequest("choose one or more of INSERT, UPDATE, DELETE, TRUNCATE")
    level = str(t.get("level") or "ROW").upper()
    if level not in ("ROW", "STATEMENT"):
        raise errors.InvalidRequest("level must be ROW or STATEMENT")
    if "TRUNCATE" in events and level == "ROW":
        raise errors.InvalidRequest("TRUNCATE triggers run FOR EACH STATEMENT")
    if timing == "INSTEAD OF" and level != "ROW":
        raise errors.InvalidRequest("INSTEAD OF triggers run FOR EACH ROW, on a view")
    return (f"CREATE TRIGGER {ident(name)} {timing} {' OR '.join(events)} ON {qname(t['schema'], t['table'], 'table')}\n"
            f"  FOR EACH {level} EXECUTE FUNCTION {qname(fn['schema'], fn['name'])}();")


def trigger_toggle_sql(schema: str, table: str, name: str, enabled: bool) -> str:
    return f"ALTER TABLE {qname(schema, table, 'table')} {'ENABLE' if enabled else 'DISABLE'} TRIGGER {ident(name)};"


def drop_trigger_sql(schema: str, table: str, name: str) -> str:
    return f"DROP TRIGGER {ident(name)} ON {qname(schema, table, 'table')};"


# ---- enumerated types ------------------------------------------------------------------------------

def _label(v) -> str:
    if not isinstance(v, str) or not v or len(v.encode()) > 63:
        raise errors.InvalidRequest("each value is 1 to 63 bytes of text")
    return literal(v, "value", 63)


def enum_sql(schema: str, name: str, values: list) -> str:
    name = new_name(name, "type name")
    if not isinstance(values, list) or not values or len(values) > 200 or len(set(values)) != len(values):
        raise errors.InvalidRequest("an enum needs 1 to 200 distinct values")
    return f"CREATE TYPE {qname(schema, name)} AS ENUM ({', '.join(_label(v) for v in values)});"


def enum_add_sql(ref: dict, value, before=None, after=None) -> str:
    pos = ""
    if before and after:
        raise errors.InvalidRequest("give before or after, not both")
    if before:
        pos = f" BEFORE {_label(before)}"
    elif after:
        pos = f" AFTER {_label(after)}"
    return f"ALTER TYPE {qname(ref['schema'], ref['name'])} ADD VALUE {_label(value)}{pos};"


def enum_rename_sql(ref: dict, old, new) -> str:
    return f"ALTER TYPE {qname(ref['schema'], ref['name'])} RENAME VALUE {_label(old)} TO {_label(new)};"


def drop_enum_sql(ref: dict) -> str:
    return f"DROP TYPE {qname(ref['schema'], ref['name'])};"


# ---- extensions ------------------------------------------------------------------------------------

def extension_sql(name: str, enable: bool, pdb) -> str:
    if not enable:
        return f"DROP EXTENSION {ident(name)};"
    grantees = ", ".join(ident(r) for r in (pdb.anon, pdb.authenticated, pdb.readonly))
    return ("CREATE SCHEMA IF NOT EXISTS extensions;\n"
            f"GRANT USAGE ON SCHEMA extensions TO {grantees};\n"
            f"CREATE EXTENSION IF NOT EXISTS {ident(name)} WITH SCHEMA extensions;")


# ---- indexes ---------------------------------------------------------------------------------------

METHODS = ("btree", "hash", "gin", "gist", "brin", "hnsw", "ivfflat")
VECTOR_OPS = ("vector_l2_ops", "vector_cosine_ops", "vector_ip_ops")


def index_name(table: str, columns: list[str]) -> str:
    import re

    base = re.sub(r"[^a-z0-9_]+", "_", f"{table}_{'_'.join(columns)}".lower()).strip("_") or "t"
    if base[0].isdigit():
        base = "i_" + base
    if base.startswith(("_cp_", "pg_")):
        base = "i" + base
    return base[:59] + "_idx"


def index_sql(spec: dict, info: dict, where: str | None, opclasses: dict[str, str]) -> str:
    """CREATE [UNIQUE] INDEX [CONCURRENTLY] name ON table USING method (columns) [WHERE (...)]."""
    method = spec.get("method") or "btree"
    if method not in METHODS:
        raise errors.InvalidRequest(f"method must be one of {', '.join(METHODS)}")
    cols = spec.get("columns") or []
    if not isinstance(cols, list) or not cols or len(cols) > 32 or len(set(cols)) != len(cols):
        raise errors.InvalidRequest("choose 1 to 32 distinct columns")
    for c in cols:
        if c not in info["columns"]:
            raise errors.InvalidRequest(f"column {str(c)[:63]!r} isn't in the table")
    unique = bool(spec.get("unique"))
    if unique and method != "btree":
        raise errors.InvalidRequest("only btree indexes can be unique")
    if method in ("hnsw", "ivfflat"):
        if len(cols) != 1 or info["columns"][cols[0]]["base"] != "vector":
            raise errors.InvalidRequest(f"{method} indexes one vector column")
        if spec.get("opclass") not in VECTOR_OPS:
            raise errors.InvalidRequest(f"choose the distance: {', '.join(VECTOR_OPS)}")
    name = new_name(spec["name"], "index name") if spec.get("name") else index_name(spec["table"], cols)
    oc = opclasses.get(spec.get("opclass") or "", "") if spec.get("opclass") else ""
    items = ", ".join(ident(c, "column") + (" " + oc if oc else "") for c in cols)
    sql = (f"CREATE {'UNIQUE ' if unique else ''}INDEX {'CONCURRENTLY ' if spec.get('concurrently') else ''}"
           f"{ident(name)} ON {qname(spec['schema'], spec['table'], 'table')} USING {method} ({items})")
    if where:
        sql += f" WHERE ({where})"
    return sql + ";", name


def drop_index_sql(ref: dict, concurrently: bool) -> str:
    return f"DROP INDEX {'CONCURRENTLY ' if concurrently else ''}{qname(ref['schema'], ref['name'], 'index')};"


# ---- policies --------------------------------------------------------------------------------------

COMMANDS = ("ALL", "SELECT", "INSERT", "UPDATE", "DELETE")


def policy_name(name) -> str:
    if not isinstance(name, str) or not name.strip():
        raise errors.InvalidRequest("name the policy, e.g. \"users read their own rows\"")
    return ident(name, "policy name")


def policy_sql(p: dict, roles_sql: list[str], using: str | None, check: str | None) -> str:
    cmd = str(p.get("command") or "ALL").upper()
    if cmd not in COMMANDS:
        raise errors.InvalidRequest("command must be ALL, SELECT, INSERT, UPDATE or DELETE")
    if cmd == "INSERT" and using:
        raise errors.InvalidRequest("an INSERT policy has only WITH CHECK")
    if cmd in ("SELECT", "DELETE") and check:
        raise errors.InvalidRequest(f"a {cmd} policy has only USING")
    if not using and not check:
        raise errors.InvalidRequest("give USING, WITH CHECK, or both")
    table = qname(p["schema"], p["table"], "table")
    sql = ""
    if p.get("replace"):
        sql = f"DROP POLICY IF EXISTS {policy_name(p['replace'])} ON {table};\n"
    sql += (f"CREATE POLICY {policy_name(p.get('name'))} ON {table}\n"
            f"  AS {'PERMISSIVE' if p.get('permissive', True) else 'RESTRICTIVE'} FOR {cmd}\n"
            f"  TO {', '.join(roles_sql)}")
    if using:
        sql += f"\n  USING ({using})"
    if check:
        sql += f"\n  WITH CHECK ({check})"
    return sql + ";"


def rls_sql(schema: str, table: str, enabled: bool) -> str:
    return f"ALTER TABLE {qname(schema, table, 'table')} {'ENABLE' if enabled else 'DISABLE'} ROW LEVEL SECURITY;"


def drop_policy_sql(schema: str, table: str, name: str) -> str:
    return f"DROP POLICY {policy_name(name)} ON {qname(schema, table, 'table')};"
