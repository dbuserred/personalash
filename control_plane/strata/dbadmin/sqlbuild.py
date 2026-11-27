"""Building DDL from validated pieces: identifiers, literals, type names and expressions.

Nothing here concatenates text a caller sent into SQL as-is. Identifiers are quoted the way
Postgres's quote_ident does (doubled quotes, refused if empty, too long or holding NUL); literals
the way quote_literal does under standard_conforming_strings (doubled single quotes, no
backslashes, no NUL); type names must match a strict pattern and resolve with to_regtype;
expressions (policy USING / WITH CHECK, a partial index's WHERE) are scanned for anything that
could end the expression (a `;`, a comment, an unbalanced parenthesis, a dollar quote, a
backslash) and then parsed by Postgres on its own, as one prepared statement in a read-only
transaction, before they go anywhere near the DDL (TM-DBADMIN-1).
"""
from __future__ import annotations

import re
import secrets

from ... import errors

# Schemas the platform owns or that Postgres keeps for itself: shown read-only, never changed here
# (TM-DBADMIN-3). `extensions` is where the Extensions page installs extensions.
PLATFORM_SCHEMAS = frozenset({"auth", "storage", "strata", "extensions", "pg_catalog", "information_schema",
                              "pg_toast"})
PLATFORM_PREFIXES = ("_cp_", "pg_")
NEW_NAME = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
TYPE_NAME = re.compile(r"^(?:[a-z_][a-z0-9_]*\.)?[a-z_][a-z0-9_]*(?: [a-z_][a-z0-9_]*){0,3}"
                       r"(?:\(\s*\d{1,5}\s*(?:,\s*\d{1,5}\s*)?\))?(?:\[\])?$")
MAX_EXPRESSION = 4000


def is_platform_schema(schema: str) -> bool:
    return schema in PLATFORM_SCHEMAS or schema.startswith(PLATFORM_PREFIXES)


def _text(value, what: str, limit: int = 63) -> str:
    if not isinstance(value, str) or not value:
        raise errors.InvalidRequest(f"{what} is required")
    if "\x00" in value or len(value.encode()) > limit:
        raise errors.InvalidRequest(f"{what} is too long or holds a NUL character")
    return value


def ident(name, what: str = "name") -> str:
    """quote_ident: any existing name, safely quoted."""
    name = _text(name, what)
    return '"' + name.replace('"', '""') + '"'


def qname(schema, name, what: str = "name") -> str:
    return ident(schema, "schema") + "." + ident(name, what)


def new_name(name, what: str = "name") -> str:
    """A name for something new: lower case letters, digits and underscores (so it never needs
    quoting in the SQL people write later), and not one of the platform's prefixes."""
    if not isinstance(name, str) or not NEW_NAME.match(name):
        raise errors.InvalidRequest(f"{what} must be lower case letters, digits and underscores, starting with a "
                                    "letter or underscore (at most 63)", next_step="For example: user_profiles.")
    if name.startswith(PLATFORM_PREFIXES):
        raise errors.InvalidRequest(f"{what} can't start with _cp_ or pg_: those are reserved")
    return name


def literal(value, what: str = "value", limit: int = 1000) -> str:
    """quote_literal (standard_conforming_strings is on): no backslashes, so no escape handling."""
    value = _text(value, what, limit)
    if "\\" in value:
        raise errors.InvalidRequest(f"{what} can't contain a backslash here", next_step="Use the SQL editor.")
    return "'" + value.replace("'", "''") + "'"


def type_name(value, what: str = "type") -> str:
    """A type as written by a person (`text`, `numeric(10,2)`, `timestamp with time zone`,
    `public.mood[]`): the pattern allows nothing that could end the type; to_regtype checks it
    exists (check_types)."""
    v = value.strip().lower() if isinstance(value, str) else ""
    if not v or len(v) > 100 or not TYPE_NAME.match(v):
        raise errors.InvalidRequest(f"{what} {str(value)[:60]!r} isn't a type name",
                                    next_step="Use a type such as text, integer, uuid, jsonb or numeric(10,2).")
    return v


def check_types(conn, types: list[str]) -> None:
    import psycopg

    for t in types:
        conn.execute("SAVEPOINT dbadmin_type")
        try:
            ok = conn.execute("SELECT pg_catalog.to_regtype(%s) IS NOT NULL", (t,)).fetchone()[0]
            conn.execute("RELEASE SAVEPOINT dbadmin_type")
        except psycopg.Error:  # a syntax error in the type name
            conn.execute("ROLLBACK TO SAVEPOINT dbadmin_type")
            ok = False
        if not ok:
            raise errors.InvalidRequest(f"type {t!r} doesn't exist", next_step="Check the spelling, or create it first.")


def scan_expression(expr, what: str = "expression") -> str:
    """Refuse anything that could end an SQL expression early or hide text from this check."""
    expr = _text(expr, what, MAX_EXPRESSION).strip()
    if not expr:
        raise errors.InvalidRequest(f"{what} is empty")
    if "\\" in expr:  # E'' strings' escapes would hide a quote from the scan below
        raise errors.InvalidRequest(f"{what} can't contain a backslash here", next_step="Use the SQL editor.")
    depth, i, n = 0, 0, len(expr)
    while i < n:
        c = expr[i]
        if c in "'\"":
            j = i + 1
            while True:
                j = expr.find(c, j)
                if j < 0:
                    raise errors.InvalidRequest(f"{what} has an unterminated quote")
                if j + 1 < n and expr[j + 1] == c:
                    j += 2
                    continue
                break
            i = j + 1
            continue
        if c == ";":
            raise errors.InvalidRequest(f"{what} can't contain ';'", next_step="Write one expression, not statements.")
        if c == "$":
            raise errors.InvalidRequest(f"{what} can't contain {c!r} here", next_step="Use the SQL editor.")
        if expr.startswith("--", i) or expr.startswith("/*", i):
            raise errors.InvalidRequest(f"{what} can't contain comments")
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth < 0:
                raise errors.InvalidRequest(f"{what} has an unbalanced ')'")
        i += 1
    if depth:
        raise errors.InvalidRequest(f"{what} has an unbalanced '('")
    return expr


def parse_expression(conn, expr: str, table_sql: str, what: str) -> None:
    """Postgres parses (and plans, without running) the expression on its own, against the table:
    one prepared statement (a second statement is refused by the protocol), in the caller's
    read-only transaction."""
    import psycopg

    from ..dataplane import stream_result

    try:
        conn.execute("SAVEPOINT dbadmin_expr")
        stream_result(conn, f"EXPLAIN SELECT 1 FROM {table_sql} WHERE ({expr})", single=True, max_rows=0)
        conn.execute("RELEASE SAVEPOINT dbadmin_expr")
    except psycopg.Error as exc:
        conn.execute("ROLLBACK TO SAVEPOINT dbadmin_expr")
        msg = (getattr(getattr(exc, "diag", None), "message_primary", None) or str(exc)).strip()
        raise errors.InvalidRequest(f"{what} isn't valid: {msg}", pg_code=getattr(exc, "sqlstate", None)) from None


def dollar_quote(body: str) -> str:
    """`body` between dollar quotes under a tag the body doesn't contain, so nothing in it can end
    the quoting."""
    if "\x00" in body:
        raise errors.InvalidRequest("the body holds a NUL character")
    tag = "body"
    while f"${tag}$" in body:
        tag = "b_" + secrets.token_hex(6)
    return f"${tag}${body}${tag}$"


def migration_name(*parts: str) -> str:
    raw = "_".join(p for p in parts if p).lower()
    return (re.sub(r"[^a-z0-9_]+", "_", raw).strip("_") or "dbadmin")[:80]
