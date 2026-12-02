"""SQL a caller sends to run as a role below the project's owner: one read-only query, checked
before it runs (TM-DATAPLANE-13).

The paths that run someone else's SQL as a lesser role (agents' and the assistant's read-only
`execute_sql`, a viewer's notebook cell, a dashboard widget, an app user's MCP `execute_sql`) take
one query: a statement whose first word is SELECT, WITH, EXPLAIN (without ANALYZE), TABLE, VALUES
or SHOW, with no INSERT, UPDATE, DELETE, MERGE or INTO anywhere in it (a data-modifying CTE,
`SELECT ... INTO`, `FOR UPDATE`) and no call to set_config. So never SET, RESET, SET SESSION
AUTHORIZATION, DO, CALL, COPY, LOCK or a second statement. This is the first of two checks, and the
weaker: what makes a role switch impossible is the login those paths connect as, which is a member
of that one role and of nothing above it (dataplane.ProjectDB.connect_isolated). The text is read
the way Postgres's lexer reads it (comments, quoted strings and names, dollar quotes); where the two
could disagree this refuses rather than guesses, and the statement still runs as a single prepared
statement, which Postgres itself won't let carry a second.

`segments` is also the notebooks' tokenizer, for their {{name}} placeholders (strata/notebooks.py).
"""
from __future__ import annotations

import re

from .. import errors

READ_STATEMENTS = ("select", "with", "explain", "table", "values", "show")
EXPLAINABLE = ("select", "with", "table", "values")
WRITES = frozenset({"insert", "update", "delete", "merge", "into"})
SETTERS = frozenset({"set_config"})
DOLLAR_TAG = re.compile(r"\$([A-Za-z_\x80-\U0010ffff][A-Za-z0-9_\x80-\U0010ffff]*)?\$")
WORD = re.compile(r"[A-Za-z_\x80-\U0010ffff][A-Za-z0-9_$\x80-\U0010ffff]*")
LEADING = re.compile(r"[\s(]*")
REFUSED = "runs one read-only query: SELECT, WITH, EXPLAIN, TABLE, VALUES or SHOW"


def _ident_char(c: str) -> bool:
    return c.isalnum() or c in "_$" or ord(c) >= 0x80


def _scan(sql: str) -> list[tuple[str, str, bool]]:
    """(kind, text, closed) for each piece of `sql`, in order and covering all of it: code, string
    ('...', E'...'), ident ("..."), dollar ($tag$...$tag$) and comment (-- and /* */, nested as in
    Postgres). An unterminated quote or comment runs to the end of the text, not closed."""
    out: list[tuple[str, str, bool]] = []
    n, i, start = len(sql), 0, 0

    def flush(upto: int):
        if upto > start:
            out.append(("code", sql[start:upto], True))

    while i < n:
        c = sql[i]
        if sql.startswith("--", i):
            flush(i)
            j = sql.find("\n", i)
            j = n if j < 0 else j
            out.append(("comment", sql[i:j], True))
            i = start = j
            continue
        if sql.startswith("/*", i):
            flush(i)
            depth, j = 1, i + 2
            while j < n and depth:
                if sql.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif sql.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            out.append(("comment", sql[i:j], depth == 0))
            i = start = j
            continue
        if c in ("'", '"'):
            flush(i)
            backslash = c == "'" and i > 0 and sql[i - 1] in "eE" and (i < 2 or not _ident_char(sql[i - 2]))
            j, closed = i + 1, False
            while j < n:
                if backslash and sql[j] == "\\":
                    j += 2
                    continue
                if sql[j] == c:
                    if j + 1 < n and sql[j + 1] == c:
                        j += 2
                        continue
                    closed = True
                    break
                j += 1
            j = min(j + 1, n)
            out.append(("string" if c == "'" else "ident", sql[i:j], closed))
            i = start = j
            continue
        # A dollar quote starts a token: `$` straight after a name's letters, digits, `_` or `$` is
        # part of that name (Postgres allows `$` in names), unless a quoted piece just ended there.
        if c == "$" and not (i > start and _ident_char(sql[i - 1])):
            m = DOLLAR_TAG.match(sql, i)
            if m:
                flush(i)
                end = sql.find(m.group(0), m.end())
                j = n if end < 0 else end + len(m.group(0))
                out.append(("dollar", sql[i:j], end >= 0))
                i = start = j
                continue
        i += 1
    flush(n)
    return out


def segments(sql: str) -> list[tuple[str, str]]:
    """The SQL split into (kind, text): code, string, ident, dollar and comment. Unterminated quotes
    and comments run to the end of the text. Joined back together, the texts are `sql`."""
    return [(k, t) for k, t, _ in _scan(sql)]


def _refuse(message: str, what: str, code: str = "25006") -> errors.InvalidRequest:
    # 25006 (read_only_sql_transaction), what Postgres answers a write in a READ ONLY transaction:
    # the assistant turns that into a change that waits for the person's approval (assistant.py).
    return errors.InvalidRequest(f"{what} {REFUSED}: {message}", pg_code=code,
                                 next_step="Send a single query; changes go through a migration or the SQL editor.")


def _first(code: str, at: int = 0) -> tuple[str, int]:
    """The first word at or after `at`, past whitespace and opening parentheses, lower case, and
    where it ends."""
    m = LEADING.match(code, at)
    w = WORD.match(code, m.end())
    return (w.group(0).lower(), w.end()) if w else ("", m.end())


def check_query(sql, *, what: str = "this") -> None:
    """Raise InvalidRequest unless `sql` is one read-only query (see the module's docstring)."""
    if not isinstance(sql, str) or not sql.strip():
        raise errors.InvalidRequest("query is empty")
    parts = _scan(sql)
    if not all(closed for _, _, closed in parts):
        raise _refuse("an unterminated quote or comment", what, "42601")
    # The statement as Postgres's parser sees its words: comments are spaces, a quoted string or
    # name is one opaque token.
    code = "".join(t if k == "code" else " " if k == "comment" else " '' " if k in ("string", "dollar")
                   else ' "" ' for k, t, _ in parts)
    body = code.rstrip()
    while body.endswith(";"):
        body = body[:-1].rstrip()
    if ";" in body:
        raise _refuse("one statement only", what, "42601")
    lead, end = _first(body)
    if lead not in READ_STATEMENTS:
        raise _refuse(f"{lead.upper() or 'this statement'} isn't a query", what)
    if lead == "explain":
        rest = body[end:].lstrip()
        if rest.startswith("("):  # EXPLAIN (option, ...) statement
            depth, j = 0, 0
            for j, ch in enumerate(rest):
                depth += ch == "("
                depth -= ch == ")"
                if depth == 0:
                    break
            options, rest = rest[:j + 1], rest[j + 1:]
        else:  # EXPLAIN [ANALYZE] [VERBOSE] statement
            options = ""
            while True:
                w, e = _first(rest)
                if w not in ("analyze", "analyse", "verbose"):
                    break
                options, rest = options + " " + w, rest[e:]
        if {w.lower() for w in WORD.findall(options)} & {"analyze", "analyse"}:
            raise _refuse("EXPLAIN ANALYZE runs the statement", what)
        if _first(rest)[0] not in EXPLAINABLE:
            raise _refuse("EXPLAIN of a query only", what)
    words = {w.lower() for w in WORD.findall(body)}
    if words & WRITES:
        raise _refuse(f"{sorted(words & WRITES)[0].upper()} writes data", what)
    if words & SETTERS:
        raise _refuse("settings are the platform's to change", what)
