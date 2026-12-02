"""Text for the terminal: splitting command lines (no shell: nothing is expanded, globbed or run),
aligned tables, CSV and JSON, and redacting secrets from what is shown and what is kept."""
from __future__ import annotations

import csv
import io
import json
import re
import shlex
import unicodedata

from ... import errors

# Secrets that must never reach the screen (unless asked for with --reveal) or the saved history.
# Order matters: specific shapes first.
_PATTERNS = [
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(-----END [A-Z0-9 ]*PRIVATE KEY-----|$)", re.S),
     "[redacted private key]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}"), "[redacted JWT]"),
    (re.compile(r"\bcpt\.[A-Za-z0-9_.-]{16,}"), "[redacted token]"),
    (re.compile(r"\b(cpk|sts|sat|stc)_[A-Za-z0-9_-]{16,}"), "[redacted token]"),
    (re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}"), "[redacted token]"),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"), "[redacted token]"),
    (re.compile(r"\bsk-ant-[A-Za-z0-9_-]{10,}|\bsk-[A-Za-z0-9]{32,}"), "[redacted key]"),
    (re.compile(r"\b(AKIA|ASIA|AROA|AIDA)[A-Z0-9]{16}\b"), "[redacted AWS key id]"),
    (re.compile(r"(?i)(aws_secret_access_key|secretaccesskey|aws_session_token|sessiontoken)(\"?\s*[:=]\s*\"?)"
                r"[A-Za-z0-9/+=]{16,}"), r"\1\2[redacted]"),
    (re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 [redacted]"),
    (re.compile(r"(?i)\b([a-z][a-z0-9+.-]{1,20}://[^\s:/@]+):[^\s@/]+@"), r"\1:[redacted]@"),
    (re.compile(r"(?i)(\"?\b(?:password|passwd|secret|client_secret|api[_-]?key|access[_-]?token|refresh_token)\b\"?"
                r"\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;}&]+)"), r"\1[redacted]"),
]


def redact(text: str, allow: tuple[str, ...] = ()) -> str:
    """`text` with secrets replaced. `allow`: exact values that may stay (the anon key, which is
    meant to be public)."""
    if not text:
        return text
    kept: dict[str, str] = {}
    for i, a in enumerate(v for v in allow if v):
        mark = f"\x00ALLOW{i}\x00"
        if a in text:
            text = text.replace(a, mark)
            kept[mark] = a
    for rx, repl in _PATTERNS:
        text = rx.sub(repl, text)
    for mark, a in kept.items():
        text = text.replace(mark, a)
    return text


def first(line: str) -> tuple[str, str]:
    """The first word and the rest of the line, verbatim."""
    line = line.strip()
    m = re.match(r"(\S+)\s*(.*)$", line, re.S)
    return (m.group(1), m.group(2)) if m else ("", "")


def split(text: str) -> list[str]:
    """Words, with "quotes" and 'quotes' as in a shell, but nothing else of one: no variables,
    globs, pipes, redirections or command substitution (they're just characters)."""
    try:
        lex = shlex.shlex(text, posix=True, punctuation_chars=False)
        lex.whitespace_split = True
        lex.commenters = ""
        return list(lex)
    except ValueError as exc:
        raise errors.InvalidRequest(f"couldn't read the line: {exc}") from None


def flags(words: list[str], known: dict[str, bool]) -> tuple[dict, list[str]]:
    """Pull --flags out of `words`. `known`: flag -> takes a value."""
    out: dict = {}
    rest: list[str] = []
    i = 0
    while i < len(words):
        w = words[i]
        if w.startswith("--") and w[2:].split("=", 1)[0] in known:
            name, _, val = w[2:].partition("=")
            if known[name]:
                if not val:
                    if i + 1 >= len(words):
                        raise errors.InvalidRequest(f"--{name} needs a value")
                    i += 1
                    val = words[i]
                out[name] = val
            else:
                out[name] = True
        else:
            rest.append(w)
        i += 1
    return out, rest


# ---- results ---------------------------------------------------------------------------------------

def _width(s: str) -> int:
    return sum(2 if unicodedata.east_asian_width(c) in "WF" else 0 if unicodedata.combining(c) else 1 for c in s)


def cell(v, limit: int = 200) -> str:
    if v is None:
        return "NULL"
    if isinstance(v, bool):
        return "t" if v else "f"
    if isinstance(v, (dict, list)):
        s = json.dumps(v, default=str, ensure_ascii=False)
    else:
        s = str(v)
    s = s.replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t")
    s = "".join(c if c.isprintable() else "?" for c in s)
    return s if len(s) <= limit else s[:limit - 1] + "…"


def table(columns: list[str], rows: list[list], *, numeric: list[bool] | None = None) -> str:
    """psql-style aligned table."""
    cols = [cell(c, 80) for c in columns]
    body = [[cell(v) for v in r] for r in rows]
    widths = [_width(c) for c in cols]
    for r in body:
        for i, v in enumerate(r[:len(widths)]):
            widths[i] = max(widths[i], _width(v))
    numeric = numeric or [False] * len(cols)

    def pad(s, i):
        gap = " " * (widths[i] - _width(s))
        return gap + s if numeric[i] else s + gap

    lines = [" " + " | ".join(pad(c, i) for i, c in enumerate(cols)),
             "-" + "-+-".join("-" * w for w in widths) + "-"]
    lines += [" " + " | ".join(pad(v, i) for i, v in enumerate(r[:len(cols)])) for r in body]
    return "\n".join(line.rstrip() for line in lines)


def expanded(columns: list[str], rows: list[list]) -> str:
    """psql's \\x: one record per block."""
    w = max((_width(c) for c in columns), default=0)
    out = []
    for n, r in enumerate(rows, 1):
        out.append(f"-[ RECORD {n} ]" + "-" * max(4, w - 8))
        for c, v in zip(columns, r):
            out.append(f"{c}{' ' * (w - _width(c))} | {cell(v, 2000)}")
    return "\n".join(out)


def _csv_value(v):
    """A CSV field as the table shows it (and psql's --csv writes it): booleans t / f, NULL empty, a
    json or array value as JSON with non-ASCII text as it is, not \\u escapes."""
    if v is None:
        return ""
    if isinstance(v, bool):
        return "t" if v else "f"
    if isinstance(v, (dict, list)):
        return json.dumps(v, default=str, ensure_ascii=False)
    return v


def as_csv(columns: list[str], rows: list[list]) -> str:
    buf = io.StringIO()
    wr = csv.writer(buf, lineterminator="\n")
    wr.writerow(columns)
    for r in rows:
        wr.writerow([_csv_value(v) for v in r])
    return buf.getvalue().rstrip("\n")


def _unique(columns: list[str]) -> list[str]:
    """Column names as JSON keys: a name the result repeats (select a.id, b.id) becomes id_2, id_3, ...
    so no column's values are lost (a JSON object keeps one value per key)."""
    seen, counts, out = set(columns), {}, []
    for c in columns:
        n = counts[c] = counts.get(c, 0) + 1
        if n == 1:
            out.append(c)
            continue
        while f"{c}_{n}" in seen:
            n += 1
        seen.add(f"{c}_{n}")
        out.append(f"{c}_{n}")
    return out


def as_json(columns: list[str], rows: list[list]) -> str:
    return json.dumps([dict(zip(_unique(columns), r)) for r in rows], indent=2, default=str, ensure_ascii=False)


NUMERIC_TYPES = {"int2", "int4", "int8", "numeric", "float4", "float8", "oid", "money"}


def records(items: list[dict], keys: list[str] | None = None) -> tuple[list[str], list[list]]:
    """A list of objects as columns and rows (the union of their keys, first-seen order)."""
    if keys is None:
        keys = []
        for it in items:
            for k in it:
                if k not in keys:
                    keys.append(k)
    return keys, [[it.get(k) for k in keys] for it in items]
