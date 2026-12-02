"""Load a CSV or Parquet file from a linked S3 bucket into a table of the project's Postgres.

It runs as the SQL editor does: the project's endpoint login, `SET ROLE` to the project's owner
role (never a superuser), one transaction, under the data plane's wall-clock deadline. Names are
checked identifiers; values go through COPY FROM STDIN (no SQL is built from the file's contents).
A missing table is created with column types inferred from the data, and row-level security on,
as the table editor creates tables.
"""
from __future__ import annotations

import csv
import io
import re

from ... import errors
from ..dataplane import IDENT, ProjectDB, _pg_error, _q, deadline

MAX_ROWS = 1_000_000
MAX_COLUMNS = 200
IMPORT_DEADLINE_S = 45.0

_INT = re.compile(r"^[+-]?\d{1,18}$")
_NUM = re.compile(r"^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$")
_BOOL = {"true", "false", "t", "f"}
_TS = re.compile(r"^\d{4}-\d{2}-\d{2}([ T]\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}(:?\d{2})?)?)?$")


def column_name(raw: str, i: int) -> str:
    n = re.sub(r"[^A-Za-z0-9_]+", "_", (raw or "").strip()).strip("_").lower()[:63]
    if not n or not re.match(r"^[a-z_]", n):
        n = f"col_{i + 1}" if not n else ("c_" + n)[:63]
    return n


def _infer(values: list[str]) -> str:
    vals = [v for v in values if v != ""]
    if not vals:
        return "text"
    if all(_INT.match(v) for v in vals):
        return "bigint"
    if all(_NUM.match(v) for v in vals):
        return "numeric"
    if all(v.lower() in _BOOL for v in vals):
        return "boolean"
    if all(_TS.match(v) for v in vals):
        return "timestamptz" if any(len(v) > 10 for v in vals) else "date"
    return "text"


def parse_csv(data: bytes) -> tuple[list[str], list[str], list[list]]:
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise errors.InvalidRequest("the CSV file isn't UTF-8") from None
    try:
        dialect = csv.Sniffer().sniff(text[:65536], delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel
    reader = csv.reader(io.StringIO(text), dialect)
    try:
        header = next(reader)
    except StopIteration:
        raise errors.InvalidRequest("the CSV file is empty") from None
    if len(header) > MAX_COLUMNS:
        raise errors.InvalidRequest(f"at most {MAX_COLUMNS} columns")
    names = _unique([column_name(h, i) for i, h in enumerate(header)])
    rows = []
    try:
        for r in reader:
            if not r:
                continue
            if len(rows) >= MAX_ROWS:
                raise errors.InvalidRequest(f"at most {MAX_ROWS} rows per import")
            r = (r + [""] * len(names))[:len(names)]
            rows.append(r)
    except csv.Error as exc:
        raise errors.InvalidRequest(f"the CSV file couldn't be read: {str(exc)[:200]}") from None
    sample = rows[:5000]
    types = [_infer([r[i] for r in sample]) for i in range(len(names))]
    return names, types, [[None if v == "" else v for v in r] for r in rows]


def parse_parquet(data: bytes) -> tuple[list[str], list[str], list[list]]:
    try:
        import pyarrow.parquet as pq
        import pyarrow.types as pt
    except ImportError:
        raise errors.Unavailable("Parquet import isn't available on this server (pyarrow isn't installed)",
                                 next_step="Import a CSV file instead.") from None
    try:
        table = pq.read_table(io.BytesIO(data))
    except Exception:  # noqa: BLE001 - any malformed file
        raise errors.InvalidRequest("the Parquet file couldn't be read") from None
    if table.num_columns > MAX_COLUMNS or table.num_rows > MAX_ROWS:
        raise errors.InvalidRequest(f"at most {MAX_COLUMNS} columns and {MAX_ROWS} rows per import")
    names = _unique([column_name(f.name, i) for i, f in enumerate(table.schema)])
    types = []
    for f in table.schema:
        t = f.type
        types.append("bigint" if pt.is_integer(t) else "double precision" if pt.is_floating(t)
                     else "boolean" if pt.is_boolean(t) else "numeric" if pt.is_decimal(t)
                     else "timestamptz" if pt.is_timestamp(t) else "date" if pt.is_date(t)
                     else "jsonb" if (pt.is_struct(t) or pt.is_list(t) or pt.is_map(t)) else "text")
    cols = [table.column(i).to_pylist() for i in range(table.num_columns)]
    import json

    rows = []
    for i in range(table.num_rows):
        row = []
        for j, c in enumerate(cols):
            v = c[i]
            if types[j] == "jsonb" and v is not None:
                v = json.dumps(v, default=str)
            elif types[j] == "text" and v is not None and not isinstance(v, str):
                v = str(v)
            row.append(v)
        rows.append(row)
    return names, types, rows


def _unique(names: list[str]) -> list[str]:
    seen, out = {}, []
    for n in names:
        k = n
        i = 1
        while k in seen:
            i += 1
            k = f"{n[:59]}_{i}"
        seen[k] = True
        out.append(k)
    return out


def load(pdb: ProjectDB, table: str, data: bytes, fmt: str) -> dict:
    """Parse `data` and load it into public.`table`, creating it if it doesn't exist."""
    import psycopg

    if not IDENT.match(table or ""):
        raise errors.InvalidRequest("name the table with letters, digits and underscores")
    names, types, rows = parse_parquet(data) if fmt == "parquet" else parse_csv(data)
    try:
        conn = pdb.connect("service_role", {"role": "service_role"})
    except psycopg.OperationalError as exc:
        raise errors.Unavailable("the project's database can't be reached", retry_after=2) from exc
    created = False
    try:
        with deadline(conn, IMPORT_DEADLINE_S), conn:
            exists = conn.execute("SELECT to_regclass('public.' || quote_ident(%s))", (table,)).fetchone()[0]
            if exists is None:
                cols = ", ".join(f"{_q(n)} {t}" for n, t in zip(names, types))
                # nosemgrep: sqlalchemy-execute-raw-query, formatted-sql-query -- names checked by _q (letters, digits, underscores) and quoted; types from a fixed list
                conn.execute(f"CREATE TABLE public.{_q(table)} ({cols})")
                # nosemgrep: sqlalchemy-execute-raw-query, formatted-sql-query -- table name checked by _q (letters, digits, underscores) and quoted
                conn.execute(f"ALTER TABLE public.{_q(table)} ENABLE ROW LEVEL SECURITY")
                created = True
            else:
                have = {r[0] for r in conn.execute(
                    "SELECT attname FROM pg_attribute WHERE attrelid = ('public.' || quote_ident(%s))::regclass "
                    "AND attnum > 0 AND NOT attisdropped", (table,)).fetchall()}
                missing = [n for n in names if n not in have]
                if missing:
                    raise errors.InvalidRequest(f"the table has no column(s) {', '.join(missing[:10])}",
                                                next_step="Import into a new table, or rename the file's headers.")
            collist = ", ".join(_q(n) for n in names)
            with conn.cursor().copy(f"COPY public.{_q(table)} ({collist}) FROM STDIN") as cp:
                for r in rows:
                    cp.write_row(r)
    except psycopg.Error as exc:
        raise _pg_error(exc) from None
    finally:
        conn.close()
    return {"table": table, "rows": len(rows), "columns": [{"name": n, "type": t} for n, t in zip(names, types)],
            "created": created}
