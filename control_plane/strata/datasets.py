"""Shared sample datasets (NYC taxi, TPC-H, TPC-DS) and the getting-started gallery.

The catalog is a set of Apache Iceberg tables in one read-only S3 bucket per environment, built by
`python -m control_plane datasets build` (control_plane/datasets_build.py). A trusted Job copies
the current snapshot of every table to each region's shared volume (`datasets sync`), as a mirror
with the same layout and a `manifest.json` that names, per table, the snapshot and its exact data
files.

How analytics sessions read it without weakening the sandbox (TM-SANDBOX-7, docs/strata.md):
  * the runner never gets network access, S3 credentials or extensions: the files are local;
  * before external access is turned off, `allowed_paths` is set to exactly the data files of the
    tables the query names (DuckDB reads only those, by exact path: no directory, no glob, no
    other prefix), then the configuration is locked;
  * the views (`tpch.lineitem`, `nyc_taxi.yellow_trips`...) live in in-memory catalogs created by the
    runner, over `system.main.read_parquet`, which a tenant macro can't shadow;
  * `allowed_paths` also permits writes to those paths, so the runner refuses statements that
    write files (COPY, EXPORT, ATTACH, and PREPARE of them) before any tenant SQL runs, and the
    mirror's files are read-only on disk.

Postgres can't read Iceberg here: "Copy into my Postgres" copies up to COPY_MAX_ROWS rows of one
table into a new RLS-enabled table in the project's public schema, through this trusted path.
"""
from __future__ import annotations

import json
import os
import re
import threading
from pathlib import Path

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

from .. import errors
from ..api.deps import CTX, DB

router = APIRouter(prefix="/strata/v1", tags=["strata"])

COPY_MAX_ROWS = 100_000
COPY_DEFAULT_ROWS = 10_000
MANIFEST = "manifest.json"
NAME = re.compile(r"^[a-z][a-z0-9_]{0,62}$")

# What each dataset is, for the catalog listing and the first-visit panel.
DATASETS = {
    "nyc_taxi": {
        "title": "NYC taxi trips",
        "description": "Every yellow-cab trip in New York City in 2024 (about 41 million rows): pickup and "
                       "drop-off times and zones, distance, fares and tips, with the zone lookup.",
        "source": "NYC Taxi & Limousine Commission trip record data",
        "source_url": "https://www.nyc.gov/site/tlc/about/tlc-trip-record-data.page",
        "license": "NYC Open Data terms of use",
    },
    "tpch": {
        "title": "TPC-H (scale 1)",
        "description": "The TPC-H decision-support benchmark at scale factor 1: orders, line items, customers, "
                       "parts and suppliers across nations and regions (lineitem has about 6 million rows).",
        "source": "Generated with DuckDB's tpch extension (dbgen)",
        "source_url": "https://www.tpc.org/tpch/",
        "license": "Synthetic data from the TPC-H generator",
    },
    "tpcds": {
        "title": "TPC-DS (scale 1)",
        "description": "The TPC-DS retail benchmark at scale factor 1: store, web and catalog sales with "
                       "customers, items, stores and dates (24 tables; store_sales has about 2.9 million rows).",
        "source": "Generated with DuckDB's tpcds extension (dsdgen)",
        "source_url": "https://www.tpc.org/tpcds/",
        "license": "Synthetic data from the TPC-DS generator",
    },
}

# The getting-started gallery: shown first on the Analytics page, in an empty SQL editor and on the
# Overview's "Try it" card. tests/test_datasets.py runs every one of these.
GALLERY = [
    # ---- DuckDB on the shared datasets ----
    {"id": "taxi-busiest-zones", "engine": "duckdb", "dataset": "nyc_taxi",
     "title": "Busiest pickup zones in NYC",
     "description": "Joins every trip to the zone lookup and counts pickups per neighborhood.",
     "sql": "select z.borough, z.zone, count(*) as trips\n"
            "from nyc_taxi.yellow_trips t\n"
            "join nyc_taxi.taxi_zones z on z.locationid = t.pulocationid\n"
            "group by all\norder by trips desc\nlimit 10;"},
    {"id": "taxi-fare-by-hour", "engine": "duckdb", "dataset": "nyc_taxi",
     "title": "Average fare by hour of day",
     "description": "How the typical fare and the number of trips change over the day.",
     "sql": "select hour(tpep_pickup_datetime) as hour,\n"
            "       count(*) as trips,\n"
            "       round(avg(fare_amount), 2) as avg_fare\n"
            "from nyc_taxi.yellow_trips\n"
            "group by all\norder by hour;"},
    {"id": "taxi-tips-by-payment", "engine": "duckdb", "dataset": "nyc_taxi",
     "title": "Who tips, and how much",
     "description": "Average tip as a share of the fare, by how the rider paid.",
     "sql": "select case payment_type when 1 then 'Credit card' when 2 then 'Cash' when 3 then 'No charge'\n"
            "         when 4 then 'Dispute' else 'Other' end as payment,\n"
            "       count(*) as trips,\n"
            "       round(100 * avg(tip_amount / nullif(fare_amount, 0)), 1) as tip_pct\n"
            "from nyc_taxi.yellow_trips\n"
            "where fare_amount > 0\n"
            "group by all\norder by trips desc;"},
    {"id": "taxi-trips-per-month", "engine": "duckdb", "dataset": "nyc_taxi",
     "title": "Trips and revenue per month",
     "description": "A time series: trips, miles and total fares for each month.",
     "sql": "select date_trunc('month', tpep_pickup_datetime) as month,\n"
            "       count(*) as trips,\n"
            "       round(sum(trip_distance)) as miles,\n"
            "       round(sum(total_amount)) as revenue\n"
            "from nyc_taxi.yellow_trips\n"
            "group by all\norder by month;"},
    {"id": "taxi-airports", "engine": "duckdb", "dataset": "nyc_taxi",
     "title": "Airport runs",
     "description": "Trips that start at an airport: how far they go and what they cost on average.",
     "sql": "select z.zone as airport, count(*) as trips,\n"
            "       round(avg(t.trip_distance), 1) as avg_miles,\n"
            "       round(avg(t.total_amount), 2) as avg_total\n"
            "from nyc_taxi.yellow_trips t\n"
            "join nyc_taxi.taxi_zones z on z.locationid = t.pulocationid\n"
            "where z.zone ilike '%airport%'\n"
            "group by all\norder by trips desc;"},
    {"id": "tpch-q1", "engine": "duckdb", "dataset": "tpch",
     "title": "TPC-H Q1: pricing summary report",
     "description": "The benchmark's first query: quantities, prices and discounts by return flag and status.",
     "sql": "select l_returnflag, l_linestatus,\n"
            "       sum(l_quantity) as sum_qty,\n"
            "       sum(l_extendedprice) as sum_base_price,\n"
            "       sum(l_extendedprice * (1 - l_discount)) as sum_disc_price,\n"
            "       sum(l_extendedprice * (1 - l_discount) * (1 + l_tax)) as sum_charge,\n"
            "       avg(l_quantity) as avg_qty,\n"
            "       avg(l_discount) as avg_disc,\n"
            "       count(*) as count_order\n"
            "from tpch.lineitem\n"
            "where l_shipdate <= date '1998-12-01' - interval 90 day\n"
            "group by l_returnflag, l_linestatus\n"
            "order by l_returnflag, l_linestatus;"},
    {"id": "tpch-top-customers", "engine": "duckdb", "dataset": "tpch",
     "title": "Top customers by revenue",
     "description": "Joins customers, orders and line items, and ranks customers by what they spent.",
     "sql": "select c.c_name, n.n_name as nation,\n"
            "       round(sum(l.l_extendedprice * (1 - l.l_discount)), 2) as revenue\n"
            "from tpch.customer c\n"
            "join tpch.orders o on o.o_custkey = c.c_custkey\n"
            "join tpch.lineitem l on l.l_orderkey = o.o_orderkey\n"
            "join tpch.nation n on n.n_nationkey = c.c_nationkey\n"
            "group by all\norder by revenue desc\nlimit 10;"},
    {"id": "tpch-revenue-by-region", "engine": "duckdb", "dataset": "tpch",
     "title": "Revenue by region and year",
     "description": "Order revenue rolled up by the customer's region, one row per region and year.",
     "sql": "select r.r_name as region, year(o.o_orderdate) as year,\n"
            "       round(sum(o.o_totalprice)) as revenue\n"
            "from tpch.orders o\n"
            "join tpch.customer c on c.c_custkey = o.o_custkey\n"
            "join tpch.nation n on n.n_nationkey = c.c_nationkey\n"
            "join tpch.region r on r.r_regionkey = n.n_regionkey\n"
            "group by all\norder by region, year;"},
    {"id": "tpch-q6", "engine": "duckdb", "dataset": "tpch",
     "title": "TPC-H Q6: forecasting revenue change",
     "description": "How much revenue a small discount change would have affected in one year.",
     "sql": "select sum(l_extendedprice * l_discount) as revenue\n"
            "from tpch.lineitem\n"
            "where l_shipdate >= date '1994-01-01'\n"
            "  and l_shipdate < date '1994-01-01' + interval 1 year\n"
            "  and l_discount between 0.05 and 0.07\n"
            "  and l_quantity < 24;"},
    {"id": "tpcds-sales-by-state", "engine": "duckdb", "dataset": "tpcds",
     "title": "TPC-DS store sales by state",
     "description": "Total in-store sales and profit per state, from the retail benchmark.",
     "sql": "select s.s_state as state, count(*) as sales,\n"
            "       round(sum(ss.ss_net_paid)) as net_paid,\n"
            "       round(sum(ss.ss_net_profit)) as net_profit\n"
            "from tpcds.store_sales ss\n"
            "join tpcds.store s on s.s_store_sk = ss.ss_store_sk\n"
            "group by all\norder by net_paid desc;"},
    {"id": "tpcds-top-categories", "engine": "duckdb", "dataset": "tpcds",
     "title": "Best-selling product categories",
     "description": "Store sales by item category for each year.",
     "sql": "select d.d_year as year, i.i_category as category,\n"
            "       round(sum(ss.ss_ext_sales_price)) as sales\n"
            "from tpcds.store_sales ss\n"
            "join tpcds.item i on i.i_item_sk = ss.ss_item_sk\n"
            "join tpcds.date_dim d on d.d_date_sk = ss.ss_sold_date_sk\n"
            "where i.i_category is not null\n"
            "group by all\norder by year, sales desc;"},
    {"id": "tpcds-channels", "engine": "duckdb", "dataset": "tpcds",
     "title": "Sales by channel and year",
     "description": "Store, web and catalog sales side by side, with UNION ALL.",
     "sql": "select d.d_year as year, channel, round(sum(amount)) as sales\n"
            "from (\n"
            "  select 'store' as channel, ss_sold_date_sk as date_sk, ss_ext_sales_price as amount from tpcds.store_sales\n"
            "  union all\n"
            "  select 'web', ws_sold_date_sk, ws_ext_sales_price from tpcds.web_sales\n"
            "  union all\n"
            "  select 'catalog', cs_sold_date_sk, cs_ext_sales_price from tpcds.catalog_sales\n"
            ") s\n"
            "join tpcds.date_dim d on d.d_date_sk = s.date_sk\n"
            "group by all\norder by year, channel;"},
    {"id": "explore-describe", "engine": "duckdb", "dataset": "nyc_taxi",
     "title": "What's in a table?",
     "description": "SUMMARIZE shows every column's type, range, null share and distinct values.",
     "sql": "summarize nyc_taxi.taxi_zones;"},
    {"id": "copy-into-session", "engine": "duckdb", "dataset": "tpch",
     "title": "Copy a sample into your session",
     "description": "Makes your own table from the shared data, to change and join with your imports.",
     "sql": "create or replace table my_customers as\n"
            "select * from tpch.customer\nlimit 1000;\n\n"
            "select c_mktsegment, count(*) as customers\nfrom my_customers\ngroup by all\norder by customers desc;"},
    # ---- Postgres starters on the project's own database (SQL editor), in this order ----
    {"id": "pg-list-tables", "engine": "postgres", "dataset": None,
     "title": "List my tables",
     "description": "Every table in your public schema, with its row count.",
     "sql": "select table_name,\n"
            "       (xpath('/row/c/text()', query_to_xml(format('select count(*) as c from public.%I', table_name),"
            " false, true, '')))[1]::text::int as rows\n"
            "from information_schema.tables\n"
            "where table_schema = 'public' and table_type = 'BASE TABLE'\n"
            "order by table_name;"},
    {"id": "pg-create-rls", "engine": "postgres", "dataset": None,
     "title": "Create a table with row-level security",
     "description": "A notes table where each signed-in user sees and changes only their own rows.",
     "sql": "create table if not exists public.notes (\n"
            "  id bigint generated by default as identity primary key,\n"
            "  user_id uuid default auth.uid(),\n"
            "  title text not null,\n"
            "  created_at timestamptz not null default now()\n"
            ");\n"
            "alter table public.notes enable row level security;\n"
            "drop policy if exists \"own notes\" on public.notes;\n"
            "create policy \"own notes\" on public.notes\n"
            "  for all using (user_id = auth.uid()) with check (user_id = auth.uid());"},
    {"id": "pg-insert", "engine": "postgres", "dataset": None,
     "title": "Insert rows",
     "description": "Adds two notes. Here you run as the owner; through the API, auth.uid() fills user_id.",
     "sql": "insert into public.notes (title)\nvalues ('My first note'), ('Try the analytics samples')\nreturning *;"},
    {"id": "pg-select", "engine": "postgres", "dataset": None,
     "title": "Select rows",
     "description": "The newest notes first.",
     "sql": "select id, title, created_at\nfrom public.notes\norder by created_at desc\nlimit 20;"},
    {"id": "pg-policies", "engine": "postgres", "dataset": None,
     "title": "See who can read what",
     "description": "Every row-level security policy in your public schema.",
     "sql": "select tablename, policyname, cmd, qual, with_check\nfrom pg_policies\n"
            "where schemaname = 'public'\norder by tablename;"},
]


# ---- the mirror and its manifest -------------------------------------------------------------------------

def mirror_root(settings) -> Path:
    return Path(getattr(settings, "strata_datasets_dir", "") or Path(settings.data_dir) / "datasets").resolve()


_cache: dict = {}
_cache_lock = threading.Lock()


def manifest(settings) -> dict | None:
    """The mirror's manifest, or None when no datasets are installed (cached until the file changes)."""
    root = mirror_root(settings)
    path = root / MANIFEST
    try:
        st = path.stat()
    except OSError:
        return None
    key = (str(path), st.st_mtime_ns, st.st_size)
    with _cache_lock:
        if _cache.get("key") == key:
            return _cache["value"]
    try:
        value = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    with _cache_lock:
        _cache.update(key=key, value=value)
    return value


def safe_rel(rel: str) -> str:
    """A path inside the warehouse: relative, no `..`, nothing odd (the manifest is ours, but checked)."""
    if not isinstance(rel, str) or not rel or rel.startswith("/") or "\\" in rel or "\x00" in rel \
            or any(p in ("", ".", "..") for p in rel.split("/")) or "'" in rel:
        raise ValueError(f"unsafe dataset path {rel!r}")
    return rel


def table_files(settings, m: dict, dataset: str, table: str) -> list[str]:
    root = mirror_root(settings)
    return [str(root / safe_rel(f)) for f in m["datasets"][dataset]["tables"][table]["files"]]


_MENTION = re.compile(r"\b(" + "|".join(DATASETS) + r")\b", re.IGNORECASE)


def views_for(settings, sql: str) -> dict:
    """{dataset: {table: [absolute data files]}} for the datasets a query names (only those are
    mounted, so a query that doesn't use them pays nothing)."""
    m = manifest(settings)
    if not m:
        return {}
    named = {x.lower() for x in _MENTION.findall(sql)}
    out = {}
    for ds in sorted(named & set(m.get("datasets", {}))):
        tables = m["datasets"][ds].get("tables", {})
        out[ds] = {t: table_files(settings, m, ds, t) for t in sorted(tables) if NAME.match(t)}
    return out


def catalog(settings) -> dict:
    m = manifest(settings)
    out = []
    for name, meta in DATASETS.items():
        d = (m or {}).get("datasets", {}).get(name)
        if not d:
            continue
        out.append({"name": name, **meta, "generator": d.get("generator"), "scale": d.get("scale"),
                    "built_at": d.get("built_at"),
                    "rows": sum(t.get("rows", 0) for t in d["tables"].values()),
                    "bytes": sum(t.get("bytes", 0) for t in d["tables"].values()),
                    "tables": [{"name": t, "rows": v.get("rows"), "bytes": v.get("bytes"),
                                "snapshot_id": v.get("snapshot_id"),
                                "columns": [{"name": c[0], "type": c[1]} for c in v.get("columns", [])]}
                               for t, v in sorted(d["tables"].items())]})
    have = {d["name"] for d in out}
    return {"available": bool(out), "built_at": (m or {}).get("built_at"), "datasets": out,
            "copy_max_rows": COPY_MAX_ROWS,
            "gallery": [g for g in GALLERY if g["dataset"] is None or g["dataset"] in have]}


@router.get("/projects/{project_id}/datasets")
def list_datasets(project_id: str, request: Request, db: DB, ctx: CTX):
    """The shared sample datasets and the getting-started gallery."""
    from ..api.projects import _project_for
    from ..authz import VIEWER

    _project_for(db, ctx, project_id, VIEWER, "project.read")
    return catalog(request.app.state.platform.settings)


# ---- copy a sample into the project's Postgres -----------------------------------------------------------

PG_TYPES = {"BOOLEAN": "boolean", "TINYINT": "smallint", "SMALLINT": "smallint", "INTEGER": "integer",
            "BIGINT": "bigint", "HUGEINT": "numeric", "UTINYINT": "smallint", "USMALLINT": "integer",
            "UINTEGER": "bigint", "UBIGINT": "numeric", "FLOAT": "real", "DOUBLE": "double precision",
            "DATE": "date", "TIME": "time", "TIMESTAMP": "timestamp", "TIMESTAMP_NS": "timestamp",
            "TIMESTAMP WITH TIME ZONE": "timestamptz", "VARCHAR": "text", "UUID": "uuid", "BLOB": "bytea"}


def pg_type(duck: str) -> str:
    t = duck.upper().strip()
    m = re.fullmatch(r"DECIMAL\((\d+),\s*(\d+)\)", t)
    if m:
        return f"numeric({m.group(1)},{m.group(2)})"
    return PG_TYPES.get(t, "text")


class CopyIn(BaseModel):
    table: str = Field(pattern=r"^[a-z][a-z0-9_]{0,62}\.[a-z][a-z0-9_]{0,62}$",
                       description="dataset.table, for example tpch.customer")
    rows: int = Field(default=COPY_DEFAULT_ROWS, ge=1, le=COPY_MAX_ROWS)
    as_name: str | None = Field(default=None, pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")


def export_csv(settings, dataset: str, table: str, rows: int, dest: Path) -> list[tuple[str, str]]:
    """Up to `rows` rows of a dataset table as CSV at `dest`; returns its columns and DuckDB types.
    Trusted: the table comes from the manifest and the statement is ours (no tenant SQL)."""
    import duckdb

    m = manifest(settings)
    if not m or table not in m.get("datasets", {}).get(dataset, {}).get("tables", {}):
        raise errors.NotFound(f"sample table {dataset}.{table} not found",
                              next_step="See the list of sample datasets on the Analytics page.")
    files = table_files(settings, m, dataset, table)
    src = "system.main.read_parquet([" + ", ".join("'" + f + "'" for f in files) + "])"
    con = duckdb.connect(config={"autoinstall_known_extensions": False, "autoload_known_extensions": False,
                                 "threads": 2, "memory_limit": "512MB"})
    try:
        # nosemgrep: sqlalchemy-execute-raw-query, formatted-sql-query -- files from the platform's dataset manifest (safe_rel), table checked against it; no tenant SQL
        cols = [(r[0], r[1]) for r in con.execute(f"DESCRIBE SELECT * FROM {src}").fetchall()]
        # nosemgrep: sqlalchemy-execute-raw-query, formatted-sql-query -- files from the platform's dataset manifest, rows an int, dest a mkstemp path in the data directory
        con.execute(f"COPY (SELECT * FROM {src} LIMIT {int(rows)}) TO '{dest}' (FORMAT csv, HEADER true)")
    finally:
        con.close()
    return cols


@router.post("/projects/{project_id}/datasets/copy")
def copy_to_postgres(project_id: str, body: CopyIn, request: Request, db: DB, ctx: CTX):
    """Copy up to 100,000 rows of a sample table into a new table in the project's Postgres
    (public schema, row-level security on, no policies: only the owner and service_role see it)."""
    import tempfile

    from ..api.projects import _project_for
    from ..authz import EDITOR, audit
    from ..keys import require_key
    from .dataplane import _q, project_db, require_production_scope
    from .tools import _run_owner

    proj = _project_for(db, ctx, project_id, EDITOR, "project.update")
    require_production_scope(db, ctx, proj, "project.update")
    require_key(db, proj.tenant_id)
    dataset, table = body.table.split(".", 1)
    name = body.as_name or f"{dataset}_{table}"
    settings = request.app.state.platform.settings
    tmp_dir = Path(settings.data_dir) / "datasets-tmp"
    tmp_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, csv_path = tempfile.mkstemp(prefix="copy-", suffix=".csv", dir=str(tmp_dir))
    os.close(fd)
    try:
        cols = export_csv(settings, dataset, table, body.rows, Path(csv_path))
        pdb = project_db(request, db, proj.id, None)
        ddl = ", ".join(f"{_q(c)} {pg_type(t)}" for c, t in cols)

        def go(conn):
            if conn.execute("SELECT to_regclass(%s)", (f'public."{name}"',)).fetchone()[0] is not None:
                raise errors.Conflict(f"a table named {name} already exists",
                                      next_step="Choose another name, or drop that table first.")
            # nosemgrep: sqlalchemy-execute-raw-query, formatted-sql-query -- names checked by _q (letters, digits, underscores) and quoted; types mapped by pg_type
            conn.execute(f"CREATE TABLE public.{_q(name)} ({ddl})")
            # nosemgrep: sqlalchemy-execute-raw-query, formatted-sql-query -- table name checked by _q (letters, digits, underscores) and quoted
            conn.execute(f"ALTER TABLE public.{_q(name)} ENABLE ROW LEVEL SECURITY")
            # dataset and table are [a-z0-9_] (CopyIn's pattern): safe in a literal.
            # nosemgrep: sqlalchemy-execute-raw-query, formatted-sql-query -- table name checked by _q; dataset and table match CopyIn's [a-z0-9_] pattern
            conn.execute(f"COMMENT ON TABLE public.{_q(name)} IS 'Copied from the Strata sample dataset {dataset}.{table}'")
            with open(csv_path, "rb") as f, conn.cursor().copy(
                    f"COPY public.{_q(name)} FROM STDIN WITH (FORMAT csv, HEADER true)") as cp:
                while chunk := f.read(1 << 16):
                    cp.write(chunk)
            # nosemgrep: sqlalchemy-execute-raw-query, formatted-sql-query -- table name checked by _q (letters, digits, underscores) and quoted
            return conn.execute(f"SELECT count(*) FROM public.{_q(name)}").fetchone()[0]

        n = _run_owner(pdb, go)
    finally:
        Path(csv_path).unlink(missing_ok=True)
    audit(db, ctx, "datasets.copy", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
          table=body.table, target=name, rows=n)
    db.commit()
    return {"table": name, "rows": n, "source": body.table, "rls": True,
            "columns": [{"name": c, "type": pg_type(t)} for c, t in cols],
            "next_step": f'Row-level security is on with no policies, so only the owner and the service_role key '
                         f'can read it. To let anyone read it: create policy "read" on public."{name}" '
                         f'for select using (true);'}
