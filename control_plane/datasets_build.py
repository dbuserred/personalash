"""Build, mirror and inspect Strata's shared sample datasets (control_plane/strata/datasets.py).

    python -m control_plane datasets build --warehouse s3://<bucket>/iceberg [--only tpch,tpcds,nyc_taxi]
                                           [--scale 1] [--months 2024] [--nyc-source URL|DIR] [--force]
                                           [--synthetic]
    python -m control_plane datasets sync  --from s3://<bucket>/iceberg [--to DIR]
    python -m control_plane datasets show  --warehouse URI

`build` writes Apache Iceberg tables (pyiceberg, a SQL catalog kept in SQLite at
<warehouse>/_catalog/catalog.db) under the warehouse, one namespace per dataset, and records a
manifest at <warehouse>/manifest.json: per table its snapshot id, metadata file, row count, bytes,
columns and the exact data files of the current snapshot. It is idempotent: a dataset whose spec
(scale, months, generator) matches the manifest and whose tables are still at the recorded
snapshots is skipped; --force rebuilds it (a new snapshot of each table).

  * TPC-H and TPC-DS come from DuckDB's tpch (dbgen) and tpcds (dsdgen) extensions, installed in
    the image at build time. --synthetic generates small data with the same table and column names
    instead, for development and tests where the extensions can't be installed; the manifest says
    which generator made each dataset, and the dashboard shows it.
  * NYC taxi downloads the TLC's monthly yellow-trip Parquet files and the zone lookup CSV
    (--nyc-source: the TLC's CDN by default, or a directory laid out the same way: trip-data/ and
    misc/), and normalizes column names (lower case) and types across months.

`sync` copies the current snapshot's data files and the manifest to a region-local directory (the
shared volume the API pods mount), read-only, manifest last, so a reader sees one consistent
snapshot. It keeps the previous generation's files for queries already running, and removes older ones.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

DATASETS = ("tpch", "tpcds", "nyc_taxi")
NYC_SOURCE = "https://d37ci6vzurychx.cloudfront.net"
NYC_2024 = tuple(f"2024-{m:02d}" for m in range(1, 13))
PART_ROWS = 2_000_000  # rows per Arrow batch written at once (each becomes one or more data files)


def log(msg: str) -> None:
    print(f"[datasets] {msg}", flush=True)


# ---- storage (local paths and s3:// through pyarrow) --------------------------------------------------

def _fs(uri: str):
    from pyarrow import fs

    if "://" not in uri:
        uri = "file://" + str(Path(uri).resolve())
    return fs.FileSystem.from_uri(uri.rstrip("/"))


def _exists(fs, path: str) -> bool:
    from pyarrow import fs as pafs

    return fs.get_file_info(path).type != pafs.FileType.NotFound


def _read_json(fs, path: str) -> dict | None:
    if not _exists(fs, path):
        return None
    with fs.open_input_stream(path) as f:
        return json.loads(f.read().decode())


def _write_bytes(fs, path: str, data: bytes) -> None:
    fs.create_dir(path.rsplit("/", 1)[0], recursive=True)
    with fs.open_output_stream(path) as f:
        f.write(data)


def _copy_down(fs, path: str, local: Path) -> None:
    with fs.open_input_stream(path) as src, open(local, "wb") as dst:
        shutil.copyfileobj(src, dst, 1 << 20)


def _rel(warehouse: str, file_path: str) -> str:
    prefix = warehouse.rstrip("/") + "/"
    if not file_path.startswith(prefix):
        raise ValueError(f"{file_path} is outside the warehouse {warehouse}")
    from .strata.datasets import safe_rel

    return safe_rel(file_path[len(prefix):])


# ---- generators: each creates its tables in a DuckDB connection and returns (generator, [tables]) -------

def _has_extension(con, name: str) -> bool:
    try:
        # nosemgrep: sqlalchemy-execute-raw-query, formatted-sql-query -- DuckDB extension names are constants of this module (tpch, tpcds)
        con.execute(f"LOAD {name}")
        return True
    except Exception:  # noqa: BLE001
        pass
    try:
        # nosemgrep: sqlalchemy-execute-raw-query, formatted-sql-query -- DuckDB extension names are constants of this module (tpch, tpcds)
        con.execute(f"INSTALL {name}")
        # nosemgrep: sqlalchemy-execute-raw-query, formatted-sql-query -- DuckDB extension names are constants of this module (tpch, tpcds)
        con.execute(f"LOAD {name}")
        return True
    except Exception:  # noqa: BLE001
        return False


def _tables(con) -> list[str]:
    return [r[0] for r in con.execute("SELECT table_name FROM duckdb_tables() WHERE schema_name = 'main' "
                                      "ORDER BY table_name").fetchall()]


def gen_tpch(con, spec: dict, work: Path) -> tuple[str, list[str]]:
    if not spec["synthetic"] and _has_extension(con, "tpch"):
        # nosemgrep: sqlalchemy-execute-raw-query, formatted-sql-query -- the scale factor goes through float(); the operator's own CLI argument
        con.execute(f"CALL dbgen(sf = {float(spec['scale'])})")
        return "dbgen", _tables(con)
    if not spec["synthetic"]:
        raise SystemExit("DuckDB's tpch extension isn't available (it is installed in the image at build time); "
                         "pass --synthetic for small development data instead")
    synthetic_tpch(con, float(spec["scale"]))
    return "synthetic", _tables(con)


def gen_tpcds(con, spec: dict, work: Path) -> tuple[str, list[str]]:
    if not spec["synthetic"] and _has_extension(con, "tpcds"):
        # nosemgrep: sqlalchemy-execute-raw-query, formatted-sql-query -- the scale factor goes through float(); the operator's own CLI argument
        con.execute(f"CALL dsdgen(sf = {float(spec['scale'])})")
        return "dsdgen", _tables(con)
    if not spec["synthetic"]:
        raise SystemExit("DuckDB's tpcds extension isn't available (it is installed in the image at build time); "
                         "pass --synthetic for small development data instead")
    synthetic_tpcds(con, float(spec["scale"]))
    return "synthetic", _tables(con)


NYC_COLUMNS = [  # (name in the catalog, TLC's name, type)
    ("vendorid", "VendorID", "INTEGER"), ("tpep_pickup_datetime", "tpep_pickup_datetime", "TIMESTAMP"),
    ("tpep_dropoff_datetime", "tpep_dropoff_datetime", "TIMESTAMP"), ("passenger_count", "passenger_count", "INTEGER"),
    ("trip_distance", "trip_distance", "DOUBLE"), ("ratecodeid", "RatecodeID", "INTEGER"),
    ("store_and_fwd_flag", "store_and_fwd_flag", "VARCHAR"), ("pulocationid", "PULocationID", "INTEGER"),
    ("dolocationid", "DOLocationID", "INTEGER"), ("payment_type", "payment_type", "INTEGER"),
    ("fare_amount", "fare_amount", "DOUBLE"), ("extra", "extra", "DOUBLE"), ("mta_tax", "mta_tax", "DOUBLE"),
    ("tip_amount", "tip_amount", "DOUBLE"), ("tolls_amount", "tolls_amount", "DOUBLE"),
    ("improvement_surcharge", "improvement_surcharge", "DOUBLE"), ("total_amount", "total_amount", "DOUBLE"),
    ("congestion_surcharge", "congestion_surcharge", "DOUBLE"), ("airport_fee", "Airport_fee", "DOUBLE"),
]


def _fetch(source: str, rel: str, dest: Path) -> Path:
    """One TLC file, from the CDN (or a mirror directory laid out the same way)."""
    if source.startswith(("http://", "https://")):
        import httpx

        url = source.rstrip("/") + "/" + rel
        for attempt in range(4):
            try:
                with httpx.stream("GET", url, timeout=120, follow_redirects=True) as r:
                    r.raise_for_status()
                    with open(dest, "wb") as f:
                        for chunk in r.iter_bytes(1 << 20):
                            f.write(chunk)
                return dest
            except httpx.HTTPError as exc:
                if attempt == 3:
                    raise SystemExit(f"couldn't download {url}: {exc}") from None
                time.sleep(2 ** attempt)
    src = Path(source.removeprefix("file://")) / rel
    if not src.is_file():
        raise SystemExit(f"{src} not found (expected the TLC layout: trip-data/ and misc/)")
    shutil.copyfile(src, dest)
    return dest


def gen_nyc_taxi(con, spec: dict, work: Path) -> tuple[str, list[str]]:
    source = spec["source"]
    zones = _fetch(source, "misc/taxi_zone_lookup.csv", work / "taxi_zone_lookup.csv")
    con.execute("CREATE TABLE taxi_zones AS SELECT CAST(LocationID AS INTEGER) AS locationid, "
                "CAST(Borough AS VARCHAR) AS borough, CAST(Zone AS VARCHAR) AS zone, "
                "CAST(service_zone AS VARCHAR) AS service_zone FROM read_csv(?, header = true)", [str(zones)])
    cols = ", ".join(f'CAST("{src}" AS {t}) AS {name}' for name, src, t in NYC_COLUMNS)
    first = True
    for month in spec["months"]:
        f = _fetch(source, f"trip-data/yellow_tripdata_{month}.parquet", work / f"yellow_{month}.parquet")
        start = f"{month}-01"
        # Each month's file holds a few trips with clock errors (dates years away): keep its own month.
        q = (f"SELECT {cols} FROM read_parquet(?) WHERE tpep_pickup_datetime >= DATE '{start}' "
             f"AND tpep_pickup_datetime < DATE '{start}' + INTERVAL 1 MONTH")
        # nosemgrep: sqlalchemy-execute-raw-query -- constant column list and the operator's --months, in the operator's local DuckDB; the file is a bound parameter
        con.execute(("CREATE TABLE yellow_trips AS " if first else "INSERT INTO yellow_trips ") + q, [str(f)])
        f.unlink()
        first = False
        log(f"nyc_taxi: {month} loaded")
    return "tlc", ["taxi_zones", "yellow_trips"]


GENERATORS = {"tpch": gen_tpch, "tpcds": gen_tpcds, "nyc_taxi": gen_nyc_taxi}


# ---- synthetic data with the benchmarks' table and column names (development and tests) -----------------

NATIONS = [("ALGERIA", 0), ("ARGENTINA", 1), ("BRAZIL", 1), ("CANADA", 1), ("EGYPT", 4), ("ETHIOPIA", 0),
           ("FRANCE", 3), ("GERMANY", 3), ("INDIA", 2), ("INDONESIA", 2), ("IRAN", 4), ("IRAQ", 4), ("JAPAN", 2),
           ("JORDAN", 4), ("KENYA", 0), ("MOROCCO", 0), ("MOZAMBIQUE", 0), ("PERU", 1), ("CHINA", 2),
           ("ROMANIA", 3), ("SAUDI ARABIA", 4), ("VIETNAM", 2), ("RUSSIA", 3), ("UNITED KINGDOM", 3),
           ("UNITED STATES", 1)]


def synthetic_tpch(con, sf: float) -> None:
    n = lambda base, low: max(low, int(base * sf))  # noqa: E731
    s, p, c, o = n(10_000, 10), n(200_000, 20), n(150_000, 15), n(1_500_000, 150)
    regions = ", ".join(f"({i}, '{r}')" for i, r in enumerate(["AFRICA", "AMERICA", "ASIA", "EUROPE", "MIDDLE EAST"]))
    nations = ", ".join(f"({i}, '{nm}', {r})" for i, (nm, r) in enumerate(NATIONS))
    price = "CAST((90000 + ((k // 10) % 20001) + 100 * (k % 1000)) / 100.0 AS DECIMAL(15,2))"
    _synthetic_sql(con, f"""
CREATE TABLE region AS SELECT CAST(r AS INTEGER) r_regionkey, CAST(nm AS VARCHAR) r_name, 'synthetic' r_comment
  FROM (VALUES {regions}) v(r, nm);
CREATE TABLE nation AS SELECT CAST(k AS INTEGER) n_nationkey, CAST(nm AS VARCHAR) n_name, CAST(r AS INTEGER) n_regionkey,
  'synthetic' n_comment FROM (VALUES {nations}) v(k, nm, r);
CREATE TABLE supplier AS SELECT CAST(k AS BIGINT) s_suppkey, 'Supplier#' || lpad(k::VARCHAR, 9, '0') s_name,
  'addr ' || k s_address, CAST(hash(k, 'sn') % 25 AS INTEGER) s_nationkey, '10-' || lpad((k % 10000)::VARCHAR, 4, '0') s_phone,
  CAST((hash(k, 'sb') % 1100000) / 100.0 - 999.99 AS DECIMAL(15,2)) s_acctbal, 'synthetic' s_comment
  FROM (SELECT range + 1 k FROM range({s}));
CREATE TABLE part AS SELECT CAST(k AS BIGINT) p_partkey, 'part ' || k p_name, 'Manufacturer#' || (1 + k % 5) p_mfgr,
  'Brand#' || (1 + k % 5) || (1 + k % 5) p_brand,
  ['STANDARD', 'SMALL', 'MEDIUM', 'LARGE', 'ECONOMY', 'PROMO'][1 + hash(k, 'pt') % 6] || ' POLISHED BRASS' p_type,
  CAST(1 + hash(k, 'ps') % 50 AS INTEGER) p_size, ['SM BOX', 'MED BAG', 'LG CASE', 'JUMBO PKG', 'WRAP JAR'][1 + k % 5] p_container,
  {price} p_retailprice, 'synthetic' p_comment FROM (SELECT range + 1 k FROM range({p}));
CREATE TABLE partsupp AS SELECT p_partkey ps_partkey, CAST(1 + (p_partkey + j * ({s} // 4 + 1)) % {s} AS BIGINT) ps_suppkey,
  CAST(1 + hash(p_partkey, j, 'aq') % 9999 AS INTEGER) ps_availqty,
  CAST((100 + hash(p_partkey, j, 'sc') % 99900) / 100.0 AS DECIMAL(15,2)) ps_supplycost, 'synthetic' ps_comment
  FROM part, range(4) r(j);
CREATE TABLE customer AS SELECT CAST(k AS BIGINT) c_custkey, 'Customer#' || lpad(k::VARCHAR, 9, '0') c_name, 'addr ' || k c_address,
  CAST(hash(k, 'cn') % 25 AS INTEGER) c_nationkey, '20-' || lpad((k % 10000)::VARCHAR, 4, '0') c_phone,
  CAST((hash(k, 'cb') % 1100000) / 100.0 - 999.99 AS DECIMAL(15,2)) c_acctbal,
  ['AUTOMOBILE', 'BUILDING', 'FURNITURE', 'HOUSEHOLD', 'MACHINERY'][1 + hash(k, 'cs') % 5] c_mktsegment, 'synthetic' c_comment
  FROM (SELECT range + 1 k FROM range({c}));
CREATE TEMP TABLE _orders AS SELECT CAST(k AS BIGINT) o_orderkey, CAST(1 + hash(k, 'oc') % {c} AS BIGINT) o_custkey,
  CAST(DATE '1992-01-01' + CAST(hash(k, 'od') % 2405 AS INTEGER) AS DATE) o_orderdate,
  CAST(1 + hash(k, 'nl') % 7 AS INTEGER) lines FROM (SELECT range + 1 k FROM range({o}));
CREATE TABLE lineitem AS SELECT o_orderkey l_orderkey, k l_partkey, CAST(1 + (k + ln) % {s} AS BIGINT) l_suppkey,
  CAST(ln AS INTEGER) l_linenumber, CAST(q AS DECIMAL(15,2)) l_quantity, CAST(q * {price} AS DECIMAL(15,2)) l_extendedprice,
  CAST((hash(o_orderkey, ln, 'di') % 11) / 100.0 AS DECIMAL(15,2)) l_discount,
  CAST((hash(o_orderkey, ln, 'tx') % 9) / 100.0 AS DECIMAL(15,2)) l_tax,
  CASE WHEN rd <= DATE '1995-06-17' THEN CASE WHEN hash(o_orderkey, ln, 'rf') % 2 = 0 THEN 'R' ELSE 'A' END ELSE 'N' END l_returnflag,
  CASE WHEN sd > DATE '1995-06-17' THEN 'O' ELSE 'F' END l_linestatus, sd l_shipdate,
  CAST(o_orderdate + CAST(30 + hash(o_orderkey, ln, 'cd') % 61 AS INTEGER) AS DATE) l_commitdate, rd l_receiptdate,
  ['DELIVER IN PERSON', 'COLLECT COD', 'NONE', 'TAKE BACK RETURN'][1 + hash(o_orderkey, ln, 'si') % 4] l_shipinstruct,
  ['REG AIR', 'AIR', 'RAIL', 'SHIP', 'TRUCK', 'MAIL', 'FOB'][1 + hash(o_orderkey, ln, 'sm') % 7] l_shipmode, 'synthetic' l_comment
  FROM (SELECT o_orderkey, o_orderdate, ln, CAST(1 + hash(o_orderkey, ln, 'pk') % {p} AS BIGINT) k,
               1 + hash(o_orderkey, ln, 'q') % 50 q,
               CAST(o_orderdate + CAST(1 + hash(o_orderkey, ln, 'sd') % 121 AS INTEGER) AS DATE) sd,
               CAST(o_orderdate + CAST(1 + hash(o_orderkey, ln, 'sd') % 121 + 1 + hash(o_orderkey, ln, 'rd') % 30 AS INTEGER) AS DATE) rd
        FROM (SELECT o_orderkey, o_orderdate, unnest(range(1, lines + 1)) ln FROM _orders));
CREATE TABLE orders AS SELECT o.o_orderkey, o.o_custkey,
  CASE WHEN bool_and(l.l_linestatus = 'F') THEN 'F' WHEN bool_and(l.l_linestatus = 'O') THEN 'O' ELSE 'P' END o_orderstatus,
  CAST(sum(l.l_extendedprice * (1 + l.l_tax) * (1 - l.l_discount)) AS DECIMAL(15,2)) o_totalprice, o.o_orderdate,
  ['1-URGENT', '2-HIGH', '3-MEDIUM', '4-NOT SPECIFIED', '5-LOW'][1 + hash(o.o_orderkey, 'op') % 5] o_orderpriority,
  'Clerk#' || lpad((1 + hash(o.o_orderkey, 'ck') % 1000)::VARCHAR, 9, '0') o_clerk, 0 o_shippriority, 'synthetic' o_comment
  FROM _orders o JOIN lineitem l ON l.l_orderkey = o.o_orderkey GROUP BY o.o_orderkey, o.o_custkey, o.o_orderdate
  ORDER BY o.o_orderkey;
DROP TABLE _orders;
""")


def _synthetic_sql(con, sql: str) -> None:
    """Run generator SQL with hash(...) as a signed BIGINT (list indexes and date offsets need one)."""
    import re

    con.execute("CREATE OR REPLACE TEMP MACRO h2(a, b) AS CAST(hash(a, b) % 2147483647 AS BIGINT); "
                "CREATE OR REPLACE TEMP MACRO h3(a, b, c) AS CAST(hash(a, b, c) % 2147483647 AS BIGINT)")
    sql = re.sub(r"hash\(([^(),]+), ([^(),]+), ([^(),]+)\)", r"h3(\1, \2, \3)", sql)
    sql = re.sub(r"hash\(([^(),]+), ([^(),]+)\)", r"h2(\1, \2)", sql)
    assert "hash(" not in sql
    con.execute(sql)


TPCDS_STATES = ["TN", "GA", "AL", "SC", "NC", "TX", "CA", "NY", "OH", "WA", "IL", "MI"]
TPCDS_CATEGORIES = ["Books", "Children", "Electronics", "Home", "Jewelry", "Men", "Music", "Shoes", "Sports", "Women"]


def synthetic_tpcds(con, sf: float) -> None:
    """The TPC-DS tables the gallery uses, with dsdgen's names and types (not every column)."""
    n = lambda base, low: max(low, int(base * sf))  # noqa: E731
    stores, items, custs, addrs = n(12, 4), n(18_000, 50), n(100_000, 100), n(50_000, 50)
    ss, ws, cs = n(2_880_404, 1000), n(719_384, 300), n(1_441_548, 600)
    states = "[" + ", ".join(f"'{x}'" for x in TPCDS_STATES) + "]"
    cats = "[" + ", ".join(f"'{x}'" for x in TPCDS_CATEGORIES) + "]"
    money = "CAST((hash(k, '{t}') % {hi}) / 100.0 AS DECIMAL(7,2))"
    _synthetic_sql(con, f"""
CREATE TABLE date_dim AS SELECT CAST(2450815 + i AS INTEGER) d_date_sk, 'AAAAAAAA' || (2450815 + i) d_date_id, d d_date,
  CAST(year(d) AS INTEGER) d_year, CAST(month(d) AS INTEGER) d_moy, CAST(day(d) AS INTEGER) d_dom,
  CAST(quarter(d) AS INTEGER) d_qoy, dayname(d) d_day_name
  FROM (SELECT range i, CAST(DATE '1998-01-01' + CAST(range AS INTEGER) AS DATE) d FROM range(2191));
CREATE TABLE store AS SELECT CAST(k AS INTEGER) s_store_sk, 'AAAAAAAA' || k s_store_id, 'store ' || k s_store_name,
  {states}[1 + (k - 1) % {len(TPCDS_STATES)}] s_state, 'Midway' s_city, 'United States' s_country
  FROM (SELECT range + 1 k FROM range({stores}));
CREATE TABLE item AS SELECT CAST(k AS INTEGER) i_item_sk, 'AAAAAAAA' || k i_item_id, 'item ' || k i_item_desc,
  {cats}[1 + hash(k, 'ic') % {len(TPCDS_CATEGORIES)}] i_category, 'class ' || (k % 16) i_class, 'brand #' || (k % 100) i_brand,
  CAST((100 + hash(k, 'ip') % 9900) / 100.0 AS DECIMAL(7,2)) i_current_price FROM (SELECT range + 1 k FROM range({items}));
CREATE TABLE customer_address AS SELECT CAST(k AS INTEGER) ca_address_sk, 'AAAAAAAA' || k ca_address_id,
  {states}[1 + hash(k, 'as') % {len(TPCDS_STATES)}] ca_state, 'Fairview' ca_city, 'United States' ca_country
  FROM (SELECT range + 1 k FROM range({addrs}));
CREATE TABLE customer AS SELECT CAST(k AS INTEGER) c_customer_sk, 'AAAAAAAA' || k c_customer_id, 'First' || (k % 97) c_first_name,
  'Last' || (k % 89) c_last_name, CAST(1 + hash(k, 'ca') % {addrs} AS INTEGER) c_current_addr_sk,
  CAST(1930 + hash(k, 'by') % 63 AS INTEGER) c_birth_year FROM (SELECT range + 1 k FROM range({custs}));
CREATE TABLE store_sales AS SELECT CAST(2450815 + hash(k, 'sd') % 2191 AS INTEGER) ss_sold_date_sk,
  CAST(1 + hash(k, 'si') % {items} AS INTEGER) ss_item_sk, CAST(1 + hash(k, 'sc') % {custs} AS INTEGER) ss_customer_sk,
  CAST(1 + hash(k, 'ss') % {stores} AS INTEGER) ss_store_sk, CAST(1 + k // 8 AS BIGINT) ss_ticket_number,
  CAST(1 + hash(k, 'sq') % 100 AS INTEGER) ss_quantity, {money.format(t='sp', hi=20000)} ss_sales_price,
  {money.format(t='se', hi=1000000)} ss_ext_sales_price, {money.format(t='sn', hi=1000000)} ss_net_paid,
  CAST((hash(k, 'sf') % 400000) / 100.0 - 1000 AS DECIMAL(7,2)) ss_net_profit FROM (SELECT range + 1 k FROM range({ss}));
CREATE TABLE web_sales AS SELECT CAST(2450815 + hash(k, 'wd') % 2191 AS INTEGER) ws_sold_date_sk,
  CAST(1 + hash(k, 'wi') % {items} AS INTEGER) ws_item_sk, CAST(1 + hash(k, 'wc') % {custs} AS INTEGER) ws_bill_customer_sk,
  CAST(1 + k // 4 AS BIGINT) ws_order_number, CAST(1 + hash(k, 'wq') % 100 AS INTEGER) ws_quantity,
  {money.format(t='we', hi=1000000)} ws_ext_sales_price, {money.format(t='wn', hi=1000000)} ws_net_paid,
  CAST((hash(k, 'wf') % 400000) / 100.0 - 1000 AS DECIMAL(7,2)) ws_net_profit FROM (SELECT range + 1 k FROM range({ws}));
CREATE TABLE catalog_sales AS SELECT CAST(2450815 + hash(k, 'cd') % 2191 AS INTEGER) cs_sold_date_sk,
  CAST(1 + hash(k, 'ci') % {items} AS INTEGER) cs_item_sk, CAST(1 + hash(k, 'cc') % {custs} AS INTEGER) cs_bill_customer_sk,
  CAST(1 + k // 4 AS BIGINT) cs_order_number, CAST(1 + hash(k, 'cq') % 100 AS INTEGER) cs_quantity,
  {money.format(t='ce', hi=1000000)} cs_ext_sales_price, {money.format(t='cn', hi=1000000)} cs_net_paid,
  CAST((hash(k, 'cf') % 400000) / 100.0 - 1000 AS DECIMAL(7,2)) cs_net_profit FROM (SELECT range + 1 k FROM range({cs}));
""")


def write_synthetic_nyc_source(directory: Path, months=("2024-01",), rows_per_month: int = 2000) -> Path:
    """A tiny stand-in for the TLC's files, in their layout and with their column names and types
    (tests and offline development)."""
    import duckdb

    (directory / "trip-data").mkdir(parents=True, exist_ok=True)
    (directory / "misc").mkdir(parents=True, exist_ok=True)
    zones = directory / "misc" / "taxi_zone_lookup.csv"
    zones.write_text('"LocationID","Borough","Zone","service_zone"\n'
                     '1,"EWR","Newark Airport","EWR"\n2,"Queens","Jamaica Bay","Boro Zone"\n'
                     '132,"Queens","JFK Airport","Airports"\n138,"Queens","LaGuardia Airport","Airports"\n'
                     '161,"Manhattan","Midtown Center","Yellow Zone"\n230,"Manhattan","Times Sq/Theatre District","Yellow Zone"\n'
                     '236,"Manhattan","Upper East Side North","Yellow Zone"\n264,"Unknown","N/A","N/A"\n')
    con = duckdb.connect()
    try:
        for month in months:
            # nosemgrep: sqlalchemy-execute-raw-query, formatted-sql-query -- synthetic test data: months are this function's arguments (tests and development), in a throwaway DuckDB
            con.execute(f"""COPY (SELECT CAST(1 + i % 2 AS INTEGER) "VendorID",
                CAST(TIMESTAMP '{month}-01 00:00:00' + INTERVAL (i * 13 % (27 * 24 * 60)) MINUTE AS TIMESTAMP) tpep_pickup_datetime,
                CAST(TIMESTAMP '{month}-01 00:00:00' + INTERVAL (i * 13 % (27 * 24 * 60) + 5 + i % 40) MINUTE AS TIMESTAMP) tpep_dropoff_datetime,
                CAST(1 + i % 4 AS BIGINT) passenger_count, round(0.3 + (i % 97) / 7.0, 2) trip_distance,
                CAST(1 AS BIGINT) "RatecodeID", 'N' store_and_fwd_flag,
                CAST([161, 230, 236, 132, 138, 1, 2][1 + i % 7] AS INTEGER) "PULocationID",
                CAST([236, 161, 132, 230, 138, 2, 1][1 + i % 7] AS INTEGER) "DOLocationID",
                CAST(1 + i % 4 AS BIGINT) payment_type, round(3 + (i % 97) * 1.7, 2) fare_amount, 1.0 extra, 0.5 mta_tax,
                round(CASE WHEN i % 4 = 0 THEN (i % 13) * 0.5 ELSE 0 END, 2) tip_amount, 0.0 tolls_amount,
                1.0 improvement_surcharge, round(5.5 + (i % 97) * 1.7, 2) total_amount, 2.5 congestion_surcharge,
                CASE WHEN i % 7 = 3 THEN 1.75 ELSE 0 END "Airport_fee"
                FROM (SELECT range i FROM range({int(rows_per_month)})))
                TO '{directory / "trip-data" / f"yellow_tripdata_{month}.parquet"}' (FORMAT parquet)""")
    finally:
        con.close()
    return directory


# ---- writing Iceberg tables -----------------------------------------------------------------------------

def _catalog(local_db: Path, warehouse: str):
    from pyiceberg.catalog.sql import SqlCatalog

    props = {"uri": f"sqlite:///{local_db}", "warehouse": warehouse}
    region = os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION")
    if warehouse.startswith("s3://") and region:
        props["s3.region"] = region
    return SqlCatalog("strata", **props)


def _write_table(cat, warehouse: str, con, dataset: str, table: str) -> dict:
    import warnings

    import pyarrow as pa

    # pyiceberg's overwrite of an empty table says its delete matched nothing: expected here.
    warnings.filterwarnings("ignore", message="Delete operation did not match any records")

    ident = f"{dataset}.{table}"
    rel = con.sql(f'SELECT * FROM main."{table}"')
    columns = [[c, str(t)] for c, t in zip(rel.columns, rel.types)]
    reader = rel.to_arrow_reader(PART_ROWS)
    schema = reader.schema
    batches = iter(reader)
    first = pa.Table.from_batches([b for b in [next(batches, None)] if b is not None], schema=schema)
    def norm(t) -> str:  # Iceberg strings come back as large_string
        return str(t).replace("large_string", "string")

    if cat.table_exists(ident):
        current = cat.load_table(ident).schema().as_arrow()
        if [(f.name, norm(f.type)) for f in current] != [(f.name, norm(f.type)) for f in schema]:
            cat.drop_table(ident)  # the generator's columns changed: a new table (old files stay until cleaned)
    # A rebuild is a new snapshot of the same table (overwrite), committed once with every part.
    tbl = cat.load_table(ident) if cat.table_exists(ident) else cat.create_table(ident, schema=schema)
    with tbl.transaction() as tx:
        tx.overwrite(first)
        for batch in batches:
            tx.append(pa.Table.from_batches([batch], schema=schema))
    tbl = cat.load_table(ident)
    files = [t.file for t in tbl.scan().plan_files()]
    snap = tbl.current_snapshot()
    return {"identifier": ident, "snapshot_id": snap.snapshot_id if snap else None,
            "metadata_location": _rel(warehouse, tbl.metadata_location),
            "rows": sum(f.record_count for f in files), "bytes": sum(f.file_size_in_bytes for f in files),
            "files": [_rel(warehouse, f.file_path) for f in files],
            "file_bytes": [f.file_size_in_bytes for f in files], "columns": columns}


def _intact(cat, entry: dict) -> bool:
    try:
        for t in entry["tables"].values():
            snap = cat.load_table(t["identifier"]).current_snapshot()
            if snap is None or snap.snapshot_id != t["snapshot_id"]:
                return False
    except Exception:  # noqa: BLE001 - a table is missing: rebuild
        return False
    return True


def build(warehouse: str, only=DATASETS, scale: float = 1.0, *, months=NYC_2024, nyc_source: str = NYC_SOURCE,
          synthetic: bool = False, force: bool = False) -> dict:
    import duckdb

    warehouse = warehouse.rstrip("/")
    if "://" not in warehouse:
        warehouse = "file://" + str(Path(warehouse).resolve())
    fs, root = _fs(warehouse)
    fs.create_dir(root, recursive=True)
    work = Path(tempfile.mkdtemp(prefix="strata-datasets-"))
    try:
        local_db = work / "catalog.db"
        if _exists(fs, root + "/_catalog/catalog.db"):
            _copy_down(fs, root + "/_catalog/catalog.db", local_db)
        cat = _catalog(local_db, warehouse)
        man = _read_json(fs, root + "/manifest.json") or {"format": 1, "datasets": {}}
        man.update(warehouse=warehouse, catalog={"type": "sql", "uri": "_catalog/catalog.db"})
        for ds in only:
            if ds not in GENERATORS:
                raise SystemExit(f"unknown dataset {ds!r}: choose from {', '.join(DATASETS)}")
            spec = {"synthetic": bool(synthetic)} | (
                {"source": nyc_source, "months": list(months)} if ds == "nyc_taxi" else {"scale": float(scale)})
            prev = man["datasets"].get(ds)
            if not force and prev and prev.get("spec") == spec and _intact(cat, prev):
                log(f"{ds}: up to date (built {prev.get('built_at')}); --force rebuilds it")
                continue
            t0 = time.monotonic()
            ext = os.environ.get("CP_DUCKDB_EXTENSION_DIR")  # the image's (Dockerfile)
            # On disk, under a memory limit: a year of taxi trips is bigger than the Job's memory.
            con = duckdb.connect(str(work / f"{ds}.duckdb"), config={
                "preserve_insertion_order": True, "memory_limit": os.environ.get("CP_DATASETS_MEMORY", "4GB"),
                "temp_directory": str(work / "spill"), **({"extension_directory": ext} if ext else {})})
            try:
                generator, tables = GENERATORS[ds](con, spec, work)
                cat.create_namespace_if_not_exists(ds)
                entries = {}
                for t in tables:
                    entries[t] = _write_table(cat, warehouse, con, ds, t)
                    log(f"{ds}.{t}: {entries[t]['rows']:,} rows, {entries[t]['bytes']:,} bytes, "
                        f"snapshot {entries[t]['snapshot_id']}")
            finally:
                con.close()
                for p in work.glob(f"{ds}.duckdb*"):
                    p.unlink()
            man["datasets"][ds] = {"spec": spec, "generator": generator, "built_at": _now(),
                                   "scale": spec.get("scale"), "months": spec.get("months"), "tables": entries}
            man["built_at"] = _now()
            # The catalog, then the manifest: a reader of the manifest always finds what it names.
            _write_bytes(fs, root + "/_catalog/catalog.db", local_db.read_bytes())
            _write_bytes(fs, root + "/manifest.json", json.dumps(man, indent=2).encode())
            log(f"{ds}: built in {time.monotonic() - t0:.0f} s")
        return man
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


# ---- the region-local mirror --------------------------------------------------------------------------

def _wanted(man: dict) -> dict[str, int | None]:
    from .strata.datasets import safe_rel

    out: dict[str, int | None] = {}
    for d in man.get("datasets", {}).values():
        for t in d.get("tables", {}).values():
            sizes = t.get("file_bytes") or [None] * len(t["files"])
            for f, b in zip(t["files"], sizes):
                out[safe_rel(f)] = b
    return out


def sync(source: str, dest: str | Path) -> dict:
    """Copy the current snapshot of every table, read-only, then the manifest (atomically)."""
    fs, root = _fs(source)
    man = _read_json(fs, root.rstrip("/") + "/manifest.json")
    if not man:
        raise SystemExit(f"no manifest at {source}/manifest.json: run `datasets build` first")
    dest = Path(dest).resolve()
    dest.mkdir(parents=True, exist_ok=True)
    wanted = _wanted(man)
    copied = 0
    for rel, size in sorted(wanted.items()):
        target = dest / rel
        if target.is_file() and (size is None or target.stat().st_size == size):
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_name(target.name + ".part")
        with fs.open_input_stream(root.rstrip("/") + "/" + rel) as src, open(tmp, "wb") as out:
            shutil.copyfileobj(src, out, 1 << 20)
        os.chmod(tmp, 0o444)  # nobody writes a dataset file in place (TM-SANDBOX-7)
        os.replace(tmp, target)
        copied += 1
    previous = dest / "manifest.json"
    keep = set(wanted)
    if previous.is_file():
        try:
            keep |= set(_wanted(json.loads(previous.read_text())))  # queries running on the last snapshot
        except (ValueError, OSError):
            pass
        shutil.copyfile(previous, dest / "manifest.previous.json")
    tmp = dest / "manifest.json.part"
    tmp.write_text(json.dumps(man, indent=2))
    os.chmod(tmp, 0o444)
    os.replace(tmp, previous)
    removed = 0
    for p in dest.rglob("*"):
        rel = p.relative_to(dest).as_posix()
        if p.is_file() and rel not in keep and rel not in ("manifest.json", "manifest.previous.json"):
            p.unlink()
            removed += 1
    log(f"mirror at {dest}: {len(wanted)} files ({copied} copied, {removed} removed)")
    return {"files": len(wanted), "copied": copied, "removed": removed}


def show(warehouse: str) -> dict:
    fs, root = _fs(warehouse)
    man = _read_json(fs, root.rstrip("/") + "/manifest.json") or {}
    return {ds: {"generator": d.get("generator"), "built_at": d.get("built_at"),
                 "tables": {t: {"rows": v["rows"], "bytes": v["bytes"], "snapshot_id": v["snapshot_id"]}
                            for t, v in d["tables"].items()}}
            for ds, d in man.get("datasets", {}).items()}


def run_cli(argv: list[str], settings) -> None:
    """`python -m control_plane datasets ...`, then exit at once with main's status.

    pyarrow's S3 client keeps native threads that can stop the interpreter from exiting. On
    staging the build printed its result and then its pod ran on for over an hour, so deploy.sh
    never reached the mirror step. Everything is written and closed by the time main returns, so
    leave without waiting for them."""
    import traceback

    code = 0
    try:
        main(argv, settings)
    except SystemExit as e:  # argparse errors, and SystemExit("message") from the build
        if isinstance(e.code, int):
            code = e.code
        elif e.code is not None:
            print(e.code, file=sys.stderr)
            code = 1
    except BaseException:
        traceback.print_exc()
        code = 1
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(code)


def main(argv: list[str], settings) -> None:
    ap = argparse.ArgumentParser(prog="python -m control_plane datasets")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="generate or download the datasets and write Iceberg tables")
    b.add_argument("--warehouse", required=True, help="s3://<bucket>/iceberg, or file:///path for local use")
    b.add_argument("--only", default=",".join(DATASETS), help="comma-separated: tpch,tpcds,nyc_taxi")
    b.add_argument("--scale", type=float, default=1.0, help="TPC-H / TPC-DS scale factor (default 1)")
    b.add_argument("--months", default="2024", help="NYC months: a year (2024) or YYYY-MM,YYYY-MM...")
    b.add_argument("--nyc-source", default=NYC_SOURCE, help="the TLC's CDN, or a directory in its layout")
    b.add_argument("--synthetic", action="store_true", help="small stand-in TPC data (no tpch/tpcds extension)")
    b.add_argument("--force", action="store_true", help="rebuild datasets that are up to date")
    s = sub.add_parser("sync", help="mirror the current snapshot to a local directory, read-only")
    s.add_argument("--from", dest="source", required=True)
    s.add_argument("--to", dest="dest", default=None, help="default: CP_STRATA_DATASETS_DIR or <CP_DATA_DIR>/datasets")
    w = sub.add_parser("show", help="what the manifest records")
    w.add_argument("--warehouse", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "build":
        months = (tuple(f"{a.months}-{m:02d}" for m in range(1, 13)) if len(a.months) == 4
                  else tuple(x.strip() for x in a.months.split(",") if x.strip()))
        man = build(a.warehouse, [x.strip() for x in a.only.split(",") if x.strip()], a.scale, months=months,
                    nyc_source=a.nyc_source, synthetic=a.synthetic, force=a.force)
        print(json.dumps(show(man["warehouse"]), indent=2))
    elif a.cmd == "sync":
        from .strata.datasets import mirror_root

        print(json.dumps(sync(a.source, a.dest or mirror_root(settings))))
    else:
        print(json.dumps(show(a.warehouse), indent=2))
