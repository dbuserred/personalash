"""Where a pipeline's rows go: Parquet files or Apache Iceberg tables, in the customer's own S3
bucket (through the project's AWS role) or, for development and tests, a local directory.

Layout under the destination's prefix, for a source table <schema>.<table>:

  parquet   <schema>.<table>/run=<run id>/part-00000.parquet ...    one directory per run
            <schema>.<table>/_strata_manifest.json                   the runs a reader should read:
                                                                     the last one (full refresh),
                                                                     every one (incremental)
  iceberg   _strata/catalog.db                                       the Iceberg catalog (SQLite,
                                                                     pyiceberg's SqlCatalog)
            <schema>/<table>/metadata/*.json, data/*.parquet         the table, namespace <schema>

Every row carries two columns of Strata's: `_strata_synced_at` (when the run read it) and
`_strata_run_id`. An incremental run appends: a row changed twice is there twice, and the newest
`_strata_synced_at` per primary key is its current version. A full refresh replaces (Iceberg:
one snapshot that deletes every row and adds the run's files; Parquet: the manifest points at the
new run only, older runs' files stay until a bucket lifecycle rule removes them).

Rows are staged as Parquet files while the run copies (each part is written once, under a name
fixed by the run and part number, so a step that runs again overwrites rather than duplicates),
and published when the run commits: the manifest is rewritten, or the files are added to the
Iceberg table in one commit whose snapshot records the run's ID, so a commit retried after a crash
sees it was already made.

S3 calls use the project's AWS role (strata/aws/core.py: assumed for 15 minutes with the project's
ExternalId and tags) and name ExpectedBucketOwner: the account the connection was verified for,
so a bucket name that now belongs to someone else is refused by S3 itself.
"""
from __future__ import annotations

import io
import json
import os
import re
import shutil
import tempfile
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path

from ... import errors

META_COLUMNS = ("_strata_synced_at", "_strata_run_id")
PREFIX = re.compile(r"^[A-Za-z0-9!_.*'()/-]{1,200}$")
BUCKET = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
FORMATS = ("parquet", "iceberg")
MANIFEST_RUNS = 500   # an incremental table's manifest keeps this many runs


# ---- Postgres rows -> Arrow ------------------------------------------------------------------------------

def arrow_type(type_code: int, precision=None, scale=None):
    import pyarrow as pa

    if type_code == 16:
        return pa.bool_()
    if type_code in (21, 23):
        return pa.int32()
    if type_code == 20:
        return pa.int64()
    if type_code == 700:
        return pa.float32()
    if type_code == 701:
        return pa.float64()
    if type_code == 1700 and precision and 0 < precision <= 38 and scale is not None and 0 <= scale <= precision:
        return pa.decimal128(precision, scale)
    if type_code == 1082:
        return pa.date32()
    if type_code == 1114:
        return pa.timestamp("us")
    if type_code == 1184:
        return pa.timestamp("us", tz="UTC")
    if type_code == 1083:
        return pa.time64("us")
    if type_code == 17:
        return pa.binary()
    return pa.string()


def _cell(v, t):
    import pyarrow as pa

    if v is None:
        return None
    if pa.types.is_string(t):
        if isinstance(v, (dict, list)):
            return json.dumps(v, default=str, separators=(",", ":"))
        if isinstance(v, (bytes, memoryview)):
            return bytes(v).hex()
        return str(v)
    if pa.types.is_binary(t):
        return bytes(v)
    if pa.types.is_decimal(t) and not isinstance(v, Decimal):
        return Decimal(str(v))
    if pa.types.is_timestamp(t) and isinstance(v, datetime):
        if t.tz and v.tzinfo is None:
            return v.replace(tzinfo=timezone.utc)
        if not t.tz and v.tzinfo is not None:
            return v.replace(tzinfo=None)
    return v


def schema_for(columns: list[dict]):
    """columns: [{"name", "type_code", "precision", "scale"}] -> Arrow schema with Strata's columns."""
    import pyarrow as pa

    fields = [pa.field(c["name"], arrow_type(c["type_code"], c.get("precision"), c.get("scale"))) for c in columns]
    fields += [pa.field("_strata_synced_at", pa.timestamp("us", tz="UTC")), pa.field("_strata_run_id", pa.string())]
    return pa.schema(fields)


def to_table(schema, rows: list[tuple], synced_at: datetime, run_id: str):
    import pyarrow as pa

    n = len(schema) - len(META_COLUMNS)
    cols = []
    for i in range(n):
        t = schema.field(i).type
        cols.append(pa.array([_cell(r[i], t) for r in rows], type=t))
    cols.append(pa.array([synced_at] * len(rows), type=schema.field(n).type))
    cols.append(pa.array([run_id] * len(rows), type=pa.string()))
    return pa.Table.from_arrays(cols, schema=schema)


def parquet_bytes(table) -> bytes:
    import pyarrow.parquet as pq

    buf = io.BytesIO()
    pq.write_table(table, buf, compression="zstd")
    return buf.getvalue()


def table_dir(schema: str, name: str) -> str:
    return f"{schema}.{name}"


def part_name(schema: str, name: str, run_id: str, part: int) -> str:
    return f"{table_dir(schema, name)}/run={run_id}/part-{part:05d}.parquet"


def iceberg_part(schema: str, name: str, run_id: str, part: int) -> str:
    return f"{schema}/{name}/data/strata-{run_id}-{part:05d}.parquet"


# ---- storage: S3 or a directory ------------------------------------------------------------------------------

class Store:
    """Object storage under one prefix: put / get / exists, and a URI for pyiceberg."""

    def put(self, key: str, data: bytes, content_type: str = "application/octet-stream") -> None: ...
    def get(self, key: str) -> bytes | None: ...
    def uri(self, key: str = "") -> str: ...
    def iceberg_props(self) -> dict: return {}


class LocalStore(Store):
    def __init__(self, root: Path):
        self.root = root

    def _path(self, key: str) -> Path:
        p = (self.root / key).resolve()
        if self.root.resolve() not in p.parents and p != self.root.resolve():
            raise errors.InvalidRequest("that path leaves the destination directory")
        return p

    def put(self, key, data, content_type="application/octet-stream"):
        p = self._path(key)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_name(p.name + ".tmp")
        tmp.write_bytes(data)
        os.replace(tmp, p)

    def get(self, key):
        p = self._path(key)
        return p.read_bytes() if p.exists() else None

    def uri(self, key=""):
        return "file://" + str(self._path(key) if key else self.root.resolve())


class S3Store(Store):
    def __init__(self, client, bucket: str, prefix: str, account_id: str, creds: dict | None = None,
                 region: str | None = None):
        self.c, self.bucket, self.prefix, self.account = client, bucket, prefix.strip("/"), account_id
        self.creds, self.region = creds or {}, region

    def _key(self, key: str) -> str:
        return f"{self.prefix}/{key}" if self.prefix else key

    def put(self, key, data, content_type="application/octet-stream"):
        self.c.put_object(Bucket=self.bucket, Key=self._key(key), Body=data, ContentType=content_type,
                          ExpectedBucketOwner=self.account)

    def get(self, key):
        try:
            out = self.c.get_object(Bucket=self.bucket, Key=self._key(key), ExpectedBucketOwner=self.account)
        except Exception as exc:  # noqa: BLE001 - classified below
            code = getattr(exc, "response", {}).get("Error", {}).get("Code")
            if code in ("NoSuchKey", "404"):
                return None
            raise
        return out["Body"].read()

    def uri(self, key=""):
        return f"s3://{self.bucket}/{self._key(key)}" if key else f"s3://{self.bucket}/{self.prefix}"

    def iceberg_props(self):
        p = {"s3.region": self.region} if self.region else {}
        if self.creds:
            p.update({"s3.access-key-id": self.creds["AccessKeyId"], "s3.secret-access-key": self.creds["SecretAccessKey"],
                      "s3.session-token": self.creds["SessionToken"]})
        return p


def s3_error(exc) -> errors.ControlPlaneError:
    """An S3 failure as the customer may see it: AWS's error code, never a key or a credential."""
    code = str(getattr(exc, "response", {}).get("Error", {}).get("Code") or type(exc).__name__)[:60]
    if code in ("AccessDenied", "403", "AllAccessDisabled", "InvalidAccessKeyId", "ExpiredToken"):
        return errors.PermanentStepError(f"S3 refused the write ({code})", "destination",
                                         next_step="Give the project's AWS role s3:PutObject and s3:GetObject on the "
                                                   "bucket and prefix, then retry.")
    if code in ("NoSuchBucket", "404"):
        return errors.PermanentStepError(f"the bucket isn't there ({code})", "destination",
                                         next_step="Check the bucket name, or link the bucket again.")
    return errors.Unavailable(f"S3 failed ({code})", retry_after=10)


# ---- publishing a run ---------------------------------------------------------------------------------------

def publish_parquet(store: Store, schema: str, name: str, run_id: str, files: list[str], rows: int, mode: str,
                    at: str) -> None:
    key = f"{table_dir(schema, name)}/_strata_manifest.json"
    raw = store.get(key)
    try:
        man = json.loads(raw) if raw else {}
    except ValueError:
        man = {}
    runs = [r for r in man.get("runs", []) if r.get("run_id") != run_id]
    entry = {"run_id": run_id, "files": files, "rows": rows, "at": at}
    runs = [entry] if mode == "full" else (runs + [entry])[-MANIFEST_RUNS:]
    man = {"table": f"{schema}.{name}", "format": "parquet", "mode": mode, "runs": runs,
           "columns_added_by_strata": list(META_COLUMNS)}
    store.put(key, json.dumps(man, indent=1).encode(), "application/json")


class IcebergCatalog:
    """The destination's SqlCatalog: its SQLite file lives with the tables (_strata/catalog.db) and
    is copied here for the commit, then back. One run of a pipeline at a time (the lease), and one
    pipeline per prefix, so nothing else writes it meanwhile."""

    KEY = "_strata/catalog.db"

    def __init__(self, store: Store):
        self.store = store
        self.tmp = tempfile.mkdtemp(prefix="strata-iceberg-")
        self.path = Path(self.tmp) / "catalog.db"
        raw = store.get(self.KEY)
        if raw:
            self.path.write_bytes(raw)
        from pyiceberg.catalog.sql import SqlCatalog

        self.cat = SqlCatalog("strata", uri=f"sqlite:///{self.path}", warehouse=store.uri(), **store.iceberg_props())

    def save(self) -> None:
        self.store.put(self.KEY, self.path.read_bytes())

    def close(self) -> None:
        try:
            self.cat.engine.dispose()
        except Exception:  # noqa: BLE001
            pass
        shutil.rmtree(self.tmp, ignore_errors=True)


def publish_iceberg(cat: IcebergCatalog, store: Store, schema: str, name: str, run_id: str, files: list[str],
                    mode: str, arrow_schema) -> dict:
    """Add the run's files to <schema>.<name> in one snapshot (replacing every row first for a full
    refresh). Idempotent: a snapshot that already records `run_id` means it was done."""
    import warnings

    from pyiceberg.expressions import AlwaysTrue

    warnings.filterwarnings("ignore", message="Delete operation did not match any records")
    c = cat.cat
    if (schema,) not in c.list_namespaces():
        c.create_namespace(schema)
    ident = (schema, name)
    if c.table_exists(ident):
        tbl = c.load_table(ident)
    else:
        tbl = c.create_table(ident, schema=arrow_schema, location=store.uri(f"{schema}/{name}"))
    for snap in tbl.snapshots():
        if (snap.summary.additional_properties if snap.summary else {}).get("strata.run-id") == run_id:
            return {"metadata_location": tbl.metadata_location, "already": True}
    props = {"strata.run-id": run_id}
    paths = [store.uri(f) for f in files]
    with tbl.transaction() as tx:
        if mode == "full":
            tx.delete(AlwaysTrue(), snapshot_properties=props)
        if paths:
            tx.add_files(paths, snapshot_properties=props)
    tbl = c.load_table(ident)
    return {"metadata_location": tbl.metadata_location, "already": False}
