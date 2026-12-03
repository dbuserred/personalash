"""Pipelines: send a project's tables to an external destination, for analytics.

A pipeline names tables of the project's main database (each needs a primary key), a mode and a
schedule, and a destination:

  * `s3`        Parquet files or Iceberg tables in the customer's own bucket, written through the
                project's AWS role (strata/aws). The bucket must be linked to the project (Settings,
                Integrations, AWS), so it is in the account the role was verified for; every write
                names that account as ExpectedBucketOwner (destinations.py).
  * `fivetran`  the project's Fivetran connection (strata/fivetran): Fivetran reads the tables
                through the Postgres endpoint on its own schedule; a run here is "Sync now".
  * `local`     a directory on the server (CP_PIPELINES_LOCAL_DIR): development, kind and tests.
  Webhooks and Kafka are not destinations (yet).

Modes. `full`: every row, every run (the destination's copy is replaced). `incremental`: rows whose
cursor column (an updated_at timestamp, or an increasing id) is past what the last successful run
committed, read in (cursor, primary key) order, so rows sharing a cursor value aren't skipped. It
sees inserts and updates that move the cursor forward; deletes are not seen (run a full refresh
for those), nor rows written later with an older cursor value (a transaction that commits long
after it set updated_at).

Change data capture by logical replication is not offered: on the shared engine a role with the
REPLICATION attribute could stream every tenant's WAL (and take a physical base backup of the whole
cluster), and a replication slot nobody reads keeps WAL until the engine's disk fills. Both are
cross-tenant risks no per-pipeline limit removes; see docs/strata.md, "Pipelines".

Runs. Each run is an operation (`strata.pipeline.run`) the controller executes: prepare, copy,
commit. The pipeline's lease (a conditional UPDATE naming the run) keeps it to one run at a time.
Copy reads CHUNK_ROWS rows at a time as the project's read-only role in READ ONLY transactions,
writes each chunk as a Parquet part, saves its position, and yields back to the engine every
STEP_BUDGET_S, so a long copy survives a controller restart and resumes from its last part. Commit
publishes the parts (destinations.py) and moves the cursors. Progress (rows, bytes, tables done)
is on the run; a failed run keeps a redacted error and can be retried from the step that failed.

Scale to zero. A scheduled run never wakes a sleeping database (like dashboards): the pipeline is
marked paused and looked at again later. "Run now" wakes it, as a request to its API would. While a
run copies, the database counts as active.

Plans: Free one pipeline, at most daily; Pro (and committed) up to 20, as often as every 15 minutes.
"""
from __future__ import annotations

import logging
import re
import time
from datetime import timedelta

from sqlalchemy import or_, select, update

from ... import clock, errors
from ...authz import SYSTEM
from ...models import Project, Resource, StrataPipeline, StrataPipelineRun
from ...operations import Step, W, Wait, workflow
from . import destinations as D

log = logging.getLogger("control_plane.strata.pipelines")

TYPE = "strata.pipeline.run"
SERVICE = "strata-pipeline"
SCHEDULES = {"off": 0, "15m": 900, "hourly": 3600, "daily": 86400}
PLAN_LIMITS = {"free": {"pipelines": 1, "min_interval_s": 86400},
               "payg": {"pipelines": 20, "min_interval_s": 900},
               "committed": {"pipelines": 20, "min_interval_s": 900}}
MODES = ("full", "incremental")
KINDS = ("s3", "fivetran", "local")
MAX_TABLES = 50
CHUNK_ROWS = 5000
STEP_BUDGET_S = 12.0          # a copy step yields back to the engine after this long
LEASE_S = 2 * 3600            # a run's hold on its pipeline; renewed while it copies
PAUSED_RECHECK_S = 300
PER_PASS = 10                 # scheduled runs one controller pass starts at most
PLATFORM_SCHEMAS = ("auth", "storage", "strata", "information_schema")
CURSOR_TYPES = {"timestamp without time zone", "timestamp with time zone", "date", "integer", "bigint",
                "smallint", "numeric"}
IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}\Z")
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,99}\Z")

REGIONS = {  # where the primary database is, for the canvas (label, ISO country code)
    "us-east-1": ("US East (N. Virginia)", "US"), "us-east-2": ("US East (Ohio)", "US"),
    "us-west-1": ("US West (N. California)", "US"), "us-west-2": ("US West (Oregon)", "US"),
    "ca-central-1": ("Canada (Central)", "CA"), "eu-west-1": ("Europe (Ireland)", "IE"),
    "eu-west-2": ("Europe (London)", "GB"), "eu-west-3": ("Europe (Paris)", "FR"),
    "eu-central-1": ("Europe (Frankfurt)", "DE"), "eu-north-1": ("Europe (Stockholm)", "SE"),
    "ap-south-1": ("Asia Pacific (Mumbai)", "IN"), "ap-southeast-1": ("Asia Pacific (Singapore)", "SG"),
    "ap-southeast-2": ("Asia Pacific (Sydney)", "AU"), "ap-northeast-1": ("Asia Pacific (Tokyo)", "JP"),
    "ap-northeast-2": ("Asia Pacific (Seoul)", "KR"), "sa-east-1": ("South America (São Paulo)", "BR"),
}


def region_view(region: str) -> dict:
    label, cc = REGIONS.get(region, (region, None))
    return {"id": region, "label": label, "country": cc}


def limits(db, proj) -> dict:
    from ...metering import project_plan

    name = project_plan(db, proj).name
    return {"plan": name, **PLAN_LIMITS.get(name, PLAN_LIMITS["free"])}


def table_key(t: dict) -> str:
    return f"{t['schema']}.{t['name']}"


# ---- validation ------------------------------------------------------------------------------------------

def check_name(name: str) -> str:
    name = (name or "").strip()
    if not NAME.match(name):
        raise errors.InvalidRequest("a pipeline's name is 1-100 letters, digits, spaces, dots, dashes or underscores")
    return name


def check_schedule(db, proj, schedule: str, kind: str) -> str:
    if schedule not in SCHEDULES:
        raise errors.InvalidRequest(f"schedule is one of {', '.join(SCHEDULES)}")
    lim = limits(db, proj)
    every = SCHEDULES[schedule]
    if every and every < lim["min_interval_s"]:
        raise errors.QuotaExceeded(f"the {lim['plan']} plan runs pipelines at most every "
                                   f"{_every(lim['min_interval_s'])}", next_step="Choose a longer schedule, or upgrade.")
    return schedule


def _every(s: int) -> str:
    return {86400: "day", 3600: "hour", 900: "15 minutes"}.get(s, f"{s} s")


def describe_tables(conn, wanted: list[tuple[str, str]] | None = None) -> list[dict]:
    """The project's tables a pipeline may send: user schemas only, each with its primary key and
    the columns that could be a cursor."""
    rows = conn.execute("""
        SELECT n.nspname, c.relname,
               coalesce((SELECT array_agg(a.attname::text ORDER BY array_position(i.indkey::int2[], a.attnum))
                           FROM pg_catalog.pg_index i
                           JOIN pg_catalog.pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
                          WHERE i.indrelid = c.oid AND i.indisprimary), '{}'),
               coalesce((SELECT array_agg(a.attname::text ORDER BY a.attnum)
                           FROM pg_catalog.pg_attribute a
                          WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
                            AND pg_catalog.format_type(a.atttypid, NULL) = ANY(%s)), '{}'),
               c.reltuples::bigint
          FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         WHERE c.relkind IN ('r', 'p') AND n.nspname NOT LIKE 'pg\\_%%' AND n.nspname NOT LIKE '\\_cp\\_%%'
           AND n.nspname <> ALL(%s)
         ORDER BY 1, 2""", (sorted(CURSOR_TYPES), list(PLATFORM_SCHEMAS))).fetchall()
    out = [{"schema": s, "name": t, "key": list(pk or []), "cursor_candidates": list(cc or []),
            "estimated_rows": max(int(n or 0), 0)} for s, t, pk, cc, n in rows]
    if wanted is not None:
        want = set(wanted)
        out = [t for t in out if (t["schema"], t["name"]) in want]
    return out


def check_tables(found: list[dict], asked: list[dict], mode: str) -> list[dict]:
    if not asked:
        raise errors.InvalidRequest("choose at least one table")
    if len(asked) > MAX_TABLES:
        raise errors.InvalidRequest(f"at most {MAX_TABLES} tables per pipeline")
    by = {(t["schema"], t["name"]): t for t in found}
    out, seen = [], set()
    for a in asked:
        schema, name = str(a.get("schema") or "public"), str(a.get("name") or "")
        if not IDENT.match(schema) or not IDENT.match(name):
            raise errors.InvalidRequest("table names are plain identifiers (letters, digits, underscores)")
        if schema in PLATFORM_SCHEMAS or schema.startswith(("pg_", "_cp_")):
            raise errors.InvalidRequest(f"{schema}.{name} is the platform's, not a table a pipeline sends")
        t = by.get((schema, name))
        if t is None:
            raise errors.NotFound(f"there's no table {schema}.{name} in the project's main database")
        if not t["key"]:
            raise errors.InvalidRequest(f"{schema}.{name} has no primary key: a pipeline reads tables in key order",
                                        next_step="Add a primary key to the table, then choose it again.")
        cursor = a.get("cursor") or None
        if mode == "incremental":
            if not cursor:
                raise errors.InvalidRequest(f"choose the cursor column of {schema}.{name} (an updated_at timestamp "
                                            "or an increasing id)")
            if cursor not in t["cursor_candidates"]:
                raise errors.InvalidRequest(f"{cursor!r} can't be the cursor of {schema}.{name}: it must be a "
                                            "timestamp, date or integer column")
        if (schema, name) in seen:
            continue
        seen.add((schema, name))
        out.append({"schema": schema, "name": name, "key": t["key"], "cursor": cursor if mode == "incremental" else None})
    return out


def check_destination(db, platform, proj, kind: str, dest: dict, pipeline_id: str | None) -> dict:
    settings = platform.settings
    if kind not in KINDS:
        raise errors.InvalidRequest("destination is s3, fivetran or local (webhooks and Kafka aren't offered)")
    fmt = (dest or {}).get("format") or "parquet"
    if kind != "fivetran" and fmt not in D.FORMATS:
        raise errors.InvalidRequest("format is parquet or iceberg")
    if kind == "local":
        if not settings.pipelines_local_dir:
            raise errors.InvalidRequest("this server doesn't write pipelines to a local directory")
        sub = (dest or {}).get("path") or "default"
        if not re.match(r"^[A-Za-z0-9_-]{1,64}$", sub):
            raise errors.InvalidRequest("path is a folder name: letters, digits, dashes, underscores")
        out = {"path": sub, "format": fmt}
    elif kind == "s3":
        from ...models import StrataAwsResource
        from ..aws.core import owned as aws_owned

        conn = aws_owned(db, proj.id, proj.tenant_id)
        if conn is None or conn.status != "verified" or conn.verified_role_arn != conn.role_arn:
            raise errors.Conflict("connect the project's AWS account first",
                                  next_step="An owner connects it in Settings, Integrations, AWS.")
        bucket = str((dest or {}).get("bucket") or "").strip()
        if not D.BUCKET.match(bucket):
            raise errors.InvalidRequest("that isn't an S3 bucket name")
        linked = db.scalars(select(StrataAwsResource).where(StrataAwsResource.project_id == proj.id,
                                                            StrataAwsResource.kind == "s3",
                                                            StrataAwsResource.name == bucket)).first()
        if linked is None:
            raise errors.Conflict(f"link the bucket {bucket} to the project first",
                                  next_step="Settings, Integrations, AWS, Linked resources: add the bucket's ARN "
                                            "(it is checked through the project's role).")
        prefix = str((dest or {}).get("prefix") or f"strata/{proj.id}/{pipeline_id or 'pipeline'}").strip("/")
        if not D.PREFIX.match(prefix) or ".." in prefix.split("/") or "//" in prefix:
            raise errors.InvalidRequest("the prefix is a path of letters, digits and !_.*'()/- (no '..')")
        # The organization's own pipelines only: whether another tenant writes somewhere is not
        # this one's to learn (and their buckets are in their AWS accounts, not this one's).
        others = db.scalars(select(StrataPipeline).where(StrataPipeline.destination_kind == "s3",
                                                         StrataPipeline.tenant_id == proj.tenant_id,
                                                         StrataPipeline.id != (pipeline_id or ""))).all()
        for p in others:
            d = p.destination or {}
            if d.get("bucket") == bucket:
                a, b = d.get("prefix", "") + "/", prefix + "/"
                if a.startswith(b) or b.startswith(a):
                    raise errors.Conflict("another pipeline already writes under that prefix",
                                          next_step="Give each pipeline its own prefix.")
        out = {"bucket": bucket, "prefix": prefix, "format": fmt,
               "region": linked.region or conn.default_region, "account_id": conn.account_id}
    else:
        conn_id = str((dest or {}).get("connection_id") or "")
        if not re.match(r"^[A-Za-z0-9_]{1,64}$", conn_id):
            raise errors.InvalidRequest("a Fivetran pipeline is made by Fivetran's 'Replicate to your warehouse'")
        out = {"connection_id": conn_id, "group_id": (dest or {}).get("group_id")}
    return out


# ---- views ------------------------------------------------------------------------------------------------

def _iso(v):
    return v.isoformat() if v else None


def run_view(r: StrataPipelineRun) -> dict:
    return {"id": r.id, "pipeline_id": r.pipeline_id, "operation_id": r.operation_id, "trigger": r.trigger,
            "status": r.status, "rows": int(r.rows or 0), "bytes": int(r.bytes or 0), "error": r.error,
            "tables_done": sum(1 for t in (r.progress or {}).get("tables", {}).values() if t.get("done")),
            "tables": len((r.progress or {}).get("tables", {})),
            "note": (r.progress or {}).get("note"),
            "started_at": _iso(r.started_at), "finished_at": _iso(r.finished_at), "created_at": _iso(r.created_at)}


def pipeline_view(p: StrataPipeline, last: StrataPipelineRun | None = None) -> dict:
    now = clock.now()
    dest = {k: v for k, v in (p.destination or {}).items() if k != "account_id"}
    return {"id": p.id, "name": p.name, "destination_kind": p.destination_kind, "destination": dest,
            "tables": p.tables, "mode": p.mode, "schedule": p.schedule, "state": p.state,
            "running": bool(p.lease_until and p.lease_until > now and p.lease_owner),
            "next_run_at": _iso(p.next_run_at), "last_status": p.last_status, "last_run_at": _iso(p.last_run_at),
            "last_note": p.last_note, "last_run": run_view(last) if last else None,
            "created_at": _iso(p.created_at)}


def next_run(p: StrataPipeline, base=None):
    every = SCHEDULES.get(p.schedule, 0)
    if not every or p.state != "active" or p.destination_kind == "fivetran":
        return None
    return (base or clock.now()) + timedelta(seconds=every)


# ---- starting a run ---------------------------------------------------------------------------------------

def claim(db, pipeline_id: str, run_id: str) -> bool:
    """The pipeline's lease for `run_id`, if no other run holds it. One conditional UPDATE: of two
    racing starts exactly one changes the row."""
    now = clock.now()
    r = db.execute(update(StrataPipeline).where(
        StrataPipeline.id == pipeline_id,
        or_(StrataPipeline.lease_until.is_(None), StrataPipeline.lease_until < now, StrataPipeline.lease_owner == run_id))
        .values(lease_owner=run_id, lease_until=now + timedelta(seconds=LEASE_S))
        .execution_options(synchronize_session=False))
    return r.rowcount == 1


def release(db, p: StrataPipeline, run_id: str) -> None:
    if p.lease_owner == run_id:
        p.lease_owner, p.lease_until = None, None


def start_run(db, platform, p: StrataPipeline, trigger: str, ctx=None):
    """Queue a run (a `strata.pipeline.run` operation). Conflict while another run holds the pipeline."""
    from ...db import new_id
    from ...operations import submit

    proj = db.get(Project, p.project_id)
    run_id = new_id("prn")
    if not claim(db, p.id, run_id):
        raise errors.Conflict("this pipeline is already running", next_step="Wait for the run to finish.")
    run = StrataPipelineRun(id=run_id, tenant_id=p.tenant_id, project_id=p.project_id, pipeline_id=p.id,
                            trigger=trigger, status="queued", progress={})
    db.add(run)
    db.flush()
    op = submit(db, ctx or SYSTEM, type=TYPE, tenant_id=p.tenant_id, scope_id=p.project_id,
                request={"run_id": run.id, "pipeline_id": p.id, "trigger": trigger},
                ttl_hours=platform.settings.idempotency_ttl_hours, workspace_id=proj.workspace_id,
                project_id=proj.id, idempotency_key=f"pipeline-run:{run.id}", trigger="api" if trigger == "manual" else "schedule")
    run.operation_id = op.id
    p.last_run_id = run.id
    return run, op


def _sleeping(db, proj) -> bool:
    from ..dashboards import _sleeping as sleeping

    return sleeping(db, proj)


def scheduled_pass(platform, mine=None) -> int:
    """Start the runs that are due (bounded); a pipeline whose database sleeps is paused, not woken.
    Never raises."""
    started = 0
    try:
        with platform.sessions() as db:
            now = clock.now()
            due = db.scalars(select(StrataPipeline).where(
                StrataPipeline.state == "active", StrataPipeline.next_run_at.is_not(None),
                StrataPipeline.next_run_at <= now,
                or_(StrataPipeline.lease_until.is_(None), StrataPipeline.lease_until < now))
                .order_by(StrataPipeline.next_run_at).limit(PER_PASS * 3)).all()
            ids = [p.id for p in due if mine is None or mine(db, p.tenant_id)]
    except Exception:  # noqa: BLE001
        log.exception("listing due pipelines failed")
        return 0
    for pid in ids:
        if started >= PER_PASS:
            break
        try:
            with platform.sessions() as db:
                p = db.get(StrataPipeline, pid)
                proj = db.get(Project, p.project_id) if p else None
                if p is None or proj is None or proj.deleted_at is not None:
                    continue
                if p.destination_kind == "fivetran" or SCHEDULES.get(p.schedule, 0) == 0:
                    p.next_run_at = None
                    db.commit()
                    continue
                if _sleeping(db, proj):
                    from ..inactivity import paused_note

                    was = p.last_status == "paused"
                    p.last_status, p.last_note = "paused", (paused_note(db, proj) or
                                                            "Paused while the database sleeps: runs resume when it wakes.")
                    p.next_run_at = clock.now() + timedelta(seconds=min(SCHEDULES[p.schedule], PAUSED_RECHECK_S))
                    if not was:
                        _log(db, p, "Pipeline “%s”: scheduled run paused while the database sleeps" % p.name[:80], "info")
                    db.commit()
                    continue
                try:
                    start_run(db, platform, p, "schedule")
                except errors.Conflict:
                    db.rollback()
                    continue
                p = db.get(StrataPipeline, pid)
                p.next_run_at = next_run(p)
                db.commit()
                started += 1
        except Exception:  # noqa: BLE001 - one pipeline never stops the others
            log.exception("starting scheduled pipeline %s failed", pid)
    return started


def _log(db, p: StrataPipeline, message: str, level: str = "info", **attrs) -> None:
    from ...models import LogEntry
    from ...observability import _redact_obj, redact

    proj = db.get(Project, p.project_id)
    if proj is None:
        return
    db.add(LogEntry(tenant_id=p.tenant_id, project_id=p.project_id, region=proj.region, service=SERVICE,
                    level=level, message=redact(message)[:1000],
                    attrs=_redact_obj({"source": "pipeline", "pipeline_id": p.id, **{k: v for k, v in attrs.items()
                                                                                     if v is not None}})))


def redacted(exc) -> str:
    from ...observability import public_error, redact
    from ..obs import log_error

    return redact(log_error(public_error(exc)))[:500]


# ---- the run's workflow -----------------------------------------------------------------------------------

def _run_of(w: W) -> tuple[StrataPipelineRun, StrataPipeline, Project]:
    run = w.db.get(StrataPipelineRun, w.op.request.get("run_id"))
    p = w.db.get(StrataPipeline, w.op.request.get("pipeline_id"))
    if run is None or p is None:
        raise errors.PermanentStepError("the pipeline was deleted", "not_found")
    proj = w.db.get(Project, p.project_id)
    if proj is None or proj.deleted_at is not None:
        raise errors.PermanentStepError("the project was deleted", "not_found")
    if p.lease_owner != run.id:
        if not claim(w.db, p.id, run.id):
            raise errors.PermanentStepError("another run of this pipeline started meanwhile", "conflict")
        w.db.refresh(p)
    return run, p, proj


def _main_ep(db, proj) -> Resource | None:
    from ...mainbranch import main_endpoint

    return main_endpoint(db, proj.id)


def _finish(w: W, run, p, status: str, note: str | None, error: str | None = None) -> None:
    now = clock.now()
    run.status, run.finished_at = status, now
    if error:
        run.error = error[:500]
    if note:
        run.progress = {**(run.progress or {}), "note": note[:300]}
    p.last_status, p.last_run_at, p.last_note = status, now, (error or note or None)
    if p.last_note:
        p.last_note = p.last_note[:300]
    release(w.db, p, run.id)
    if p.next_run_at is None:
        p.next_run_at = next_run(p)


def _prepare(w: W):
    run, p, proj = _run_of(w)
    if run.status in ("succeeded", "skipped"):
        return {"status": run.status}
    from ..dataplane import live_project

    live_project(w.db, proj.id)
    if run.status == "queued":
        run.status, run.started_at = "running", clock.now()
    if p.destination_kind == "fivetran":
        run.progress = {"tables": {table_key(t): {"done": False} for t in p.tables}, "fivetran": {}}
        return {"run_id": run.id}
    ep = _main_ep(w.db, proj)
    if ep is None:
        raise errors.PermanentStepError("the project has no main database", "not_found")
    if _sleeping(w.db, proj):
        if run.trigger != "manual":  # a schedule never wakes the database
            _finish(w, run, p, "skipped", "The database was asleep: scheduled runs don't wake it.")
            _log(w.db, p, f"Pipeline “{p.name[:80]}”: skipped, the database was asleep", "info", run_id=run.id)
            return {"status": "skipped"}
        from ..github.sync import _awake

        out = _awake(w, ep)
        if out is not None:
            return out
    if not (run.progress or {}).get("tables"):
        run.progress = {"tables": {table_key(t): {"done": False, "part": 0, "after": None, "files": [], "rows": 0,
                                                  "bytes": 0, "last": None, "columns": None} for t in p.tables},
                        "synced_at": clock.now().isoformat()}
    _destination_store(w, p)  # the destination answers (credentials, bucket owner) before copying
    return {"run_id": run.id}


def _destination_store(w: W, p: StrataPipeline):
    from pathlib import Path

    if p.destination_kind == "local":
        root = Path(w.p.settings.pipelines_local_dir) / p.project_id / p.destination["path"]
        root.mkdir(parents=True, exist_ok=True)
        return D.LocalStore(root)
    if p.destination_kind == "s3":
        from ..aws import core as aws

        conn = aws.owned(w.db, p.project_id)
        if conn is None or conn.status != "verified" or conn.verified_role_arn != conn.role_arn:
            raise errors.PermanentStepError("the project's AWS connection isn't verified", "destination",
                                            next_step="An owner verifies it in Settings, Integrations, AWS.")
        if conn.account_id != p.destination.get("account_id"):
            raise errors.PermanentStepError("the project's AWS connection now points at another account", "destination",
                                            next_step="Edit the pipeline's destination to a bucket in the new account.")
        try:
            creds = aws.assume(w.p.settings, conn, account_id=f"pipeline-{p.id}", principal_id=f"pipeline:{p.id}")
        except errors.Forbidden as exc:
            raise errors.PermanentStepError(exc.message, "destination", next_step=exc.next_step) from None
        region = p.destination.get("region") or conn.default_region
        client = aws.tenant_client(creds, "s3", region)
        return D.S3Store(client, p.destination["bucket"], p.destination["prefix"], conn.account_id, creds, region)
    raise errors.PermanentStepError("not a copying destination", "unsupported")


def _reach(w: W, proj):
    from .. import dataplane

    mercury = w.p.registry.get("mercury")
    if not getattr(mercury, "real", False):
        raise errors.PermanentStepError("this server's Postgres engine is simulated", "unsupported")
    ep = dataplane._main_endpoint(w.db, proj)
    return dataplane.reach(w.p, mercury.backend, w.db, proj, ep, None, _CACHE, _READY), ep


_CACHE: dict = {}
_READY: set = set()


def _chunk(pdb, t: dict, after: list | None, lower: dict | None, cols_known: bool):
    """One chunk of `t` in (cursor, key) order after `after`, and its column descriptions."""
    from psycopg import sql

    from ..tools import _run_read

    key = list(t["key"])
    order = ([t["cursor"]] if t.get("cursor") else []) + [k for k in key if k != t.get("cursor")]
    rel = sql.SQL("{}.{}").format(sql.Identifier(t["schema"]), sql.Identifier(t["name"]))
    cols = sql.SQL(", ").join(sql.Identifier(c) for c in order)
    where, params = [], []
    if t.get("cursor") and t["cursor"] not in key:
        where.append(sql.SQL("{} IS NOT NULL").format(sql.Identifier(t["cursor"])))
    pos = after if after is not None else ((lower or {}).get("position"))
    if pos is not None:
        where.append(sql.SQL("({}) > ({})").format(cols, sql.SQL(", ").join(sql.Placeholder() * len(order))))
        params += list(pos)
    q = sql.SQL("SELECT * FROM {}{} ORDER BY {} LIMIT {}").format(
        rel, sql.SQL(" WHERE ") + sql.SQL(" AND ").join(where) if where else sql.SQL(""), cols, sql.Literal(CHUNK_ROWS))

    def go(conn):
        # nosemgrep: sqlalchemy-execute-raw-query -- psycopg sql.SQL composed from sql.Identifier, sql.Placeholder and sql.Literal
        cur = conn.execute(q, params)
        desc = [{"name": d.name, "type_code": d.type_code, "precision": d.precision, "scale": d.scale}
                for d in cur.description]
        rows = cur.fetchall()
        return desc, rows

    desc, rows = _run_read(pdb, go)
    idx = [next(i for i, d in enumerate(desc) if d["name"] == c) for c in order]
    last = [_jsonable(rows[-1][i]) for i in idx] if rows else None
    return desc, rows, last


def _jsonable(v):
    from datetime import date, datetime
    from decimal import Decimal

    if isinstance(v, (datetime, date)):
        return v.isoformat()
    if isinstance(v, Decimal):
        return str(v)
    return v


def _copy(w: W):
    run, p, proj = _run_of(w)
    if run.status in ("succeeded", "skipped"):
        return None
    if p.destination_kind == "fivetran":
        return _fivetran_sync(w, run, p, proj)
    started = time.monotonic()
    pdb, ep = _reach(w, proj)
    store = _destination_store(w, p)
    prog = dict(run.progress or {})
    tables = {k: dict(v) for k, v in prog.get("tables", {}).items()}
    synced_at = clock.now()
    from datetime import datetime

    try:
        synced_at = datetime.fromisoformat(prog.get("synced_at"))
    except (TypeError, ValueError):
        pass
    fmt = p.destination.get("format", "parquet")
    for t in p.tables:
        k = table_key(t)
        st = tables.get(k)
        if st is None or st.get("done"):
            continue
        lower = (p.cursors or {}).get(k) if p.mode == "incremental" else None
        while time.monotonic() - started < STEP_BUDGET_S:
            desc, rows, last = _chunk(pdb, t, st.get("after"), lower, bool(st.get("columns")))
            if st.get("columns") is None:
                st["columns"] = desc
            if not rows:
                st["done"] = True
                break
            schema = D.schema_for(st["columns"])
            data = D.parquet_bytes(D.to_table(schema, rows, synced_at, run.id))
            name = (D.iceberg_part if fmt == "iceberg" else D.part_name)(t["schema"], t["name"], run.id, st["part"])
            try:
                store.put(name, data)
            except errors.ControlPlaneError:
                raise
            except Exception as exc:  # noqa: BLE001 - an S3 failure, classified
                raise D.s3_error(exc) from None
            st["files"] = st["files"] + [name]
            st["part"] += 1
            st["after"] = last
            st["rows"] += len(rows)
            st["bytes"] += len(data)
            run.rows = int(run.rows or 0) + len(rows)
            run.bytes = int(run.bytes or 0) + len(data)
            if len(rows) < CHUNK_ROWS:
                st["done"] = True
                break
        tables[k] = st
        if not st.get("done"):
            break
    run.progress = {**prog, "tables": tables}
    ep.last_activity_at = clock.now()  # a copying run keeps the database awake
    p.lease_until = clock.now() + timedelta(seconds=LEASE_S)
    if all(v.get("done") for v in tables.values()):
        return {"rows": int(run.rows or 0), "bytes": int(run.bytes or 0)}
    return Wait(0, f"copied {int(run.rows or 0)} rows so far")


def _commit(w: W):
    run, p, proj = _run_of(w)
    if run.status in ("succeeded", "skipped"):
        return None
    if p.destination_kind == "fivetran":
        f = (run.progress or {}).get("fivetran", {})
        _finish(w, run, p, "succeeded", f"Fivetran synced ({f.get('sync_state') or 'done'})")
        _log(w.db, p, f"Pipeline “{p.name[:80]}”: Fivetran sync finished", run_id=run.id)
        return {"status": "succeeded"}
    store = _destination_store(w, p)
    prog = run.progress or {}
    fmt = p.destination.get("format", "parquet")
    published = {}
    cat = D.IcebergCatalog(store) if fmt == "iceberg" else None
    try:
        for t in p.tables:
            k = table_key(t)
            st = prog["tables"][k]
            if fmt == "iceberg":
                if not st.get("columns"):
                    continue
                schema = D.schema_for(st["columns"])
                published[k] = D.publish_iceberg(cat, store, t["schema"], t["name"], run.id, st["files"], p.mode, schema)
            else:
                D.publish_parquet(store, t["schema"], t["name"], run.id, st["files"], st["rows"], p.mode,
                                  prog.get("synced_at") or clock.now().isoformat())
        if cat is not None:
            cat.save()
    except errors.ControlPlaneError:
        raise
    except Exception as exc:  # noqa: BLE001 - classified
        if getattr(exc, "response", None) is not None:
            raise D.s3_error(exc) from None
        raise
    finally:
        if cat is not None:
            cat.close()
    if p.mode == "incremental":
        cursors = dict(p.cursors or {})
        for t in p.tables:
            k = table_key(t)
            st = prog["tables"][k]
            if st.get("after") is None:
                continue
            # Never move a cursor backwards: a position saved by a run that started after this one
            # is already past everything this run read.
            prev = cursors.get(k) or {}
            prev_run = w.db.get(StrataPipelineRun, prev["run_id"]) \
                if prev.get("run_id") and prev.get("run_id") != run.id else None
            if prev_run is not None and prev_run.created_at > run.created_at:
                continue
            cursors[k] = {"position": st["after"], "run_id": run.id}
        p.cursors = cursors
    run.progress = {**prog, "published": {k: v.get("metadata_location") for k, v in published.items()}}
    _finish(w, run, p, "succeeded", None)
    p.last_note = f"{int(run.rows or 0)} rows, {len(p.tables)} table{'s' if len(p.tables) != 1 else ''}"
    _log(w.db, p, f"Pipeline “{p.name[:80]}”: sent {int(run.rows or 0)} rows ({int(run.bytes or 0)} bytes)",
         run_id=run.id, rows=int(run.rows or 0), bytes=int(run.bytes or 0), trigger=run.trigger)
    return {"status": "succeeded", "rows": int(run.rows or 0)}


def _fivetran_sync(w: W, run, p, proj):
    from ..fivetran import core as F

    return F.pipeline_sync_step(w, run, p, proj)


def _on_fail(w: W, exc: Exception) -> None:
    run = w.db.get(StrataPipelineRun, w.op.request.get("run_id"))
    p = w.db.get(StrataPipeline, w.op.request.get("pipeline_id"))
    if run is None or p is None:
        return
    _finish(w, run, p, "failed", None, redacted(exc))
    _log(w.db, p, f"Pipeline “{p.name[:80]}”: run failed: {run.error}", "error", run_id=run.id)


def _newer_success(db, p: StrataPipeline, run: StrataPipelineRun) -> StrataPipelineRun | None:
    """A run of `p` started after `run` that succeeded, if any."""
    last = db.get(StrataPipelineRun, p.last_run_id) if p.last_run_id and p.last_run_id != run.id else None
    if last is not None and last.status == "succeeded":
        return last
    return db.scalars(select(StrataPipelineRun).where(
        StrataPipelineRun.pipeline_id == p.id, StrataPipelineRun.id != run.id,
        StrataPipelineRun.status == "succeeded", StrataPipelineRun.created_at > run.created_at).limit(1)).first()


def _on_retry(w: W) -> None:
    run = w.db.get(StrataPipelineRun, w.op.request.get("run_id"))
    p = w.db.get(StrataPipeline, w.op.request.get("pipeline_id"))
    if run is None or p is None:
        return
    if _newer_success(w.db, p, run) is not None:
        raise errors.Conflict("a newer run of this pipeline has already delivered the data; retrying this one "
                              "would publish older rows over it", scope=run.id,
                              next_step="Nothing to retry: start a new run (Run now) if you want fresh data.")
    if not claim(w.db, p.id, run.id):
        raise errors.Conflict("another run of this pipeline is in progress", next_step="Wait for it to finish.")
    run.status, run.error, run.finished_at = "running", None, None


def _on_cancel(w: W) -> None:
    run = w.db.get(StrataPipelineRun, w.op.request.get("run_id"))
    p = w.db.get(StrataPipeline, w.op.request.get("pipeline_id"))
    if run is not None and p is not None:
        _finish(w, run, p, "failed", None, "cancelled")


workflow(TYPE,
         Step("prepare", _prepare, max_waits=600),
         Step("copy", _copy, max_waits=100_000),
         Step("commit", _commit),
         on_fail=_on_fail, on_retry=_on_retry, on_cancel=_on_cancel)


def purge(db, project_id: str) -> None:
    from sqlalchemy import delete

    for model in (StrataPipelineRun, StrataPipeline):
        db.execute(delete(model).where(model.project_id == project_id))
