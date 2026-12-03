"""The console's routes for the Postgres endpoint ("Connect") and pipelines.

  GET    /strata/v1/projects/{id}/pg-endpoint                  the endpoint and its allow-list: viewers
  POST   .../pg-endpoint:enable | :disable | :rotate           owners
  PUT    .../pg-endpoint/allow-list   {cidrs, presets}          owners
  POST   .../pg-endpoint/password:reveal                       the new password, once (audited): owners

  GET    .../pipelines                                         the canvas: primary database, endpoint,
                                                               pipelines, Fivetran: viewers
  GET    .../pipelines/tables                                  tables a pipeline can send (wakes): editors
  POST   .../pipelines                                         create: owners
  GET    .../pipelines/{pid}                                   one, with its recent runs: viewers
  PATCH  .../pipelines/{pid}                                   owners
  DELETE .../pipelines/{pid}                                   owners
  POST   .../pipelines/{pid}:run                               a run now (an operation): editors
  GET    .../pipelines/{pid}/runs                              history: viewers

Everything that changes what leaves the project (turning the endpoint on, its allow-list, a
pipeline's tables or destination) is an owner's, production-scoped (require_production_scope) and
audited; nothing secret is in an audit entry or a log.
"""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import select

from ... import clock, errors
from ...api.deps import CTX, DB
from ...models import StrataPgEndpoint, StrataPipeline, StrataPipelineRun
from . import core as P
from . import endpoint as E

router = APIRouter(prefix="/strata/v1", tags=["strata pipelines"])
BASE = "/projects/{project_id}"


def _project(db, ctx, project_id: str, level: int, action: str, *, production: bool = True):
    from ...api.projects import _project_for
    from ..dataplane import require_production_scope

    proj = _project_for(db, ctx, project_id, level, action)
    if production:
        require_production_scope(db, ctx, proj, action)
    return proj


def _limit(key: str, n: int, window_s: float, what: str) -> None:
    from ..teradata.cloud import limit

    limit("pipelines:" + key, n, window_s, what)


def _backend(platform):
    try:
        return E.engine(platform)
    except errors.ControlPlaneError:
        return None


def _endpoint_state(db, platform, proj) -> dict:
    return E.view(platform.settings, _backend(platform), db.get(StrataPgEndpoint, proj.id), proj)


def _available(platform) -> None:
    if not E.mode(platform.settings):
        raise errors.Unavailable("direct Postgres connections aren't offered on this server",
                                 next_step="An operator turns them on (CP_PG_ENDPOINT_MODE; deploy/aws/README.md).")


# ---- the endpoint ----------------------------------------------------------------------------------------

@router.get(BASE + "/pg-endpoint")
def get_endpoint(project_id: str, request: Request, db: DB, ctx: CTX):
    from ...authz import VIEWER

    proj = _project(db, ctx, project_id, VIEWER, "project.read", production=False)
    return _endpoint_state(db, request.app.state.platform, proj)


@router.post(BASE + "/pg-endpoint:enable")
def enable_endpoint(project_id: str, request: Request, db: DB, ctx: CTX):
    from ...authz import OWNER, audit
    from ...keys import require_key

    platform = request.app.state.platform
    _available(platform)
    proj = _project(db, ctx, project_id, OWNER, "project.update")
    require_key(db, proj.tenant_id)
    _limit(f"{proj.id}:enable", 20, 3600, "endpoint changes")
    row = E.enable(db, platform, proj, ctx.principal_id)
    audit(db, ctx, "pg_endpoint.enable", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
          role=row.login_role, connection_limit=row.conn_limit)
    db.commit()
    return _endpoint_state(db, platform, proj)


@router.post(BASE + "/pg-endpoint:disable")
def disable_endpoint(project_id: str, request: Request, db: DB, ctx: CTX):
    from ...authz import OWNER, audit

    platform = request.app.state.platform
    proj = _project(db, ctx, project_id, OWNER, "project.update")
    E.disable(db, platform, proj)
    audit(db, ctx, "pg_endpoint.disable", tenant_id=proj.tenant_id, project_id=proj.id, result="ok")
    db.commit()
    return _endpoint_state(db, platform, proj)


class AllowEntry(BaseModel):
    cidr: str = Field(max_length=64)
    label: str | None = Field(default=None, max_length=64)


class AllowIn(BaseModel):
    cidrs: list[AllowEntry] = Field(default_factory=list, max_length=E.MAX_CIDRS + 10)
    presets: list[str] = Field(default_factory=list, max_length=20)


@router.put(BASE + "/pg-endpoint/allow-list")
def put_allow_list(project_id: str, body: AllowIn, request: Request, db: DB, ctx: CTX):
    from ...authz import OWNER, audit

    platform = request.app.state.platform
    _available(platform)
    proj = _project(db, ctx, project_id, OWNER, "project.update")
    cidrs, presets = E.check_allow_list([c.model_dump() for c in body.cidrs], body.presets)
    row = db.get(StrataPgEndpoint, proj.id)
    if row is None:
        database, owner = E.main_database(db, proj)
        row = StrataPgEndpoint(project_id=proj.id, tenant_id=proj.tenant_id, login_role=E.role_names(owner)["direct"],
                               database=database, cidrs=[], presets=[], created_by=ctx.principal_id)
        db.add(row)
    before = sorted(c["cidr"] for c in row.cidrs or []), sorted(row.presets or [])
    row.cidrs, row.presets = cidrs, presets
    audit(db, ctx, "pg_endpoint.allow_list", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
          cidrs=[c["cidr"] for c in cidrs], presets=presets, before_cidrs=before[0], before_presets=before[1])
    db.commit()
    return _endpoint_state(db, platform, proj)


@router.post(BASE + "/pg-endpoint:rotate")
def rotate_endpoint(project_id: str, request: Request, db: DB, ctx: CTX):
    from ...authz import OWNER, audit

    platform = request.app.state.platform
    _available(platform)
    proj = _project(db, ctx, project_id, OWNER, "project.update")
    _limit(f"{proj.id}:rotate", 20, 3600, "password rotations")
    row = E.rotate(db, platform, proj)
    audit(db, ctx, "pg_endpoint.rotate", tenant_id=proj.tenant_id, project_id=proj.id, result="ok", role=row.login_role)
    db.commit()
    return _endpoint_state(db, platform, proj)


@router.post(BASE + "/pg-endpoint/password:reveal")
def reveal_password(project_id: str, request: Request, db: DB, ctx: CTX):
    from ...authz import OWNER, audit

    platform = request.app.state.platform
    proj = _project(db, ctx, project_id, OWNER, "project.update")
    _limit(f"{proj.id}:reveal", 10, 3600, "password reveals")
    try:
        password = E.reveal(db, platform, proj)
    except errors.ControlPlaneError as exc:
        audit(db, ctx, "pg_endpoint.password.reveal", tenant_id=proj.tenant_id, project_id=proj.id, result="error",
              reason=exc.message[:200])
        db.commit()
        raise
    row = db.get(StrataPgEndpoint, proj.id)
    audit(db, ctx, "pg_endpoint.password.reveal", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
          role=row.login_role)
    db.commit()
    state = _endpoint_state(db, platform, proj)
    conn = state.get("connection") or {}
    out = {"password": password, "user": row.login_role, "note": "Shown once. Strata doesn't keep it: store it in "
                                                                "your password manager now, or rotate for a new one."}
    for mode in ("transaction", "session", "read"):  # read: only where the deployment offers it
        if conn.get(mode):
            c = conn[mode]
            out[mode + "_uri"] = E.uri(row.login_role, c["host"], c["port"], row.database, conn["sslmode"], password)
    return JSONResponse(out, headers={"Cache-Control": "no-store"})


# ---- pipelines -------------------------------------------------------------------------------------------

def _last_runs(db, ids: list[str]) -> dict:
    if not ids:
        return {}
    out = {}
    for r in db.scalars(select(StrataPipelineRun).where(StrataPipelineRun.pipeline_id.in_(ids))
                        .order_by(StrataPipelineRun.created_at.desc()).limit(len(ids) * 5)):
        out.setdefault(r.pipeline_id, r)
    return out


def _pipeline(db, proj, pid: str) -> StrataPipeline:
    p = db.get(StrataPipeline, pid)
    if p is None or p.project_id != proj.id:
        raise errors.NotFound("pipeline not found")
    return p


def _destinations(db, platform, proj) -> dict:
    from ...models import StrataAwsResource, StrataFivetran
    from ..aws.core import owned as aws_owned

    conn = aws_owned(db, proj.id, proj.tenant_id)
    aws_ok = bool(conn and conn.status == "verified" and conn.verified_role_arn == conn.role_arn)
    buckets = [r.name for r in db.scalars(select(StrataAwsResource).where(StrataAwsResource.project_id == proj.id,
                                                                          StrataAwsResource.kind == "s3"))]
    return {"s3": {"available": aws_ok, "buckets": buckets, "account_id": conn.account_id if aws_ok else None},
            "local": {"available": bool(platform.settings.pipelines_local_dir)},
            "fivetran": {"connected": db.get(StrataFivetran, proj.id) is not None},
            "webhook": {"available": False, "note": "not offered yet"}, "kafka": {"available": False,
                                                                                    "note": "not offered yet"}}


@router.get(BASE + "/pipelines")
def overview(project_id: str, request: Request, db: DB, ctx: CTX):
    from ...authz import VIEWER
    from ...models import StrataFivetran
    from ..fivetran import core as F

    platform = request.app.state.platform
    proj = _project(db, ctx, project_id, VIEWER, "project.read", production=False)
    items = db.scalars(select(StrataPipeline).where(StrataPipeline.project_id == proj.id)
                       .order_by(StrataPipeline.created_at)).all()
    last = _last_runs(db, [p.id for p in items])
    ft = db.get(StrataFivetran, proj.id)
    if ft is not None and (ft.source or {}).get("connection_id"):
        try:
            F.refresh_status(db, platform, proj)
            db.commit()
        except errors.ControlPlaneError:
            db.rollback()
        ft = db.get(StrataFivetran, proj.id)
    ep = db.get(StrataPgEndpoint, proj.id)
    return {"primary": {"project_id": proj.id, "name": proj.name, "region": P.region_view(proj.region),
                        "database": ep.database if ep else None, "state": proj.state},
            "endpoint": _endpoint_state(db, platform, proj),
            "items": [P.pipeline_view(p, last.get(p.id)) for p in items],
            "limits": P.limits(db, proj), "destinations": _destinations(db, platform, proj),
            "fivetran": F.view(ft), "schedules": list(P.SCHEDULES)}


@router.get(BASE + "/pipelines/tables")
def tables(project_id: str, request: Request, db: DB, ctx: CTX):
    from ...authz import EDITOR
    from ..dataplane import project_db_waiting
    from ..tools import _run_read

    proj = _project(db, ctx, project_id, EDITOR, "project.read")
    pdb = project_db_waiting(request, db, proj.id)
    return {"items": _run_read(pdb, lambda conn: P.describe_tables(conn))}


class TableIn(BaseModel):
    schema_: str = Field(default="public", alias="schema", max_length=63)
    name: str = Field(max_length=63)
    cursor: str | None = Field(default=None, max_length=63)

    def plain(self) -> dict:
        return {"schema": self.schema_, "name": self.name, "cursor": self.cursor}


class PipelineIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    destination_kind: Literal["s3", "local", "fivetran"]
    destination: dict = Field(default_factory=dict)
    tables: list[TableIn] = Field(min_length=1, max_length=P.MAX_TABLES)
    mode: Literal["full", "incremental"] = "full"
    schedule: Literal["off", "15m", "hourly", "daily"] = "daily"


def _check_tables(request, db, proj, asked: list[dict], mode: str) -> list[dict]:
    from ..dataplane import project_db_waiting
    from ..tools import _run_read

    pdb = project_db_waiting(request, db, proj.id)
    found = _run_read(pdb, lambda conn: P.describe_tables(conn, [(a["schema"], a["name"]) for a in asked]))
    return P.check_tables(found, asked, mode)


@router.post(BASE + "/pipelines", status_code=201)
def create(project_id: str, body: PipelineIn, request: Request, db: DB, ctx: CTX):
    from ...authz import OWNER, audit
    from ...db import new_id
    from ...keys import require_key

    platform = request.app.state.platform
    proj = _project(db, ctx, project_id, OWNER, "project.update")
    require_key(db, proj.tenant_id)
    if body.destination_kind == "fivetran":
        raise errors.InvalidRequest("a Fivetran pipeline is made by Fivetran's 'Replicate to your warehouse'",
                                    next_step="Connect Fivetran on this page, then choose Replicate.")
    lim = P.limits(db, proj)
    count = len(db.scalars(select(StrataPipeline.id).where(StrataPipeline.project_id == proj.id)).all())
    if count >= lim["pipelines"]:
        raise errors.QuotaExceeded(f"the {lim['plan']} plan has {lim['pipelines']} pipeline"
                                   f"{'s' if lim['pipelines'] != 1 else ''}", next_step="Remove one, or upgrade.")
    name = P.check_name(body.name)
    P.check_schedule(db, proj, body.schedule, body.destination_kind)
    pid = new_id("ppl")
    dest = P.check_destination(db, platform, proj, body.destination_kind, body.destination, pid)
    chosen = _check_tables(request, db, proj, [t.plain() for t in body.tables], body.mode)
    p = StrataPipeline(id=pid, tenant_id=proj.tenant_id, project_id=proj.id, name=name,
                       destination_kind=body.destination_kind, destination=dest, tables=chosen, mode=body.mode,
                       schedule=body.schedule, state="active", cursors={}, created_by=ctx.principal_id)
    p.next_run_at = P.next_run(p, clock.now()) if body.schedule != "off" else None
    if p.next_run_at is not None:
        p.next_run_at = clock.now()  # the first run starts at the next pass, then on the schedule
    db.add(p)
    audit(db, ctx, "pipeline.create", tenant_id=proj.tenant_id, project_id=proj.id, result="ok", pipeline_id=pid,
          destination_kind=p.destination_kind, destination={k: v for k, v in dest.items() if k != "account_id"},
          tables=[P.table_key(t) for t in chosen], mode=p.mode, schedule=p.schedule)
    db.commit()
    return {"pipeline": P.pipeline_view(p)}


@router.get(BASE + "/pipelines/{pipeline_id}")
def get_pipeline(project_id: str, pipeline_id: str, db: DB, ctx: CTX):
    from ...authz import VIEWER

    proj = _project(db, ctx, project_id, VIEWER, "project.read", production=False)
    p = _pipeline(db, proj, pipeline_id)
    runs = db.scalars(select(StrataPipelineRun).where(StrataPipelineRun.pipeline_id == p.id)
                      .order_by(StrataPipelineRun.created_at.desc()).limit(20)).all()
    return {"pipeline": P.pipeline_view(p, runs[0] if runs else None), "runs": [P.run_view(r) for r in runs]}


@router.get(BASE + "/pipelines/{pipeline_id}/runs")
def list_runs(project_id: str, pipeline_id: str, db: DB, ctx: CTX, limit: int = 50):
    from ...authz import VIEWER

    proj = _project(db, ctx, project_id, VIEWER, "project.read", production=False)
    p = _pipeline(db, proj, pipeline_id)
    runs = db.scalars(select(StrataPipelineRun).where(StrataPipelineRun.pipeline_id == p.id)
                      .order_by(StrataPipelineRun.created_at.desc()).limit(max(1, min(limit, 200)))).all()
    return {"items": [P.run_view(r) for r in runs]}


class PipelinePatch(BaseModel):
    name: str | None = Field(default=None, max_length=100)
    schedule: Literal["off", "15m", "hourly", "daily"] | None = None
    state: Literal["active", "paused"] | None = None
    tables: list[TableIn] | None = Field(default=None, max_length=P.MAX_TABLES)
    mode: Literal["full", "incremental"] | None = None


@router.patch(BASE + "/pipelines/{pipeline_id}")
def patch_pipeline(project_id: str, pipeline_id: str, body: PipelinePatch, request: Request, db: DB, ctx: CTX):
    from ...authz import OWNER, audit
    from ..fivetran import core as F

    platform = request.app.state.platform
    proj = _project(db, ctx, project_id, OWNER, "project.update")
    p = _pipeline(db, proj, pipeline_id)
    changes = {}
    if body.name is not None:
        p.name = changes["name"] = P.check_name(body.name)
    if body.mode is not None and body.mode != p.mode:
        if p.destination_kind == "fivetran":
            raise errors.InvalidRequest("Fivetran decides how it reads (query-based: new and changed rows)")
        changes["mode"] = body.mode
    if body.tables is not None or "mode" in changes:
        asked = [t.plain() for t in body.tables] if body.tables is not None else \
            [{"schema": t["schema"], "name": t["name"], "cursor": t.get("cursor")} for t in p.tables]
        mode = changes.get("mode", p.mode)
        before = {P.table_key(t): (t.get("cursor"), list(t.get("key") or [])) for t in p.tables or []}
        if p.destination_kind == "fivetran":
            p.tables = F.update_source_tables(db, platform, proj, request, p, asked)
            p = _pipeline(db, proj, pipeline_id)
        else:
            p.tables = _check_tables(request, db, proj, asked, mode)
        changes["tables"] = [P.table_key(t) for t in p.tables]
        p.mode = mode
        if "mode" in changes:
            p.cursors = {}  # a new mode starts from the beginning
        else:
            # A table's saved position holds only while its cursor column and key are the same: a
            # value of the old column means nothing for the new one, so that table starts again.
            keep = {P.table_key(t) for t in p.tables
                    if before.get(P.table_key(t)) == (t.get("cursor"), list(t.get("key") or []))}
            p.cursors = {k: v for k, v in (p.cursors or {}).items() if k in keep}
    if body.schedule is not None and body.schedule != p.schedule:
        P.check_schedule(db, proj, body.schedule, p.destination_kind)
        if p.destination_kind == "fivetran":
            if body.schedule == "off":
                raise errors.InvalidRequest("pause the pipeline instead: Fivetran always has a schedule")
            F.update_source_schedule(db, platform, proj, body.schedule)
            p = _pipeline(db, proj, pipeline_id)
        p.schedule = changes["schedule"] = body.schedule
        p.next_run_at = P.next_run(p)
    if body.state is not None and body.state != p.state:
        p.state = changes["state"] = body.state
        if p.destination_kind == "fivetran":
            _, api = F.require(db, platform, proj)
            db.commit()
            api.update_connection(p.destination["connection_id"], {"paused": body.state == "paused"})
            p = _pipeline(db, proj, pipeline_id)
            p.state = body.state
        p.next_run_at = P.next_run(p)
    audit(db, ctx, "pipeline.update", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
          pipeline_id=p.id, **changes)
    db.commit()
    return {"pipeline": P.pipeline_view(p)}


@router.delete(BASE + "/pipelines/{pipeline_id}")
def delete_pipeline(project_id: str, pipeline_id: str, request: Request, db: DB, ctx: CTX):
    from ...authz import OWNER, audit

    proj = _project(db, ctx, project_id, OWNER, "project.update")
    p = _pipeline(db, proj, pipeline_id)
    if p.destination_kind == "fivetran":
        raise errors.Conflict("remove Fivetran replication instead (it also deletes the Fivetran connection)",
                              next_step="Pipelines, Fivetran, Remove replication.")
    if p.lease_until and p.lease_until > clock.now() and p.lease_owner:
        raise errors.Conflict("this pipeline is running", next_step="Wait for the run to finish, then delete it.")
    from sqlalchemy import delete

    db.execute(delete(StrataPipelineRun).where(StrataPipelineRun.pipeline_id == p.id))
    db.delete(p)
    audit(db, ctx, "pipeline.delete", tenant_id=proj.tenant_id, project_id=proj.id, result="ok", pipeline_id=pipeline_id)
    db.commit()
    return {"deleted": pipeline_id}


@router.post(BASE + "/pipelines/{pipeline_id}:run", status_code=202)
def run_now(project_id: str, pipeline_id: str, request: Request, db: DB, ctx: CTX):
    from ...authz import EDITOR, audit

    platform = request.app.state.platform
    proj = _project(db, ctx, project_id, EDITOR, "project.update")
    p = _pipeline(db, proj, pipeline_id)
    _limit(f"{proj.id}:run", 30, 3600, "pipeline runs")
    run, op = P.start_run(db, platform, p, "manual", ctx)
    audit(db, ctx, "pipeline.run", tenant_id=proj.tenant_id, project_id=proj.id, result="submitted",
          pipeline_id=p.id, run_id=run.id, operation_id=op.id)
    db.commit()
    return JSONResponse({"run": P.run_view(run), "operation_id": op.id}, status_code=202,
                        headers={"Operation-Id": op.id})
