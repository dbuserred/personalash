"""/strata/v1/projects/{id}/dbt: Transformations.

  GET    .../dbt                         set-up, runtime (dbt installed? isolation), jobs, recent runs, dbt Cloud
  PUT    .../dbt                         owners: source (github | upload | starter), directory, schemas, PR builds
  POST   .../dbt/upload                  owners: a .zip of the dbt project (body: the zip, at most 5 MB)
  POST   .../dbt/starter                 owners: generate the starter project over the project's tables
  GET    .../dbt/archive                 the stored .zip (an upload or the starter), to edit it
  GET    .../dbt/jobs / POST             jobs; editors create
  PATCH  .../dbt/jobs/{id} / DELETE      editors
  POST   .../dbt/runs                    editors: run a job ({"job": name or id}) or commands
  GET    .../dbt/runs                    recent runs
  GET    .../dbt/runs/{id}               one run: log, per-node results
  POST   .../dbt/runs/{id}:cancel        editors
  GET    .../dbt/lineage                 the latest lineage graph (or ?run=)
  GET    .../dbt/rls                     source tables with row-level security, and whether dbt may read them
  POST   .../dbt/rls / DELETE            owners: the strata_dbt_read policy on chosen tables
  PUT    .../dbt/cloud / DELETE          owners: a dbt Cloud account (the token is write-only)
  GET    .../dbt/cloud/jobs              dbt Cloud jobs
  GET    .../dbt/cloud/runs[?job=]       recent dbt Cloud runs; GET .../dbt/cloud/runs/{id} one
  POST   .../dbt/cloud/jobs/{id}:run     editors: trigger a dbt Cloud job

Everything here reaches the project's production data, so an identity bound to another
environment is refused (TM-AI-2), like the dashboards and the assistant.
"""
from __future__ import annotations

import re

from fastapi import APIRouter, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import select

from ... import clock, errors
from ...api.deps import CTX, DB
from ...models import Project, StrataDbtCloud, StrataDbtJob, StrataDbtProject, StrataDbtRun
from . import cloud as C
from . import jobs as J
from . import source as SRC

router = APIRouter(prefix="/strata/v1", tags=["strata transformations"])

IDENT = re.compile(r"^[a-z_][a-z0-9_]{0,40}$")
SRC_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
POLICY = "strata_dbt_read"


def _proj(db, ctx, project_id: str, level_name: str, action: str) -> Project:
    from ...api.projects import _project_for
    from ...authz import EDITOR, OWNER, VIEWER
    from ..dataplane import require_production_scope

    level = {"viewer": VIEWER, "editor": EDITOR, "owner": OWNER}[level_name]
    proj = _project_for(db, ctx, project_id, level, action)
    require_production_scope(db, ctx, proj, action)
    return proj


def _cfg(db, proj: Project, create: bool = False) -> StrataDbtProject | None:
    cfg = db.get(StrataDbtProject, proj.id)
    if cfg is None and create:
        cfg = StrataDbtProject(project_id=proj.id, tenant_id=proj.tenant_id, source="none", directory="dbt",
                               target_schema="analytics", source_schemas=["public"], threads=4)
        db.add(cfg)
        db.flush()
    return cfg


def _iso(v):
    return v.isoformat() if v else None


def config_view(cfg: StrataDbtProject | None) -> dict:
    if cfg is None:
        return {"source": "none", "directory": "dbt", "target_schema": "analytics", "source_schemas": ["public"],
                "threads": 4, "pr_builds": False, "pr_forks": False, "archive": None, "busy": False}
    return {"source": cfg.source, "directory": cfg.directory, "target_schema": cfg.target_schema,
            "source_schemas": list(cfg.source_schemas or []), "threads": cfg.threads, "pr_builds": cfg.pr_builds,
            "pr_forks": cfg.pr_forks,
            "archive": {"name": cfg.archive_name, "sha256": cfg.archive_sha256, "bytes": len(cfg.archive)}
            if cfg.archive else None,
            "busy": bool(cfg.lease_until and cfg.lease_until > clock.now()),
            "updated_at": _iso(cfg.updated_at)}


def job_view(j: StrataDbtJob) -> dict:
    return {"id": j.id, "name": j.name, "commands": list(j.commands or []), "schedule": j.schedule,
            "target_schema": j.target_schema, "next_run_at": _iso(j.next_run_at), "last_run_id": j.last_run_id,
            "last_status": j.last_status, "created_at": _iso(j.created_at), "updated_at": _iso(j.updated_at)}


def run_view(r: StrataDbtRun, full: bool = False) -> dict:
    out = {"id": r.id, "job_id": r.job_id, "trigger": r.trigger, "commands": list(r.commands or []),
           "target": r.target, "target_schema": r.target_schema, "pr_number": r.pr_number,
           "commit": r.head_sha, "status": r.status, "summary": r.summary, "operation_id": r.operation_id,
           "counts": (r.details or {}).get("counts") or {}, "isolation": (r.details or {}).get("isolation"),
           "source": {k: (r.details or {}).get(k) for k in ("source", "repository", "commit", "directory")
                      if (r.details or {}).get(k)},
           "has_lineage": bool((r.lineage or {}).get("nodes")),
           "created_at": _iso(r.created_at), "started_at": _iso(r.started_at), "finished_at": _iso(r.finished_at)}
    if full:
        out["log"] = r.log or ""
        out["results"] = list(r.results or [])
    return out


def _runtime(request: Request) -> dict:
    from . import sandbox

    s = request.app.state.platform.settings
    ok = sandbox.dbt_available(s)
    try:
        mode = sandbox.isolation(s) if ok else None
        note = None
    except RuntimeError as exc:
        mode, note = None, str(exc)
    mercury = request.app.state.platform.registry.get("mercury")
    return {"dbt_installed": ok, "isolation": mode, "note": note, "engine": bool(getattr(mercury, "real", False))}


@router.get("/projects/{project_id}/dbt")
def get_dbt(project_id: str, request: Request, db: DB, ctx: CTX):
    from ...models import StrataGithubConnection

    proj = _proj(db, ctx, project_id, "viewer", "project.read")
    cfg = _cfg(db, proj)
    conn = db.scalars(select(StrataGithubConnection).where(StrataGithubConnection.project_id == proj.id)).first()
    jobs_ = db.scalars(select(StrataDbtJob).where(StrataDbtJob.project_id == proj.id).order_by(StrataDbtJob.name)).all()
    runs = db.scalars(select(StrataDbtRun).where(StrataDbtRun.project_id == proj.id)
                      .order_by(StrataDbtRun.created_at.desc()).limit(20)).all()
    return {"config": config_view(cfg), "runtime": _runtime(request), "jobs": [job_view(j) for j in jobs_],
            "runs": [run_view(r) for r in runs], "cloud": C.view(db.get(StrataDbtCloud, proj.id)),
            "github": {"connected": bool(conn and conn.status == "active" and conn.repository_id),
                       "repository": conn.repository if conn else None,
                       "production_branch": conn.production_branch if conn else None}}


def check_target(name: str, sources: list[str]) -> str:
    from .sandbox import _protected

    n = (name or "").strip()
    if not IDENT.fullmatch(n) or _protected(n) or n == "public":
        raise errors.InvalidRequest("the target schema is a lowercase name like analytics (not public, auth, storage, "
                                    "strata or a platform schema)")
    if n in sources:
        raise errors.InvalidRequest("the target schema can't also be a source schema")
    return n


def check_sources(items, target: str) -> list[str]:
    from .sandbox import _protected

    if not isinstance(items, list) or not 1 <= len(items) <= 10:
        raise errors.InvalidRequest("choose 1 to 10 source schemas")
    out = []
    for s in items:
        if not isinstance(s, str) or not SRC_IDENT.fullmatch(s) or _protected(s):
            raise errors.InvalidRequest(f"{str(s)[:60]!r} can't be a source schema (auth, storage, strata and the "
                                        "platform's schemas never are)")
        if s == target or s.startswith(target + "_"):
            raise errors.InvalidRequest(f"{s} is where dbt builds; it can't also be a source")
        if s not in out:
            out.append(s)
    return out


class DbtIn(BaseModel):
    source: str | None = Field(default=None, pattern=r"^(none|github|upload|starter)$")
    directory: str | None = Field(default=None, max_length=200)
    target_schema: str | None = Field(default=None, max_length=63)
    source_schemas: list[str] | None = None
    threads: int | None = Field(default=None, ge=1, le=8)
    pr_builds: bool | None = None
    pr_forks: bool | None = None


@router.put("/projects/{project_id}/dbt")
def put_dbt(project_id: str, body: DbtIn, request: Request, db: DB, ctx: CTX):
    from ...authz import audit
    from ..github import client as gh

    proj = _proj(db, ctx, project_id, "owner", "project.update")
    cfg = _cfg(db, proj, create=True)
    if body.source is not None:
        if body.source in ("upload", "starter") and not cfg.archive:
            raise errors.InvalidRequest("upload a .zip or generate the starter project first")
        if body.source == "github":
            from ...models import StrataGithubConnection

            conn = db.scalars(select(StrataGithubConnection).where(StrataGithubConnection.project_id == proj.id)).first()
            if conn is None or conn.status != "active" or not conn.repository_id:
                raise errors.InvalidRequest("connect a GitHub repository first (Settings, GitHub)")
        cfg.source = body.source
    if body.directory is not None:
        cfg.directory = gh.check_directory(body.directory)
    sources = body.source_schemas if body.source_schemas is not None else list(cfg.source_schemas or ["public"])
    target = body.target_schema if body.target_schema is not None else cfg.target_schema
    target = check_target(target, sources)
    cfg.source_schemas, cfg.target_schema = check_sources(sources, target), target
    if body.threads is not None:
        cfg.threads = body.threads
    if body.pr_builds is not None:
        cfg.pr_builds = body.pr_builds
    if body.pr_forks is not None:
        cfg.pr_forks = body.pr_forks
    if cfg.created_by is None:
        cfg.created_by = ctx.principal_id
    audit(db, ctx, "strata.dbt.configure", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
          source=cfg.source, directory=cfg.directory, target_schema=cfg.target_schema,
          source_schemas=cfg.source_schemas, pr_builds=cfg.pr_builds, pr_forks=cfg.pr_forks)
    db.commit()
    return config_view(cfg)


async def _read_capped(request: Request, cap: int) -> bytes:
    try:
        declared = int(request.headers.get("content-length") or 0)
    except ValueError:
        declared = 0
    if declared > cap:
        raise errors.PayloadTooLarge(f"the .zip is larger than {cap // 1024 ** 2} MB")
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > cap:
            raise errors.PayloadTooLarge(f"the .zip is larger than {cap // 1024 ** 2} MB")
    return bytes(body)


def _store_archive(db, ctx, proj, data: bytes, name: str, kind: str) -> StrataDbtProject:
    import tempfile
    from pathlib import Path

    from ...authz import audit

    try:
        SRC.check_zip(data)
        with tempfile.TemporaryDirectory(prefix="sdbt-check-") as d:
            SRC.extract_zip(data, Path(d))
            info = SRC.check_project(Path(d))
    except SRC.SourceError as exc:
        raise errors.InvalidRequest(str(exc)) from None
    cfg = _cfg(db, proj, create=True)
    cfg.archive, cfg.archive_sha256, cfg.archive_name = data, SRC.sha256(data), name[:200]
    cfg.source = kind
    audit(db, ctx, f"strata.dbt.{kind}", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
          sha256=cfg.archive_sha256, bytes=len(data), dbt_project=info["name"])
    return cfg


@router.post("/projects/{project_id}/dbt/upload")
async def upload(project_id: str, request: Request, db: DB, ctx: CTX):
    proj = _proj(db, ctx, project_id, "owner", "project.update")
    data = await _read_capped(request, SRC.MAX_UPLOAD_BYTES)
    name = re.sub(r"[^A-Za-z0-9_.-]", "_", request.headers.get("x-filename") or "dbt-project.zip")
    cfg = _store_archive(db, ctx, proj, data, name, "upload")
    db.commit()
    return config_view(cfg)


def _source_tables(pdb, schema: str) -> list[dict]:
    from ..tools import _run_owner

    def go(conn):
        rows = conn.execute(
            "SELECT c.relname, a.attname, pg_catalog.format_type(a.atttypid, a.atttypmod), "
            "EXISTS (SELECT 1 FROM pg_catalog.pg_index i WHERE i.indrelid = c.oid AND i.indisprimary "
            "        AND a.attnum = ANY (i.indkey)) "
            "FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
            "JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped "
            "WHERE n.nspname = %s AND c.relkind IN ('r', 'p', 'v', 'm') ORDER BY c.relname, a.attnum",
            (schema,)).fetchall()
        out: dict[str, dict] = {}
        for t, col, typ, pk in rows:
            out.setdefault(t, {"name": t, "columns": []})["columns"].append({"name": col, "type": typ, "pk": pk})
        return list(out.values())

    return _run_owner(pdb, go)


@router.post("/projects/{project_id}/dbt/starter")
def starter(project_id: str, request: Request, db: DB, ctx: CTX):
    from ..dataplane import project_db_waiting

    proj = _proj(db, ctx, project_id, "owner", "project.update")
    cfg = _cfg(db, proj, create=True)
    schema = (cfg.source_schemas or ["public"])[0]
    pdb = project_db_waiting(request, db, proj.id)
    tables = _source_tables(pdb, schema)
    data = SRC.starter_zip(tables, schema)
    cfg = _store_archive(db, ctx, proj, data, "strata-starter.zip", "starter")
    db.commit()
    import io
    import zipfile

    return {**config_view(cfg), "files": sorted(zipfile.ZipFile(io.BytesIO(data)).namelist()),
            "tables": [t["name"] for t in tables][:12]}


@router.get("/projects/{project_id}/dbt/archive")
def archive(project_id: str, db: DB, ctx: CTX):
    proj = _proj(db, ctx, project_id, "editor", "project.read")
    cfg = _cfg(db, proj)
    if cfg is None or not cfg.archive:
        raise errors.NotFound("there is no stored dbt project")
    return Response(cfg.archive, media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="{cfg.archive_name or "dbt-project.zip"}"',
        "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"})


# ---- jobs ------------------------------------------------------------------------------------------

class JobIn(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    commands: list[str] = Field(min_length=1, max_length=J.MAX_COMMANDS)
    schedule: str = Field(default="off", max_length=100)
    target_schema: str | None = Field(default=None, max_length=63)


class JobPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=64)
    commands: list[str] | None = Field(default=None, min_length=1, max_length=J.MAX_COMMANDS)
    schedule: str | None = Field(default=None, max_length=100)
    target_schema: str | None = Field(default=None, max_length=63)


def _job(db, proj: Project, ref: str) -> StrataDbtJob:
    j = db.get(StrataDbtJob, ref)
    if j is None or j.project_id != proj.id:
        j = db.scalars(select(StrataDbtJob).where(StrataDbtJob.project_id == proj.id, StrataDbtJob.name == ref)).first()
    if j is None:
        raise errors.NotFound(f"no dbt job {ref[:64]!r}")
    return j


def _apply_job(db, proj, cfg, j: StrataDbtJob, name, commands, schedule, target) -> None:
    if name is not None:
        name = " ".join(name.split())
        if not J.JOB_NAME.fullmatch(name):
            raise errors.InvalidRequest("a job's name is letters, digits, spaces, dots, dashes and underscores")
        other = db.scalars(select(StrataDbtJob).where(StrataDbtJob.project_id == proj.id, StrataDbtJob.name == name,
                                                      StrataDbtJob.id != j.id)).first()
        if other is not None:
            raise errors.Conflict(f"there's already a job named {name}")
        j.name = name
    if commands is not None:
        j.commands = J.check_commands(commands)
    if schedule is not None:
        j.schedule = J.check_schedule(schedule)
        j.next_run_at = J.next_due(j.schedule, clock.now())
    if target is not None:
        j.target_schema = check_target(target, list(cfg.source_schemas or [])) if target.strip() else None


@router.get("/projects/{project_id}/dbt/jobs")
def list_jobs(project_id: str, db: DB, ctx: CTX):
    proj = _proj(db, ctx, project_id, "viewer", "project.read")
    return {"items": [job_view(j) for j in db.scalars(select(StrataDbtJob).where(StrataDbtJob.project_id == proj.id)
                                                       .order_by(StrataDbtJob.name))]}


@router.post("/projects/{project_id}/dbt/jobs", status_code=201)
def create_job(project_id: str, body: JobIn, db: DB, ctx: CTX):
    from ...authz import audit

    proj = _proj(db, ctx, project_id, "editor", "dbt.write")
    cfg = _cfg(db, proj, create=True)
    n = len(db.scalars(select(StrataDbtJob.id).where(StrataDbtJob.project_id == proj.id)).all())
    if n >= J.MAX_JOBS:
        raise errors.QuotaExceeded(f"a project has at most {J.MAX_JOBS} dbt jobs")
    j = StrataDbtJob(tenant_id=proj.tenant_id, project_id=proj.id, name="", commands=[], schedule="off",
                     created_by=ctx.principal_id)
    db.add(j)
    _apply_job(db, proj, cfg, j, body.name, body.commands, body.schedule, body.target_schema)
    db.flush()
    audit(db, ctx, "strata.dbt.job.create", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=j.id,
          result="ok", name=j.name, commands=j.commands, schedule=j.schedule)
    db.commit()
    return job_view(j)


@router.patch("/projects/{project_id}/dbt/jobs/{job_id}")
def patch_job(project_id: str, job_id: str, body: JobPatch, db: DB, ctx: CTX):
    from ...authz import audit

    proj = _proj(db, ctx, project_id, "editor", "dbt.write")
    cfg = _cfg(db, proj, create=True)
    j = _job(db, proj, job_id)
    _apply_job(db, proj, cfg, j, body.name, body.commands, body.schedule, body.target_schema)
    audit(db, ctx, "strata.dbt.job.update", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=j.id,
          result="ok", name=j.name, commands=j.commands, schedule=j.schedule)
    db.commit()
    return job_view(j)


@router.delete("/projects/{project_id}/dbt/jobs/{job_id}")
def delete_job(project_id: str, job_id: str, db: DB, ctx: CTX):
    from ...authz import audit

    proj = _proj(db, ctx, project_id, "editor", "dbt.write")
    j = _job(db, proj, job_id)
    db.delete(j)
    audit(db, ctx, "strata.dbt.job.delete", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=j.id,
          result="ok", name=j.name)
    db.commit()
    return {"deleted": True}


# ---- runs ------------------------------------------------------------------------------------------

class RunIn(BaseModel):
    job: str | None = Field(default=None, max_length=64)
    commands: list[str] | None = Field(default=None, max_length=J.MAX_COMMANDS)
    select: str | None = Field(default=None, max_length=500)


def start_run(request: Request, db, ctx, proj: Project, *, job_ref: str | None, commands: list[str] | None,
              select_: str | None = None, trigger: str = "manual") -> StrataDbtRun:
    """A person's run (the page, the terminal, an approved assistant action)."""
    from ...authz import audit

    cfg = _cfg(db, proj)
    if cfg is None or cfg.source == "none":
        raise errors.InvalidRequest("set up where the dbt project comes from first",
                                    next_step="Open Transformations: use your repository's dbt/ folder, upload a "
                                              ".zip, or generate the starter project.")
    job = _job(db, proj, job_ref) if job_ref else None
    cmds = list(job.commands) if job and not commands else J.check_commands(commands or ["dbt build"])
    if select_:
        sel = select_.strip()
        cmds = [J.check_commands([c + " --select " + sel])[0] if "--select" not in c else c for c in cmds]
    run = J.new_run(db, request.app.state.platform, proj, cfg, commands=cmds, trigger=trigger, job=job,
                    by=ctx.principal_id, ctx=ctx)
    audit(db, ctx, "strata.dbt.run", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=run.id,
          operation_id=run.operation_id, result="accepted", commands=cmds, job=job.name if job else None,
          trigger=trigger)
    db.commit()
    return run


@router.post("/projects/{project_id}/dbt/runs", status_code=202)
def create_run(project_id: str, body: RunIn, request: Request, db: DB, ctx: CTX):
    proj = _proj(db, ctx, project_id, "editor", "dbt.run")
    trigger = "terminal" if (request.headers.get("x-client") or "") == "terminal" else "manual"
    run = start_run(request, db, ctx, proj, job_ref=body.job, commands=body.commands, select_=body.select,
                    trigger=trigger)
    return run_view(run)


@router.get("/projects/{project_id}/dbt/runs")
def list_runs(project_id: str, db: DB, ctx: CTX, limit: int = 20, job: str | None = None):
    proj = _proj(db, ctx, project_id, "viewer", "project.read")
    q = select(StrataDbtRun).where(StrataDbtRun.project_id == proj.id)
    if job:
        q = q.where(StrataDbtRun.job_id == _job(db, proj, job).id)
    rows = db.scalars(q.order_by(StrataDbtRun.created_at.desc()).limit(max(1, min(limit, 100)))).all()
    return {"items": [run_view(r) for r in rows]}


def _get_run(db, proj: Project, run_id: str) -> StrataDbtRun:
    r = db.get(StrataDbtRun, run_id)
    if r is None or r.project_id != proj.id:
        raise errors.NotFound("dbt run not found")
    return r


@router.get("/projects/{project_id}/dbt/runs/{run_id}")
def get_run(project_id: str, run_id: str, db: DB, ctx: CTX):
    proj = _proj(db, ctx, project_id, "viewer", "project.read")
    return run_view(_get_run(db, proj, run_id), full=True)


@router.post("/projects/{project_id}/dbt/runs/{run_id}:cancel")
def cancel_run(project_id: str, run_id: str, db: DB, ctx: CTX):
    from ...authz import audit
    from ...models import Operation

    proj = _proj(db, ctx, project_id, "editor", "dbt.run")
    r = _get_run(db, proj, run_id)
    if r.status in J.FINISHED:
        raise errors.Conflict(f"the run has already {r.status}")
    op = db.get(Operation, r.operation_id) if r.operation_id else None
    if op is not None and op.state not in ("succeeded", "failed", "cancelled"):
        op.cancel_requested = True
    from . import runner

    runner.cancel(r.id)
    audit(db, ctx, "strata.dbt.run.cancel", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=r.id, result="ok")
    db.commit()
    return run_view(r)


@router.get("/projects/{project_id}/dbt/lineage")
def get_lineage(project_id: str, db: DB, ctx: CTX, run: str | None = None):
    proj = _proj(db, ctx, project_id, "viewer", "project.read")
    if run:
        r = _get_run(db, proj, run)
    else:
        r = next((x for x in db.scalars(select(StrataDbtRun).where(StrataDbtRun.project_id == proj.id,
                                                                    StrataDbtRun.target == "main")
                                         .order_by(StrataDbtRun.created_at.desc()).limit(50))
                  if (x.lineage or {}).get("nodes")), None)
    if r is None:
        return {"run": None, "nodes": [], "edges": [], "truncated": False}
    g = r.lineage or {}
    return {"run": run_view(r), "nodes": g.get("nodes") or [], "edges": g.get("edges") or [],
            "truncated": bool(g.get("truncated"))}


# ---- row-level security on sources ---------------------------------------------------------------------

def _dbt_role_name(request: Request, db, proj: Project) -> str:
    from ...adapters.mercury import owner_role
    from ...models import Resource
    from ..dataplane import _main_endpoint

    ep = _main_endpoint(db, proj)
    br = db.get(Resource, ep.parent_id)
    return f"{owner_role(br.parent_id)}_dbt"


@router.get("/projects/{project_id}/dbt/rls")
def get_rls(project_id: str, request: Request, db: DB, ctx: CTX):
    """Source tables with row-level security on: dbt reads as its own role, so such a table
    shows dbt only the rows a policy for that role allows (none, by default)."""
    from ..dataplane import project_db_waiting
    from ..tools import _run_owner

    proj = _proj(db, ctx, project_id, "viewer", "project.read")
    cfg = _cfg(db, proj)
    schemas = list((cfg.source_schemas if cfg else None) or ["public"])
    role = _dbt_role_name(request, db, proj)
    pdb = project_db_waiting(request, db, proj.id)

    def go(conn):
        return conn.execute(
            "SELECT n.nspname, c.relname, c.relforcerowsecurity, EXISTS (SELECT 1 FROM pg_catalog.pg_policy p "
            "WHERE p.polrelid = c.oid AND p.polname = %s) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n "
            "ON n.oid = c.relnamespace WHERE c.relrowsecurity AND c.relkind IN ('r', 'p') AND n.nspname = ANY(%s) "
            "ORDER BY 1, 2", (POLICY, schemas)).fetchall()

    rows = _run_owner(pdb, go)
    return {"role": role, "policy": POLICY,
            "tables": [{"schema": s, "table": t, "forced": bool(f), "dbt_reads_all_rows": bool(p)} for s, t, f, p in rows]}


class RlsIn(BaseModel):
    tables: list[str] = Field(min_length=1, max_length=200)


def _qualified(name: str, schemas: list[str]) -> tuple[str, str]:
    s, _, t = name.partition(".")
    if not t:
        s, t = "public", s
    if s not in schemas or not SRC_IDENT.fullmatch(s) or not SRC_IDENT.fullmatch(t):
        raise errors.InvalidRequest(f"{name[:80]!r} isn't a table in one of the source schemas")
    return s, t


def _ensure_role(request: Request, role: str) -> None:
    backend = request.app.state.platform.registry.get("mercury").backend
    backend._run(f"""DO $$ BEGIN
        IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = '{role}') THEN
          CREATE ROLE "{role}" NOLOGIN NOINHERIT;
        END IF; END $$""")


@router.post("/projects/{project_id}/dbt/rls")
def allow_rls(project_id: str, body: RlsIn, request: Request, db: DB, ctx: CTX):
    """Owners: let dbt read every row of these tables, with a policy that is visible, per table,
    and for the dbt role only: `CREATE POLICY strata_dbt_read ON t FOR SELECT TO <owner>_dbt USING (true)`."""
    from psycopg import sql

    from ...authz import audit
    from ..dataplane import project_db_waiting
    from ..tools import _run_owner

    proj = _proj(db, ctx, project_id, "owner", "project.update")
    cfg = _cfg(db, proj)
    schemas = list((cfg.source_schemas if cfg else None) or ["public"])
    targets = [_qualified(t, schemas) for t in body.tables]
    role = _dbt_role_name(request, db, proj)
    pdb = project_db_waiting(request, db, proj.id)
    _ensure_role(request, role)

    def go(conn):
        done = []
        for s, t in targets:
            exists = conn.execute("SELECT 1 FROM pg_catalog.pg_policy p JOIN pg_catalog.pg_class c ON c.oid = p.polrelid "
                                  "JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = %s AND "
                                  "c.relname = %s AND p.polname = %s", (s, t, POLICY)).fetchone()
            if not exists:
                # nosemgrep: sqlalchemy-execute-raw-query -- psycopg sql.SQL with sql.Identifier
                conn.execute(sql.SQL("CREATE POLICY {} ON {}.{} AS PERMISSIVE FOR SELECT TO {} USING (true)").format(
                    sql.Identifier(POLICY), sql.Identifier(s), sql.Identifier(t), sql.Identifier(role)))
            done.append(f"{s}.{t}")
        return done

    done = _run_owner(pdb, go)
    audit(db, ctx, "strata.dbt.rls.allow", tenant_id=proj.tenant_id, project_id=proj.id, result="ok", tables=done)
    db.commit()
    return {"tables": done, "policy": POLICY, "role": role}


@router.delete("/projects/{project_id}/dbt/rls")
def revoke_rls(project_id: str, table: str, request: Request, db: DB, ctx: CTX):
    from psycopg import sql

    from ...authz import audit
    from ..dataplane import project_db_waiting
    from ..tools import _run_owner

    proj = _proj(db, ctx, project_id, "owner", "project.update")
    cfg = _cfg(db, proj)
    s, t = _qualified(table, list((cfg.source_schemas if cfg else None) or ["public"]))
    pdb = project_db_waiting(request, db, proj.id)
    # nosemgrep: sqlalchemy-execute-raw-query -- psycopg sql.SQL with sql.Identifier
    _run_owner(pdb, lambda conn: conn.execute(sql.SQL("DROP POLICY IF EXISTS {} ON {}.{}").format(
        sql.Identifier(POLICY), sql.Identifier(s), sql.Identifier(t))))
    audit(db, ctx, "strata.dbt.rls.revoke", tenant_id=proj.tenant_id, project_id=proj.id, result="ok", table=f"{s}.{t}")
    db.commit()
    return {"table": f"{s}.{t}", "removed": True}


# ---- dbt Cloud -----------------------------------------------------------------------------------------

class CloudIn(BaseModel):
    host: str = Field(min_length=3, max_length=200)
    account_id: str = Field(min_length=1, max_length=20)
    token: str | None = Field(default=None, max_length=400)


@router.put("/projects/{project_id}/dbt/cloud")
def put_cloud(project_id: str, body: CloudIn, request: Request, db: DB, ctx: CTX):
    from ...authz import audit

    proj = _proj(db, ctx, project_id, "owner", "project.update")
    row = C.save(db, request.app.state.platform, proj, host=body.host, account_id=body.account_id, token=body.token,
                 by=ctx.principal_id)
    audit(db, ctx, "strata.dbt.cloud.connect", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
          host=row.host, account_id=row.account_id, token_changed=bool(body.token))
    db.commit()
    return C.view(row)


@router.delete("/projects/{project_id}/dbt/cloud")
def delete_cloud(project_id: str, db: DB, ctx: CTX):
    from ...authz import audit

    proj = _proj(db, ctx, project_id, "owner", "project.update")
    if not C.remove(db, proj.id):
        raise errors.NotFound("no dbt Cloud account is connected")
    audit(db, ctx, "strata.dbt.cloud.disconnect", tenant_id=proj.tenant_id, project_id=proj.id, result="ok")
    db.commit()
    return {"cloud": None}


def _cloud(request: Request, db, proj: Project) -> C.Cloud:
    row, client = C.load(db, request.app.state.platform, proj.id)
    if row is None:
        raise errors.NotFound("no dbt Cloud account is connected", next_step="Connect one on the Transformations page.")
    return client


@router.get("/projects/{project_id}/dbt/cloud/jobs")
def cloud_jobs(project_id: str, request: Request, db: DB, ctx: CTX):
    proj = _proj(db, ctx, project_id, "viewer", "project.read")
    return {"items": _cloud(request, db, proj).jobs()}


@router.get("/projects/{project_id}/dbt/cloud/runs")
def cloud_runs(project_id: str, request: Request, db: DB, ctx: CTX, job: int | None = None, limit: int = 10):
    proj = _proj(db, ctx, project_id, "viewer", "project.read")
    return {"items": _cloud(request, db, proj).runs(job, limit)}


@router.get("/projects/{project_id}/dbt/cloud/runs/{run_id}")
def cloud_run(project_id: str, run_id: int, request: Request, db: DB, ctx: CTX):
    proj = _proj(db, ctx, project_id, "viewer", "project.read")
    return _cloud(request, db, proj).run(run_id)


@router.post("/projects/{project_id}/dbt/cloud/jobs/{job_id}:run", status_code=202)
def cloud_trigger(project_id: str, job_id: int, request: Request, db: DB, ctx: CTX):
    from ...authz import audit

    proj = _proj(db, ctx, project_id, "editor", "dbt.run")
    out = _cloud(request, db, proj).trigger(job_id, f"Triggered from Strata project {proj.name}"[:255])
    audit(db, ctx, "strata.dbt.cloud.run", tenant_id=proj.tenant_id, project_id=proj.id, result="accepted",
          job_id=job_id, run_id=out.get("id"))
    db.commit()
    return out
