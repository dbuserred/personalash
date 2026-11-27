"""The console's Fivetran routes (strata/fivetran/core.py), all under the Pipelines page:

  GET    /strata/v1/projects/{id}/fivetran                  the account (never its key): viewers
  PUT    .../fivetran            {api_key, api_secret}       connect or replace, checked first: owners
  DELETE .../fivetran                                        forget the account: owners
  GET    .../fivetran/groups                                 the account's groups (warehouses): owners
  POST   .../fivetran/destination {region?}                  Strata as a Fivetran destination: owners
  POST   .../fivetran/destination:test                       run Fivetran's setup tests again: owners
  POST   .../fivetran/destination:rotate                     a new loader password, here and in Fivetran
  DELETE .../fivetran/destination                            owners
  POST   .../fivetran/source     {group_id, tables, schedule, schema_prefix?, region?}
                                                             replicate tables to a warehouse: owners
  POST   .../fivetran/source:sync                            sync now (a pipeline run): editors
  POST   .../fivetran/source:rotate                          owners
  DELETE .../fivetran/source                                 owners
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from ... import errors
from ...api.deps import CTX, DB
from ...models import StrataFivetran
from . import core as F

router = APIRouter(prefix="/strata/v1", tags=["strata fivetran"])
BASE = "/projects/{project_id}/fivetran"


def _project(db, ctx, project_id: str, level: int, action: str, *, production: bool = True):
    from ..pipelines.routes import _project as project

    return project(db, ctx, project_id, level, action, production=production)


def _state(db, proj) -> dict:
    return {"account": F.view(db.get(StrataFivetran, proj.id)), "default_region": F.DEFAULT_REGION,
            "sync_frequencies": F.SYNC_FREQUENCY}


def _record(db, proj, exc: errors.ControlPlaneError | None) -> None:
    from ... import clock

    row = db.get(StrataFivetran, proj.id)
    if row is None:
        return
    if exc is None:
        row.status, row.status_detail = "ok", None
    elif isinstance(exc, errors.Forbidden):
        row.status, row.status_detail = "error", exc.message[:300]
    row.checked_at = clock.now()


def _calling(db, ctx, proj, action: str, fn, **detail):
    """A Fivetran call: recorded on the account (a refused key), audited either way."""
    from ...authz import audit

    try:
        out = fn()
    except errors.ControlPlaneError as exc:
        db.rollback()
        _record(db, proj, exc)
        audit(db, ctx, action, tenant_id=proj.tenant_id, project_id=proj.id, result="error",
              reason=exc.message[:300], **detail)
        db.commit()
        raise
    _record(db, proj, None)
    audit(db, ctx, action, tenant_id=proj.tenant_id, project_id=proj.id, result="ok", **detail)
    db.commit()
    return out


@router.get(BASE)
def get_account(project_id: str, db: DB, ctx: CTX):
    from ...authz import VIEWER

    proj = _project(db, ctx, project_id, VIEWER, "project.read", production=False)
    return _state(db, proj)


class AccountIn(BaseModel):
    api_key: str = Field(min_length=8, max_length=200)
    api_secret: str = Field(min_length=8, max_length=200)

    def __repr__(self) -> str:
        return "AccountIn(...)"

    __str__ = __repr__


@router.put(BASE)
def put_account(project_id: str, body: AccountIn, request: Request, db: DB, ctx: CTX):
    from ...authz import OWNER, audit
    from ...keys import require_key

    proj = _project(db, ctx, project_id, OWNER, "project.update")
    require_key(db, proj.tenant_id)
    key, secret = body.api_key.strip(), body.api_secret.strip()
    if any(ord(c) < 33 for c in key + secret):
        raise errors.InvalidRequest("the API key or secret has spaces or control characters in it")
    F._limit(f"{proj.id}:connect", 10, 3600, "Fivetran sign-ins")
    db.commit()
    try:
        groups = F.C.Api(key, secret).groups()
    except errors.ControlPlaneError as exc:
        audit(db, ctx, "fivetran.connect", tenant_id=proj.tenant_id, project_id=proj.id, result="error",
              reason=exc.message[:300])
        db.commit()
        raise
    F.save_account(db, request.app.state.platform, proj, key, secret, ctx.principal_id)
    audit(db, ctx, "fivetran.connect", tenant_id=proj.tenant_id, project_id=proj.id, result="ok", groups=len(groups))
    db.commit()
    return {**_state(db, proj), "groups": groups}


@router.delete(BASE)
def delete_account(project_id: str, db: DB, ctx: CTX):
    from ...authz import OWNER, audit

    proj = _project(db, ctx, project_id, OWNER, "project.update")
    if not F.forget(db, proj.id):
        raise errors.NotFound("this project has no Fivetran account connected")
    audit(db, ctx, "fivetran.disconnect", tenant_id=proj.tenant_id, project_id=proj.id, result="ok")
    db.commit()
    return _state(db, proj)


@router.get(BASE + "/groups")
def groups(project_id: str, request: Request, db: DB, ctx: CTX):
    from ...authz import OWNER

    proj = _project(db, ctx, project_id, OWNER, "project.read")
    _, api = F.require(db, request.app.state.platform, proj)
    F._limit(f"{proj.id}:list", 30, 60, "Fivetran requests")
    db.commit()
    items = api.groups()
    return {"items": items}


class DestinationIn(BaseModel):
    region: str | None = Field(default=None, max_length=40)


@router.post(BASE + "/destination")
def setup_destination(project_id: str, body: DestinationIn, request: Request, db: DB, ctx: CTX):
    from ...authz import OWNER

    proj = _project(db, ctx, project_id, OWNER, "project.update")
    F._limit(f"{proj.id}:setup", 20, 3600, "Fivetran set-ups")
    platform = request.app.state.platform
    _calling(db, ctx, proj, "fivetran.destination.setup",
             lambda: F.setup_destination(db, platform, proj, body.region, ctx.principal_id), region=body.region)
    return _state(db, proj)


@router.post(BASE + "/destination:test")
def test_destination(project_id: str, request: Request, db: DB, ctx: CTX):
    from ...authz import OWNER

    proj = _project(db, ctx, project_id, OWNER, "project.update")
    F._limit(f"{proj.id}:setup", 20, 3600, "Fivetran set-ups")
    _calling(db, ctx, proj, "fivetran.destination.test",
             lambda: F.test_destination(db, request.app.state.platform, proj))
    return _state(db, proj)


@router.post(BASE + "/destination:rotate")
def rotate_destination(project_id: str, request: Request, db: DB, ctx: CTX):
    from ...authz import OWNER

    proj = _project(db, ctx, project_id, OWNER, "project.update")
    F._limit(f"{proj.id}:rotate", 10, 3600, "password rotations")
    _calling(db, ctx, proj, "fivetran.destination.rotate",
             lambda: F.rotate(db, request.app.state.platform, proj, "destination"))
    return _state(db, proj)


@router.delete(BASE + "/destination")
def remove_destination(project_id: str, request: Request, db: DB, ctx: CTX):
    from ...authz import OWNER

    proj = _project(db, ctx, project_id, OWNER, "project.update")
    _calling(db, ctx, proj, "fivetran.destination.remove",
             lambda: F.remove_destination(db, request.app.state.platform, proj))
    return _state(db, proj)


class SourceTable(BaseModel):
    schema_: str = Field(default="public", alias="schema", max_length=63)
    name: str = Field(max_length=63)


class SourceIn(BaseModel):
    group_id: str = Field(min_length=1, max_length=64)
    tables: list[SourceTable] = Field(min_length=1, max_length=50)
    schedule: str = "daily"
    schema_prefix: str | None = Field(default=None, max_length=40)
    region: str | None = Field(default=None, max_length=40)


@router.post(BASE + "/source", status_code=201)
def setup_source(project_id: str, body: SourceIn, request: Request, db: DB, ctx: CTX):
    from ...authz import OWNER
    from ..pipelines.core import pipeline_view

    proj = _project(db, ctx, project_id, OWNER, "project.update")
    F._limit(f"{proj.id}:setup", 20, 3600, "Fivetran set-ups")
    platform = request.app.state.platform
    tables = [{"schema": t.schema_, "name": t.name} for t in body.tables]
    _, p = _calling(db, ctx, proj, "fivetran.source.setup",
                    lambda: F.setup_source(db, platform, proj, request, group_id=body.group_id, tables=tables,
                                           schedule=body.schedule, schema_prefix=body.schema_prefix,
                                           region=body.region, by=ctx.principal_id),
                    group_id=body.group_id, tables=[f"{t['schema']}.{t['name']}" for t in tables],
                    schedule=body.schedule)
    return {**_state(db, proj), "pipeline": pipeline_view(p)}


@router.post(BASE + "/source:sync", status_code=202)
def sync_now(project_id: str, request: Request, db: DB, ctx: CTX):
    from ...authz import EDITOR, audit
    from ...models import StrataPipeline
    from ..pipelines import core as P

    proj = _project(db, ctx, project_id, EDITOR, "project.update")
    row = db.get(StrataFivetran, proj.id)
    pid = ((row.source or {}).get("pipeline_id") if row else None)
    p = db.get(StrataPipeline, pid) if pid else None
    if p is None:
        raise errors.NotFound("this project doesn't replicate to Fivetran")
    F._limit(f"{proj.id}:sync", 30, 3600, "Fivetran syncs")
    run, op = P.start_run(db, request.app.state.platform, p, "manual", ctx)
    audit(db, ctx, "fivetran.source.sync", tenant_id=proj.tenant_id, project_id=proj.id, result="submitted",
          run_id=run.id, operation_id=op.id)
    db.commit()
    return JSONResponse({"run": P.run_view(run), "operation_id": op.id}, status_code=202,
                        headers={"Operation-Id": op.id})


@router.post(BASE + "/source:rotate")
def rotate_source(project_id: str, request: Request, db: DB, ctx: CTX):
    from ...authz import OWNER

    proj = _project(db, ctx, project_id, OWNER, "project.update")
    F._limit(f"{proj.id}:rotate", 10, 3600, "password rotations")
    _calling(db, ctx, proj, "fivetran.source.rotate", lambda: F.rotate(db, request.app.state.platform, proj, "source"))
    return _state(db, proj)


@router.delete(BASE + "/source")
def remove_source(project_id: str, request: Request, db: DB, ctx: CTX):
    from ...authz import OWNER

    proj = _project(db, ctx, project_id, OWNER, "project.update")
    _calling(db, ctx, proj, "fivetran.source.remove", lambda: F.remove_source(db, request.app.state.platform, proj))
    return _state(db, proj)
