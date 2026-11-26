"""Elastic Compute in the dashboard: attach a Teradata Vantage system to a project's EC, check it,
and run Teradata SQL (strata/teradata does the work).

  GET    /strata/v1/projects/{id}/ec/teradata          the connection (never its password) and EC's state
  PUT    /strata/v1/projects/{id}/ec/teradata          attach or change it: owners; checked before it is saved
  DELETE /strata/v1/projects/{id}/ec/teradata          forget it: owners
  POST   /strata/v1/projects/{id}/ec/teradata:check    sign in and SELECT 1 now: editors
  POST   /strata/v1/projects/{id}/ec/teradata/query    {"query", "mode": "query" | "statement"}: editors

The connection and the queries reach production data, so an identity bound to a non-production
environment is refused all but the GET (TM-AI-2).
"""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

from .. import errors
from ..api.deps import CTX, DB
from . import teradata as TD

router = APIRouter(prefix="/strata/v1", tags=["strata"])


class TeradataIn(BaseModel):
    host: str = Field(min_length=1, max_length=253)
    port: int = TD.DEFAULT_PORT
    user: str = Field(min_length=1, max_length=128)
    password: str | None = Field(default=None, max_length=1024)  # omitted on a change: the stored one is kept
    database: str | None = Field(default=None, max_length=128)
    logmech: str = "TD2"
    sslmode: str = "PREFER"
    encryptdata: bool = True

    def __repr__(self) -> str:  # never the password, whatever prints this
        return f"TeradataIn(host={self.host!r}, port={self.port}, user={self.user!r})"

    __str__ = __repr__


class QueryIn(BaseModel):
    query: str = Field(min_length=1, max_length=TD.MAX_SQL)
    mode: Literal["query", "statement"] = "query"


def _project(db, ctx, project_id: str, level: int, action: str, *, production: bool = True):
    from ..api.projects import _project_for
    from .dataplane import require_production_scope

    proj = _project_for(db, ctx, project_id, level, action)
    if production:
        require_production_scope(db, ctx, proj, action)
    return proj


def _state(db, request: Request, proj) -> dict:
    from ..models import StrataTeradataConnection

    ec = TD.ec_service(db, proj.id)
    try:
        TD.driver()
        installed = True
    except errors.Unavailable:
        installed = False
    return {"ec": {"resource_id": ec.id, "state": ec.state} if ec is not None else None,
            "teradata": TD.view(db.get(StrataTeradataConnection, proj.id)), "tools": TD.availability(db, proj.id),
            "driver_installed": installed, "starter_query": "SELECT * FROM DBC.DBCInfoV"}


@router.get("/projects/{project_id}/ec/teradata")
def get_teradata(project_id: str, request: Request, db: DB, ctx: CTX):
    from ..authz import VIEWER

    proj = _project(db, ctx, project_id, VIEWER, "project.read", production=False)
    return _state(db, request, proj)


@router.put("/projects/{project_id}/ec/teradata")
def put_teradata(project_id: str, body: TeradataIn, request: Request, db: DB, ctx: CTX):
    """Attach (or change) the project's Teradata system. It must answer SELECT 1 before it is saved."""
    from ..authz import OWNER, audit
    from ..keys import require_key

    proj = _project(db, ctx, project_id, OWNER, "project.update")
    require_key(db, proj.tenant_id)
    cfg = TD.Config(host=body.host, port=body.port, user=body.user, database=body.database, logmech=body.logmech,
                    sslmode=body.sslmode, encryptdata=body.encryptdata).validated()
    platform = request.app.state.platform
    password = body.password or None
    if password is None:
        row, password = TD.load(db, platform, proj.id)
        if row is None:
            raise errors.InvalidRequest("password is required")
    db.commit()  # no transaction held open while the check signs in
    try:
        TD.check(cfg, password, allow_private=platform.settings.allow_private_webhooks)
    except errors.ControlPlaneError as exc:
        audit(db, ctx, "ec.teradata.attach", tenant_id=proj.tenant_id, project_id=proj.id, result="error",
              host=cfg.host, port=cfg.port, reason=exc.message[:300])
        db.commit()
        raise
    row = TD.save(db, platform, proj, cfg, body.password or None, ctx.principal_id)
    TD.record_check(row, None)
    audit(db, ctx, "ec.teradata.attach", tenant_id=proj.tenant_id, project_id=proj.id, result="ok", host=cfg.host,
          port=cfg.port, user=cfg.user, password_changed=bool(body.password))
    db.commit()
    return _state(db, request, proj)


@router.delete("/projects/{project_id}/ec/teradata")
def delete_teradata(project_id: str, request: Request, db: DB, ctx: CTX):
    from ..authz import OWNER, audit

    proj = _project(db, ctx, project_id, OWNER, "project.update")
    if not TD.remove(db, proj.id):
        raise errors.NotFound("no Teradata system is attached to this project")
    audit(db, ctx, "ec.teradata.detach", tenant_id=proj.tenant_id, project_id=proj.id, result="ok")
    db.commit()
    return _state(db, request, proj)


@router.post("/projects/{project_id}/ec/teradata:check")
def check_teradata(project_id: str, request: Request, db: DB, ctx: CTX):
    from ..authz import EDITOR

    proj = _project(db, ctx, project_id, EDITOR, "project.read")
    platform = request.app.state.platform
    row, password = TD.load(db, platform, proj.id)
    if row is None:
        raise errors.NotFound("no Teradata system is attached to this project",
                              next_step="An owner connects one on the Engines page.")
    cfg = TD.Config.of(row)
    db.commit()
    err = None
    try:
        TD.check(cfg, password, allow_private=platform.settings.allow_private_webhooks)
    except errors.ControlPlaneError as exc:
        err = exc.message
    row = db.get(type(row), proj.id)
    if row is not None:
        TD.record_check(row, err)
        db.commit()
    return {**_state(db, request, proj), "ok": err is None, "error": err}


@router.post("/projects/{project_id}/ec/teradata/query")
def query_teradata(project_id: str, body: QueryIn, request: Request, db: DB, ctx: CTX):
    """Teradata SQL from the dashboard's runner: read-only unless `mode` is "statement"."""
    from ..authz import EDITOR, audit

    proj = _project(db, ctx, project_id, EDITOR, "project.read")
    if TD.availability(db, proj.id) != "on":
        raise errors.Conflict("no Teradata system is attached to this project's Elastic Compute",
                              next_step="Enable Elastic Compute and connect a Teradata system on the Engines page.")
    row, password = TD.load(db, request.app.state.platform, proj.id)
    write = body.mode == "statement"
    if write:
        from .tools import sql_digest

        audit(db, ctx, "ec.teradata.statement", tenant_id=proj.tenant_id, project_id=proj.id, result="submitted",
              **sql_digest(body.query))
    db.commit()
    t = TD.Target(request, proj, TD.Config.of(row), password, "dashboard")
    return t.run("dashboard_" + body.mode, body.query, read_only=not write, max_rows=TD.MAX_ROWS)
