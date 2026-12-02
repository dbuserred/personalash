"""Elastic Compute in the dashboard: attach a Teradata Database system to a project's EC, check it,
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

import json
from typing import Literal

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

from .. import errors
from ..api.deps import CTX, DB
from . import teradata as TD

router = APIRouter(prefix="/strata/v1", tags=["strata"])


class TeradataIn(BaseModel):
    host: str | None = Field(default=None, max_length=253)  # the native driver's host
    port: int = TD.DEFAULT_PORT
    user: str | None = Field(default=None, max_length=128)
    password: str | None = Field(default=None, max_length=1024)  # omitted on a change: the stored one is kept
    database: str | None = Field(default=None, max_length=128)
    logmech: str = "TD2"
    sslmode: str = "PREFER"
    encryptdata: bool = True
    # The Query Service instead of the driver (strata/teradata/qs.py, docs/teradata-apis.md).
    method: Literal["native", "query_service"] = "native"
    base_url: str | None = Field(default=None, max_length=300)
    system: str | None = Field(default=None, max_length=64)
    auth: Literal["basic", "bearer", "lake"] = "basic"
    tls: Literal["verify", "ca", "unverified"] = "verify"
    ca_pem: str | None = Field(default=None, max_length=20_000)
    token: str | None = Field(default=None, max_length=8192)         # bearer
    pat: str | None = Field(default=None, max_length=2000)           # VantageCloud Lake ...
    private_key: str | None = Field(default=None, max_length=10_000)
    org_id: str | None = Field(default=None, max_length=64)
    key_id: str | None = Field(default=None, max_length=64)

    def __repr__(self) -> str:  # never the password, token or key, whatever prints this
        return f"TeradataIn(method={self.method!r}, host={self.host!r}, port={self.port}, user={self.user!r})"

    def config(self, keep_env: str | None = None) -> "TD.Config":
        if self.method == "query_service":
            return TD.Config(host=self.base_url or "", system=self.system or "local", method="query_service",
                             auth=self.auth, tls=self.tls, ca_pem=self.ca_pem, user=self.user or "",
                             database=self.database, logmech=self.logmech, org_id=self.org_id, key_id=self.key_id,
                             cloud_env=keep_env).validated()
        if not (self.host or "").strip():
            raise errors.InvalidRequest("host is required")
        return TD.Config(host=self.host, port=self.port, user=self.user or "", database=self.database,
                         logmech=self.logmech, sslmode=self.sslmode, encryptdata=self.encryptdata,
                         cloud_env=keep_env).validated()

    def secret(self) -> str | None:
        """The secret this connection signs in with, if the request carries one."""
        if self.method == "query_service" and self.auth == "bearer":
            return self.token or None
        if self.method == "query_service" and self.auth == "lake":
            if not (self.pat or self.private_key):
                return None
            from .teradata import qs

            return json.dumps(qs.check_lake_secret(json.dumps({"pat": self.pat or "",
                                                               "private_key": self.private_key or ""})))
        return self.password or None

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


def _sign_in(cfg: "TD.Config") -> tuple:
    return cfg.method, cfg.auth if cfg.method == "query_service" else ""


def _destination(cfg: "TD.Config") -> tuple:
    """Where a stored secret would be sent: the host and port (the native driver), and for the
    Query Service its URL path and TLS verification too."""
    if cfg.method == "query_service":
        return cfg.method, cfg.host.lower(), cfg.port, cfg.path, cfg.tls, cfg.ca_pem or ""
    return cfg.method, cfg.host.lower(), cfg.port


@router.put("/projects/{project_id}/ec/teradata")
def put_teradata(project_id: str, body: TeradataIn, request: Request, db: DB, ctx: CTX):
    """Attach (or change) the project's Teradata system. It must answer SELECT 1 before it is saved."""
    from ..authz import OWNER, audit
    from ..keys import require_key

    proj = _project(db, ctx, project_id, OWNER, "project.update")
    require_key(db, proj.tenant_id)
    from ..models import StrataTeradataConnection

    platform = request.app.state.platform
    old = db.get(StrataTeradataConnection, proj.id)
    old_cfg = TD.Config.of(old) if old is not None else None
    cfg = body.config()
    if old_cfg is not None and old_cfg.cloud_env and (old_cfg.host, old_cfg.method) == (cfg.host, cfg.method):
        cfg = body.config(keep_env=old_cfg.cloud_env)  # still the cloud account's environment
    password = body.secret()
    if password is None:
        # The stored secret is kept only for the same kind of sign-in (a password is never sent as
        # a token, nor a token as a password) and the same destination: it is never sent to a new
        # host, port or Query Service URL, nor over weaker TLS (as Enterprise MCP's stored token).
        required = {"bearer": "token is required", "lake": "pat and private_key are required"} \
            .get(cfg.auth if cfg.method == "query_service" else "", "password is required")
        if old_cfg is None or _sign_in(old_cfg) != _sign_in(cfg):
            raise errors.InvalidRequest(required)
        if _destination(old_cfg) != _destination(cfg):
            raise errors.InvalidRequest(f"{required} (the destination changed)",
                                        next_step="Enter the secret again for the new destination.")
        _, password = TD.load(db, platform, proj.id)
    db.commit()  # no transaction held open while the check signs in
    try:
        TD.check(cfg, password, allow_private=platform.settings.allow_private_webhooks)
    except errors.ControlPlaneError as exc:
        audit(db, ctx, "ec.teradata.attach", tenant_id=proj.tenant_id, project_id=proj.id, result="error",
              host=cfg.host, port=cfg.port, reason=exc.message[:300])
        db.commit()
        raise
    row = TD.save(db, platform, proj, cfg, body.secret(), ctx.principal_id)
    TD.record_check(row, None)
    audit(db, ctx, "ec.teradata.attach", tenant_id=proj.tenant_id, project_id=proj.id, result="ok", host=cfg.host,
          port=cfg.port, user=cfg.user, password_changed=bool(body.secret()), method=cfg.method,
          **({"auth": cfg.auth, "tls": cfg.tls} if cfg.method == "query_service" else {}))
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
    from ..iam.enforce import check as iam_check

    # The organization's IAM policies decide this like the teradata_* tools at the MCP server and in
    # the assistant (strata:QueryTeradata, strata:ExecuteTeradataStatement): TM-OAUTHAI-2.
    iam_check(db, ctx, "ec.teradata.statement" if body.mode == "statement" else "ec.teradata.query",
              tenant_id=proj.tenant_id, project_id=proj.id)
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
    try:
        return t.run("dashboard_" + body.mode, body.query, read_only=not write, max_rows=TD.MAX_ROWS)
    finally:
        t.close()


# The Teradata cloud account's routes (strata/teradata/cloud_routes.py) and its operations' workflows.
from .teradata.cloud_routes import router as _cloud_router  # noqa: E402

router.include_router(_cloud_router)

# Teradata Enterprise MCP (strata/teradata/emcp_routes.py).
from .teradata.emcp_routes import router as _emcp_router  # noqa: E402

router.include_router(_emcp_router)
