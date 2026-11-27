"""The Teradata cloud account's API (strata/teradata/cloud.py), under the project's Elastic Compute:

  GET    /strata/v1/projects/{id}/ec/teradata/cloud                          the account (never its token): viewers
  PUT    .../cloud                    {token, auto_start?} connect or replace the token, checked first: owners
  PATCH  .../cloud                    {auto_start}: owners
  DELETE .../cloud                    forget the account (the attached system stays): owners
  GET    .../cloud/environments       the account's environments: editors
  POST   .../cloud/environments       {name, region, password} create one (a person's request, never
                                      automatic): owners
  POST   .../cloud/environments/{name}:start | :stop    an operation: editors
  POST   .../cloud/environments/{name}:use   attach it as the project's Teradata system: owners

Every route but the GET of the account calls require_production_scope (the account reaches the
same production system as the attached connection, TM-EC-4), and every change is audited.
"""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from ... import errors
from ...api.deps import CTX, DB, IdemKey
from . import cloud as C

router = APIRouter()
BASE = "/projects/{project_id}/ec/teradata/cloud"


def _project(db, ctx, project_id: str, level: int, action: str, *, production: bool = True):
    from ...api.projects import _project_for
    from ..dataplane import require_production_scope

    proj = _project_for(db, ctx, project_id, level, action)
    if production:
        require_production_scope(db, ctx, proj, action)
    return proj


def _account(db, request: Request, proj):
    row, token = C.load(db, request.app.state.platform, proj.id)
    if row is None:
        raise errors.NotFound("this project has no Teradata cloud account connected",
                              next_step="An owner connects one on the Engines page (Elastic Compute, Connect "
                                        "Teradata cloud).")
    return row, token


def _attached(db, proj) -> str | None:
    from ...models import StrataTeradataConnection

    row = db.get(StrataTeradataConnection, proj.id)
    return (row.params or {}).get("cloud_env") if row is not None else None


def _state(db, proj) -> dict:
    from ...models import StrataTeradataCloudAccount

    return {"account": C.view(db.get(StrataTeradataCloudAccount, proj.id)), "provider": C.PROVIDER,
            "attached_environment": _attached(db, proj), "default_region": C.DEFAULT_REGION}


def _record(db, proj, err: str | None) -> None:
    from ...models import StrataTeradataCloudAccount

    row = db.get(StrataTeradataCloudAccount, proj.id)
    if row is not None:
        C.record(row, err)


def _calling(db, proj, fn):
    """A cloud API call with no transaction held open; a refused token is recorded on the account."""
    db.commit()
    try:
        out = fn()
    except errors.Forbidden as exc:
        _record(db, proj, exc.message)
        db.commit()
        raise
    return out


@router.get(BASE)
def get_cloud(project_id: str, db: DB, ctx: CTX):
    from ...authz import VIEWER

    proj = _project(db, ctx, project_id, VIEWER, "project.read", production=False)
    return _state(db, proj)


class AccountIn(BaseModel):
    token: str = Field(min_length=8, max_length=C.MAX_TOKEN)
    auto_start: bool | None = None

    def __repr__(self) -> str:
        return f"AccountIn(auto_start={self.auto_start!r})"

    __str__ = __repr__


@router.put(BASE)
def put_cloud(project_id: str, body: AccountIn, request: Request, db: DB, ctx: CTX):
    """Connect (or replace) the account's API token. It must list the account's environments first."""
    from ...authz import OWNER, audit
    from ...keys import require_key

    proj = _project(db, ctx, project_id, OWNER, "project.update")
    require_key(db, proj.tenant_id)
    token = body.token.strip()
    if any(ord(c) < 33 for c in token):
        raise errors.InvalidRequest("the API token has spaces or control characters in it")
    C.limit(f"{proj.id}:list", C.LIST_PER_MINUTE, 60, "Teradata cloud requests")
    db.commit()
    try:
        envs = C.Api(token).list()
    except errors.ControlPlaneError as exc:
        audit(db, ctx, "ec.teradata.cloud.connect", tenant_id=proj.tenant_id, project_id=proj.id, result="error",
              provider=C.PROVIDER, reason=exc.message[:300])
        db.commit()
        raise
    C.save(db, request.app.state.platform, proj, token, ctx.principal_id, body.auto_start)
    audit(db, ctx, "ec.teradata.cloud.connect", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
          provider=C.PROVIDER, environments=len(envs), auto_start=bool(body.auto_start))
    db.commit()
    return {**_state(db, proj), "environments": [C.env_view(e) for e in envs]}


class AccountPatch(BaseModel):
    auto_start: bool


@router.patch(BASE)
def patch_cloud(project_id: str, body: AccountPatch, db: DB, ctx: CTX):
    from ...authz import OWNER, audit
    from ...models import StrataTeradataCloudAccount

    proj = _project(db, ctx, project_id, OWNER, "project.update")
    row = db.get(StrataTeradataCloudAccount, proj.id)
    if row is None:
        raise errors.NotFound("this project has no Teradata cloud account connected")
    row.auto_start = body.auto_start
    audit(db, ctx, "ec.teradata.cloud.update", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
          auto_start=body.auto_start)
    db.commit()
    return _state(db, proj)


@router.delete(BASE)
def delete_cloud(project_id: str, db: DB, ctx: CTX):
    from ...authz import OWNER, audit

    proj = _project(db, ctx, project_id, OWNER, "project.update")
    if not C.remove(db, proj.id):
        raise errors.NotFound("this project has no Teradata cloud account connected")
    audit(db, ctx, "ec.teradata.cloud.disconnect", tenant_id=proj.tenant_id, project_id=proj.id, result="ok")
    db.commit()
    return _state(db, proj)


@router.get(BASE + "/environments")
def list_environments(project_id: str, request: Request, db: DB, ctx: CTX):
    from ...authz import EDITOR

    proj = _project(db, ctx, project_id, EDITOR, "project.read")
    _, token = _account(db, request, proj)
    C.limit(f"{proj.id}:list", C.LIST_PER_MINUTE, 60, "Teradata cloud requests")
    envs = _calling(db, proj, lambda: C.Api(token).list())
    _record(db, proj, None)
    db.commit()
    return {**_state(db, proj), "items": [C.env_view(e) for e in envs]}


class CreateIn(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    region: str = Field(default=C.DEFAULT_REGION, max_length=32)
    password: str = Field(min_length=8, max_length=128)

    def __repr__(self) -> str:
        return f"CreateIn(name={self.name!r}, region={self.region!r})"

    __str__ = __repr__


@router.post(BASE + "/environments", status_code=201)
def create_environment(project_id: str, body: CreateIn, request: Request, db: DB, ctx: CTX):
    """Create an environment in the customer's account: only when a person asks, at most a few a
    day per project; the account's own limits are ClearScape's to enforce, and its refusal is shown.
    The password goes to ClearScape only (it becomes dbc's and demo_user's): Strata keeps it only if
    the environment is attached later, as that connection's password."""
    from ...authz import OWNER, audit

    proj = _project(db, ctx, project_id, OWNER, "project.update")
    _, token = _account(db, request, proj)
    C.check_name(body.name)
    if not C.REGION.match(body.region):
        raise errors.InvalidRequest("region must be a ClearScape region name, like us-central")
    C.limit(f"{proj.id}:create", C.CREATE_PER_DAY, 86400, "environments created")
    try:
        env = _calling(db, proj, lambda: C.Api(token).create(body.name, body.region, body.password))
    except errors.ControlPlaneError as exc:
        audit(db, ctx, "ec.teradata.environment.create", tenant_id=proj.tenant_id, project_id=proj.id,
              result="error", environment=body.name, region=body.region, reason=exc.message[:300])
        db.commit()
        raise
    audit(db, ctx, "ec.teradata.environment.create", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
          environment=body.name, region=body.region)
    db.commit()
    return {"environment": C.env_view(env)}


def _start_stop(project_id: str, name: str, action: str, request: Request, db, ctx, key: str | None):
    from ...api.common import objects_for
    from ...api.views import mutation
    from ...authz import EDITOR

    proj = _project(db, ctx, project_id, EDITOR, "project.update")
    _account(db, request, proj)
    op, replayed = C.submit(db, ctx, request.app.state.platform, proj, name, action, key=key, trigger="api")
    db.commit()
    return JSONResponse(mutation(db, op, replayed, **objects_for(db, op)), status_code=200 if replayed else 202,
                        headers={"Operation-Id": op.id})


@router.post(BASE + "/environments/{name}:start", status_code=202)
def start_environment(project_id: str, name: str, request: Request, db: DB, ctx: CTX, key: IdemKey = None):
    return _start_stop(project_id, name, "start", request, db, ctx, key)


@router.post(BASE + "/environments/{name}:stop", status_code=202)
def stop_environment(project_id: str, name: str, request: Request, db: DB, ctx: CTX, key: IdemKey = None):
    return _start_stop(project_id, name, "stop", request, db, ctx, key)


class UseIn(BaseModel):
    method: Literal["native", "query_service"] = "native"
    user: str = Field(default="demo_user", min_length=1, max_length=128)
    password: str | None = Field(default=None, max_length=1024)
    database: str | None = Field(default=None, max_length=128)
    sslmode: str = "PREFER"
    tls: Literal["verify", "ca", "unverified"] = "verify"
    ca_pem: str | None = Field(default=None, max_length=20_000)

    def __repr__(self) -> str:
        return f"UseIn(method={self.method!r}, user={self.user!r})"

    __str__ = __repr__


@router.post(BASE + "/environments/{name}:use")
def use_environment(project_id: str, name: str, body: UseIn, request: Request, db: DB, ctx: CTX):
    """Attach the environment as the project's Teradata system: its host from the API (checked),
    the user and password from the person (the stored password is kept when none is given and a
    system is already attached). Signs in with SELECT 1 before anything is saved."""
    from ...authz import OWNER, audit
    from ...keys import require_key
    from .. import teradata as TD
    from ..ec import _state as ec_state

    proj = _project(db, ctx, project_id, OWNER, "project.update")
    require_key(db, proj.tenant_id)
    _, token = _account(db, request, proj)
    C.check_name(name)
    env = _calling(db, proj, lambda: C.Api(token).get(name))
    v = C.env_view(env)
    if v["name"] and v["name"] != name:
        raise errors.Conflict("ClearScape Analytics Experience answered with a different environment")
    if not v["ready"]:
        raise errors.Conflict(f"the environment {name} is {v['state'].lower()}: start it first",
                              td_environment=name, environment_state=v["state"],
                              next_step=f"Start it, wait for RUNNING, then use it (`teradata env start {name}`).")
    if v["host"] is None:
        raise errors.Conflict("ClearScape Analytics Experience gave no host name Strata can use for this environment",
                              next_step="Connect it by hand on the Engines page with the host shown in ClearScape.")
    if body.method == "query_service":
        cfg = TD.Config(host=f"https://{v['host']}:1443", system="local", method="query_service", auth="basic",
                        tls=body.tls, ca_pem=body.ca_pem, user=body.user, database=body.database,
                        cloud_env=name).validated()
    else:
        cfg = TD.Config(host=v["host"], port=TD.DEFAULT_PORT, user=body.user, database=body.database,
                        sslmode=body.sslmode, cloud_env=name).validated()
    platform = request.app.state.platform
    password = body.password or None
    if password is None:
        row, password = TD.load(db, platform, proj.id)
        if row is None or (TD.Config.of(row).method == "query_service" and TD.Config.of(row).auth != "basic"):
            raise errors.InvalidRequest("password is required: the database password chosen when the environment "
                                        "was created", next_step="Enter it on the Engines page.")
    db.commit()
    try:
        TD.check(cfg, password, allow_private=platform.settings.allow_private_webhooks)
    except errors.ControlPlaneError as exc:
        audit(db, ctx, "ec.teradata.attach", tenant_id=proj.tenant_id, project_id=proj.id, result="error",
              host=cfg.host, port=cfg.port, environment=name, method=cfg.method, reason=exc.message[:300])
        db.commit()
        raise
    row = TD.save(db, platform, proj, cfg, body.password or None, ctx.principal_id)
    TD.record_check(row, None)
    audit(db, ctx, "ec.teradata.attach", tenant_id=proj.tenant_id, project_id=proj.id, result="ok", host=cfg.host,
          port=cfg.port, user=cfg.user, environment=name, method=cfg.method, password_changed=bool(body.password))
    db.commit()
    return {**ec_state(db, request, proj), "cloud": _state(db, proj)}
