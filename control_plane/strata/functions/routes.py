"""The Functions API: /strata/v1/projects/{id}/functions (organization token).

  GET    .../functions                      the AWS connection's state, the functions, the templates (viewers)
  POST   .../functions                      create from a template (or your code) and deploy (editors)
  GET    .../functions/{name}               one function, with its code (viewers)
  PATCH  .../functions/{name}               change code, environment, URL, schedule... and deploy (editors)
  POST   .../functions/{name}:deploy        deploy again as it is (editors), e.g. after updating the stack
  DELETE .../functions/{name}               delete it in AWS, then here (editors)
  POST   .../functions/{name}:invoke        invoke once with a JSON payload (editors; strata:InvokeFunction)
  GET    .../functions/{name}/logs          CloudWatch Logs, the last N minutes, paged (editors; strata:ReadFunctionLogs)

Deploys and deletes are operations (strata.function.deploy / .delete): the reply is 202 with the
operation, which normally has already finished. Owners only: the service_role key, a public URL.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import select

from ...api.deps import CTX, DB
from ...models import StrataFunction
from . import core as F
from . import service as S
from . import templates as TPL

router = APIRouter(prefix="/strata/v1", tags=["strata"])


def _settings(request: Request):
    return request.app.state.platform.settings


@router.get("/projects/{project_id}/functions")
def list_functions(project_id: str, request: Request, db: DB, ctx: CTX):
    from ...authz import VIEWER
    from .workflow import resume

    proj = S.project(db, ctx, project_id, VIEWER, "project.read", production=False)
    if _settings(request).aws_trust_principal_arn:
        db.commit()
        if resume(request.app.state.platform, proj.id):
            db.expire_all()
    fns = list(db.scalars(select(StrataFunction).where(StrataFunction.project_id == proj.id)
                          .order_by(StrataFunction.created_at)))
    return {"aws": S.aws_status(request, db, proj), "functions": [S.view(db, f) for f in fns],
            "templates": TPL.catalog(),
            "runtimes": [{"id": k, "label": v[2], "handler": v[1], "file": v[0]} for k, v in TPL.RUNTIMES.items()],
            "limits": {"functions": S.MAX_FUNCTIONS, "source_bytes": F.MAX_SOURCE_BYTES,
                       "payload_bytes": F.MAX_PAYLOAD, "result_bytes": F.MAX_RESULT,
                       "log_minutes": F.MAX_LOG_MINUTES, "log_events": F.MAX_LOG_EVENTS,
                       "memory_mb": list(F.MEMORY), "timeout_s": list(F.TIMEOUT)},
            "can_own": S.is_owner(db, ctx, proj), "mask": S.MASK}


@router.get("/projects/{project_id}/functions/{name}")
def get_function(project_id: str, name: str, request: Request, db: DB, ctx: CTX):
    from ...authz import VIEWER

    proj = S.project(db, ctx, project_id, VIEWER, "project.read", production=False)
    return S.view(db, S.get(db, proj, name), source=True)


class CreateIn(BaseModel):
    name: str = Field(min_length=1, max_length=40)
    template: str = Field(default="hello", max_length=16)
    runtime: str = Field(default="nodejs22.x", max_length=16)
    source: str | None = Field(default=None, max_length=F.MAX_SOURCE_BYTES + 1)
    env: dict[str, str] | None = None
    service_role: bool = False
    url_auth: str | None = Field(default=None, pattern=r"^(AWS_IAM|NONE)$")
    schedule: str | None = Field(default=None, max_length=100)
    memory_mb: int = 128
    timeout_s: int = 10
    region: str | None = Field(default=None, max_length=32)


def _accepted(db, fn, op) -> JSONResponse:
    return JSONResponse({"function": S.view(db, fn, source=True) if fn is not None else None,
                         "operation": S.op_view(op)}, status_code=202,
                        headers={"Operation-Id": op.id} if op is not None else None)


@router.post("/projects/{project_id}/functions", status_code=202)
def create_function(project_id: str, body: CreateIn, request: Request, db: DB, ctx: CTX):
    from ...authz import EDITOR

    from ..aws.routes import _enabled

    _enabled(request)
    proj = S.project(db, ctx, project_id, EDITOR, "project.update")
    fn, op = S.create(request, db, ctx, proj, body.model_dump())
    return _accepted(db, db.get(StrataFunction, fn.id), op)


class UpdateIn(BaseModel):
    source: str | None = Field(default=None, max_length=F.MAX_SOURCE_BYTES + 1)
    env: dict[str, str] | None = None
    service_role: bool | None = None
    url_auth: str | None = Field(default=None, pattern=r"^(AWS_IAM|NONE)$")
    schedule: str | None = Field(default=None, max_length=100)
    memory_mb: int | None = None
    timeout_s: int | None = None


@router.patch("/projects/{project_id}/functions/{name}", status_code=202)
def update_function(project_id: str, name: str, body: UpdateIn, request: Request, db: DB, ctx: CTX):
    """Only the fields sent change; url_auth or schedule sent as null removes the URL or schedule."""
    from ...authz import EDITOR

    from ..aws.routes import _enabled

    _enabled(request)
    proj = S.project(db, ctx, project_id, EDITOR, "project.update")
    fn = S.get(db, proj, name)
    fields: dict[str, Any] = {k: getattr(body, k) for k in body.model_fields_set}
    op = S.update(request, db, ctx, proj, fn, fields)
    return _accepted(db, db.get(StrataFunction, fn.id), op)


@router.post("/projects/{project_id}/functions/{name}:deploy", status_code=202)
def deploy_function(project_id: str, name: str, request: Request, db: DB, ctx: CTX):
    from ...authz import EDITOR

    from ..aws.routes import _enabled

    _enabled(request)
    proj = S.project(db, ctx, project_id, EDITOR, "project.update")
    fn = S.get(db, proj, name)
    op = S.update(request, db, ctx, proj, fn, {})
    return _accepted(db, db.get(StrataFunction, fn.id), op)


@router.delete("/projects/{project_id}/functions/{name}", status_code=202)
def delete_function(project_id: str, name: str, request: Request, db: DB, ctx: CTX):
    from ...authz import EDITOR

    proj = S.project(db, ctx, project_id, EDITOR, "project.update")
    fn = S.get(db, proj, name)
    fid = fn.id
    op = S.delete(request, db, ctx, proj, fn)
    return _accepted(db, db.get(StrataFunction, fid), op)


class InvokeIn(BaseModel):
    payload: Any = None


@router.post("/projects/{project_id}/functions/{name}:invoke")
def invoke_function(project_id: str, name: str, body: InvokeIn, request: Request, db: DB, ctx: CTX):
    from ...authz import EDITOR

    from ..aws.routes import _enabled

    _enabled(request)
    # Runs code in the customer's AWS account: strata:InvokeFunction, never a read (TM-IAM-12).
    proj = S.project(db, ctx, project_id, EDITOR, "functions.invoke")
    return S.invoke(request, db, ctx, proj, S.get(db, proj, name), body.payload)


@router.get("/projects/{project_id}/functions/{name}/logs")
def function_logs(project_id: str, name: str, request: Request, db: DB, ctx: CTX, minutes: int = 60,
                  limit: int = 100, next_token: str | None = None, start_ms: int | None = None):
    from ...authz import EDITOR

    from ..aws.routes import _enabled

    _enabled(request)
    proj = S.project(db, ctx, project_id, EDITOR, "functions.logs")  # strata:ReadFunctionLogs
    return S.logs(request, db, ctx, proj, S.get(db, proj, name), minutes=minutes, limit_n=limit,
                  next_token=next_token, start_ms=start_ms)
