from __future__ import annotations

import re
from typing import Callable

from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import errors
from ..authz import Ctx
from ..models import Environment, Operation, Project, Resource, Tenant, Workspace
from ..operations import commit_or_replay, find_replay, submit
from .views import mutation, project_view, resource_view

SLUG = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


def check_name(name: str, what: str = "name") -> None:
    if not SLUG.match(name or ""):
        raise errors.InvalidRequest(f"{what} must be 1-63 lowercase letters, digits or hyphens",
                                    next_step="Choose another name.")


def objects_for(db: Session, op: Operation) -> dict:
    """The objects an operation's answer carries, the first time and on an idempotent replay. Only
    while they belong to the operation's tenant: a replay after the project moved to another tenant
    (PRJ-07) must not show the old owner the project as it now is (its new publishable key, the
    destination's workspace), nor show a destination the project before it is its own."""
    def own(obj) -> bool:
        return obj is not None and (op.tenant_id is None or obj.tenant_id == op.tenant_id)

    out = {}
    if op.project_id:
        p = db.get(Project, op.project_id)
        if own(p):
            out["project"] = project_view(db, p)
    if op.resource_id:
        r = db.get(Resource, op.resource_id)
        if own(r):
            out["resource"] = resource_view(r)
    if op.type == "environment.create" and op.request.get("environment_id"):
        env = db.get(Environment, op.request["environment_id"])
        if own(env):
            out["environment"] = environment_summary(env)
    return out


def environment_summary(env: Environment) -> dict:
    """What creating an environment answers with, the first time and on an idempotent replay."""
    return {"id": env.id, "name": env.name, "tier": env.tier, "limits": env.limits, "state": env.state}


def replay(db: Session, *, tenant_scope: str, scope_id: str, key: str | None, type: str,
           request: dict) -> JSONResponse | None:
    op = find_replay(db, tenant_scope=tenant_scope, scope_id=scope_id, key=key, type=type, request=request)
    if op is None:
        return None
    return JSONResponse(mutation(db, op, True, **objects_for(db, op)), status_code=200,
                        headers={"Operation-Id": op.id, "Idempotent-Replayed": "true"})


def conflict_or_replay(db: Session, conflict: errors.ControlPlaneError, *, tenant_scope: str, scope_id: str,
                       key: str | None, type: str, request: dict) -> JSONResponse:
    """A name conflict on create may be the same request racing itself under one idempotency key
    (API-02). If so, return the operation that won; otherwise it really is a conflict."""
    db.rollback()
    won = replay(db, tenant_scope=tenant_scope, scope_id=scope_id, key=key, type=type, request=request)
    if won is not None:
        return won
    raise conflict


def accept(db: Session, ctx: Ctx, platform, *, type: str, tenant_id: str, scope_id: str, request: dict,
           key: str | None, workspace_id: str | None = None, project_id: str | None = None,
           resource_id: str | None = None, estimate: dict | None = None, requires_approval: bool = False,
           extra: Callable[[Operation], dict] | None = None, params: dict | None = None) -> JSONResponse:
    _check_concurrency(db, tenant_id)
    op = submit(db, ctx, type=type, tenant_id=tenant_id, scope_id=scope_id, request=request,
                ttl_hours=platform.settings.idempotency_ttl_hours, workspace_id=workspace_id,
                project_id=project_id, resource_id=resource_id, idempotency_key=key, estimate=estimate,
                requires_approval=requires_approval, params=params)
    won = commit_or_replay(db, tenant_scope=tenant_id, scope_id=scope_id, key=key, type=type, request=request)
    if won is not None:
        return JSONResponse(mutation(db, won, True, **objects_for(db, won)), status_code=200,
                            headers={"Operation-Id": won.id, "Idempotent-Replayed": "true"})
    body = mutation(db, op, False, **{**objects_for(db, op), **(extra(op) if extra else {})})
    if op.state == "awaiting_approval":
        body["message"] = "This action requires approval by the delegating person or a project owner."
    return JSONResponse(body, status_code=202, headers={"Operation-Id": op.id})


def _check_concurrency(db: Session, tenant_id: str) -> None:
    """LIM-01: concurrent operations per tenant. Refused before acceptance, so the idempotency key
    is not consumed and the same request can be retried."""
    from ..limits import check, count_live, override
    from ..metering import tenant_plan

    t = db.get(Tenant, tenant_id)
    if t is None:
        return
    plan = tenant_plan(t)
    in_flight = count_live(db, Operation, Operation.tenant_id == tenant_id,
                           Operation.state.in_(("accepted", "running", "awaiting_approval")),
                           Operation.trigger == "api")
    check(in_flight, override(t, "max_concurrent_operations", plan.max_concurrent_operations),
          name="concurrent_operations", scope=f"tenant:{tenant_id}", plan=plan.name)


def needs_approval(ctx: Ctx, project: Project | None, action: str) -> bool:
    return bool(ctx.is_delegated and project is not None and action in project.policy.get("require_approval", []))


def get_project(db: Session, project_id: str) -> Project:
    p = db.get(Project, project_id)
    if p is None or p.deleted_at is not None:
        raise errors.NotFound("not found")
    return p


def get_tenant(db: Session, tenant_id: str) -> Tenant:
    t = db.get(Tenant, tenant_id)
    if t is None or t.state == "deleted":
        raise errors.NotFound("not found")
    return t


def get_workspace(db: Session, workspace_id: str) -> Workspace:
    w = db.get(Workspace, workspace_id)
    if w is None:
        raise errors.NotFound("not found")
    return w


def get_resource(db: Session, project: Project, rid: str, *, include_deleted: bool = False,
                 ctx: Ctx | None = None) -> Resource:
    r = db.get(Resource, rid)
    if r is None or r.project_id != project.id or (r.deleted_at is not None and not include_deleted):
        raise errors.NotFound("not found")
    if ctx is not None and not in_environment(ctx, r):
        raise errors.NotFound("not found")  # PRJ-06: another environment's resources are invisible
    return r


def in_environment(ctx: Ctx, r) -> bool:
    """An environment-bound identity reaches only its environment's resources."""
    return not ctx.environment_id or getattr(r, "environment_id", None) == ctx.environment_id


def require_tenant_ready(t: Tenant) -> None:
    from sqlalchemy.orm import object_session

    from ..keys import require_key

    db = object_session(t)
    if db is not None:
        require_key(db, t.id)  # CMP-02
    if t.state != "ready":
        # TEN-04: a partly onboarded tenant cannot create resources.
        raise errors.Conflict(f"tenant is {t.state}", scope=t.id,
                              next_step="Wait for onboarding to complete." if t.state == "onboarding"
                              else "Resolve the tenant's state with your administrator.")


def live(db: Session, model, *conds):
    return list(db.scalars(select(model).where(*conds)))
