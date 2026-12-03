"""Projects, services, entities/branches/endpoints, backups, observability, operations, data path."""
from __future__ import annotations

from datetime import timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Header, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import and_, func, or_, select
from sqlalchemy.exc import IntegrityError, OperationalError

from .. import clock, errors
from ..adapters.base import ActionRequest, Snapshot
from ..authz import EDITOR, OWNER, SYSTEM, VIEWER, Ctx, audit, authorize, effective_level, require_platform
from ..crypto import new_api_token, new_publishable_key, read_secret
from ..limits import check, count_live, override
from ..metering import estimate, period_of, project_plan, summary, tenant_plan
from ..models import (Backup, Environment, Event, Incident, LogEntry, OperatorGrant, Operation, Principal, Project,
                      Resource, Tenant, Workspace)
from ..states import ACTIVE_COMPUTE, published
from ..workflows import start_cu, uniq_key
from ..strata.cache.service import offered as cache_offered, require_offered as cache_require_offered
from .common import (accept, check_name, conflict_or_replay, get_project, get_resource, get_tenant, get_workspace,
                     in_environment, needs_approval, replay, require_tenant_ready)
from .deps import CTX, DB, IdemKey
from .views import backup_view, operation_view, project_view, resource_view

router = APIRouter(prefix="/v1")
DryRun = Annotated[bool, Query()]


def _p(request: Request):
    return request.app.state.platform


def _admission_preview(db, platform, *, tenant: Tenant, project: Project, region: str, cu: float, what: str,
                       environment_id: str | None = None) -> dict:
    """CX-05: the admission outcome, shown before a chargeable action starts."""
    try:
        platform.admission.check(db, tenant=tenant, project=project, region=region,
                                 need_cu_s=cu * platform.settings.admission_window_s, what=what,
                                 environment_id=environment_id)
        platform.capacity.available(db, region)
        return {"allowed": True}
    except errors.ControlPlaneError as exc:
        return {"allowed": False, "code": exc.code, "reason": exc.message, "scope": exc.scope,
                "next_step": exc.next_step}


def _require_admitted(preview: dict) -> None:
    if not preview["allowed"]:
        cls = {"admission_denied": errors.AdmissionDenied, "quota_exceeded": errors.QuotaExceeded,
               "customer_key_unavailable": errors.KeyUnavailable}.get(
            preview["code"], errors.AdmissionDenied)
        raise cls(preview["reason"], scope=preview["scope"], next_step=preview["next_step"])


# ---- projects (PRJ-01) ---------------------------------------------------------------------------------

class ProjectIn(BaseModel):
    workspace_id: str
    name: str
    region: str | None = None
    isolation: Literal["shared", "dedicated"] = "shared"
    plan: str | None = None
    regulated: bool = False
    template: str | None = None  # PRJ-05: a template name; the latest version unless one is given
    template_version: int | None = None
    template_publisher: str | None = None  # "platform" or your tenant ID; default: yours, then the platform's


@router.post("/projects", status_code=202, tags=["projects"])
def create_project(body: ProjectIn, request: Request, db: DB, ctx: CTX, key: IdemKey = None, dry_run: DryRun = False):
    """Create a project. Postgres is provisioned first; other services are enabled one at a time."""
    p = _p(request)
    w = get_workspace(db, body.workspace_id)
    authorize(db, ctx, "project.create", EDITOR, tenant_id=w.tenant_id, workspace_id=w.id)
    t = get_tenant(db, w.tenant_id)
    request_ = body.model_dump()
    r = replay(db, tenant_scope=t.id, scope_id=w.id, key=key, type="project.create", request=request_)
    if r:
        return r
    require_tenant_ready(t)
    check_name(body.name, "project name")
    region = body.region or t.home_region
    allowed = t.policy.get("allowed_regions") or [t.home_region]
    if region not in allowed or region not in p.settings.regions:
        raise errors.InvalidRequest(f"region {region} is not allowed for this tenant", scope=t.id,
                                    next_step=f"Use one of {allowed}, or ask an administrator to allow it.")
    plan = _requested_plan(t, body.plan)
    iso_allowed = set(plan.isolation) & set(t.policy.get("isolation") or plan.isolation)
    if body.isolation not in iso_allowed:
        raise errors.InvalidRequest(f"isolation '{body.isolation}' is not available", scope=t.id,
                                    next_step=f"Choose one of {sorted(iso_allowed)}"
                                              + (" or upgrade for dedicated infrastructure." if plan.name == "free" else "."))
    if body.regulated:
        # CMP-05: a regulated project is restricted to the regions and isolation approved for it.
        if region not in (t.policy.get("regulated_regions") or []) or \
                body.isolation not in (t.policy.get("regulated_isolation") or []):
            raise errors.InvalidRequest("this region or isolation is not approved for regulated projects",
                                        scope=t.id, next_step="Use an approved region and isolation.")
    check(count_live(db, Project, Project.tenant_id == t.id, Project.deleted_at.is_(None)),
          override(t, "max_projects", plan.max_projects), name="projects", scope=f"tenant:{t.id}", plan=plan.name)
    proj = Project(tenant_id=t.id, workspace_id=w.id, name=body.name, region=region, isolation=body.isolation,
                   plan=body.plan, regulated=body.regulated, publishable_key=new_publishable_key(),
                   uniq_key=body.name)
    tpl_params = None
    if body.template:
        from ..templates import check_entitled, resolve
        from ..templates import view as template_view

        tpl = resolve(db, t.id, body.template, body.template_version, body.template_publisher)
        check_entitled(db, tpl, plan, p.registry)
        tpl_params = template_view(tpl)
    est = estimate({"compute.cu_s": 3600.0}, plan)
    preview = _admission_preview(db, p, tenant=t, project=proj, region=region, cu=1.0, what="create")
    if dry_run:
        db.rollback()
        return {"estimate": est, "admission": preview}
    _require_admitted(preview)
    db.add(proj)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()  # before touching any loaded object again
        return conflict_or_replay(db, errors.Conflict("a project with that name already exists in this tenant",
                                                      scope=w.id, next_step="Choose another name."),
                                  tenant_scope=t.id, scope_id=w.id, key=key, type="project.create", request=request_)
    return accept(db, ctx, p, type="project.create", tenant_id=t.id, scope_id=w.id, request=request_, key=key,
                  workspace_id=w.id, project_id=proj.id, estimate=est,
                  params={"template": tpl_params} if tpl_params else None,
                  extra=lambda op: {"admission": preview})


def _requested_plan(t, name: str | None):
    """A project may run on the tenant's effective plan or on the free plan, nothing else: a paid
    plan the tenant has not signed up for (committed without its contract, payg without opt-in)
    would grant limits nobody pays for, and usage is rated with the project's plan (Ledger._rate)."""
    from ..plans import PLANS, get_plan

    effective = tenant_plan(t)
    if not name:
        return effective
    if name not in PLANS:
        raise errors.InvalidRequest(f"unknown plan {name}", scope=t.id, next_step=f"One of {sorted(PLANS)}.")
    if name not in (effective.name, "free"):
        raise errors.InvalidRequest(f"a project can use the tenant's {effective.name} plan or free, not {name}",
                                    scope=t.id, next_step="Omit plan, or change the tenant's plan first "
                                                          "(POST /v1/tenants/{id}:upgrade).")
    return get_plan(name)


PROJECT_PAGE = 100     # projects a list returns by default ...
PROJECT_PAGE_MAX = 500  # ... and at most


def _project_cursor(p: Project) -> str:
    import base64

    return base64.urlsafe_b64encode(f"{p.created_at.isoformat()}|{p.id}".encode()).decode().rstrip("=")


def _after_cursor(cursor: str):
    """The position a cursor names: projects after it in (created_at, id) order."""
    import base64
    from datetime import datetime

    import re

    from .. import clock

    try:
        raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)).decode()
        at, pid = raw.split("|", 1)
        # Converted here, not at query time: an edge date with an offset (0001-01-01T00:00+14:00)
        # overflows in the conversion to UTC, which was a 500 from inside the query.
        at = clock.as_utc(datetime.fromisoformat(at))
        if not re.fullmatch(r"[a-z]{2,8}_[0-9A-Za-z_]{1,40}", pid):
            raise ValueError("not a project id")
    except (ValueError, UnicodeDecodeError, OverflowError) as exc:
        raise errors.InvalidRequest("cursor is not one this API returned") from exc
    return or_(Project.created_at > at, and_(Project.created_at == at, Project.id > pid))


@router.get("/projects", tags=["projects"])
def list_projects(db: DB, ctx: CTX, workspace_id: str | None = None,
                  limit: Annotated[int, Query(ge=1, le=PROJECT_PAGE_MAX)] = PROJECT_PAGE, cursor: str | None = None):
    """The projects you can see, oldest first, a page at a time: `next_cursor` fetches the next page
    (null on the last). Listing a tenant's 19,900 projects in one response took 8 s in the capacity
    test; a page of 100 is one indexed read."""
    if not ctx.tenant_id:
        return {"items": [], "next_cursor": None}
    stmt = select(Project).where(Project.tenant_id == ctx.tenant_id, Project.deleted_at.is_(None))
    if workspace_id:
        stmt = stmt.where(Project.workspace_id == workspace_id)
    if cursor:
        stmt = stmt.where(_after_cursor(cursor))
    stmt = stmt.order_by(Project.created_at, Project.id)
    # A tenant-wide grant covers every project, so it is checked once, not per project.
    whole_tenant = effective_level(db, ctx, ctx.tenant_id)[0] >= VIEWER
    items, last, shown, more = [], None, None, False
    # Without a tenant-wide grant some projects are hidden, so read in batches until a page is full.
    batch = limit + 1 if whole_tenant else max(limit * 4, 200)
    while True:
        page = stmt.where(_after_cursor(_project_cursor(last))) if last is not None else stmt
        rows = list(db.scalars(page.limit(batch)))
        if rows:  # their auto_pause clocks in one query, not one per project (project_view)
            from ..models import StrataProjectActivity

            list(db.scalars(select(StrataProjectActivity).where(
                StrataProjectActivity.project_id.in_([pr.id for pr in rows]))))
        for pr in rows:
            last = pr  # where this scan has reached: hidden projects included
            if not (whole_tenant or effective_level(db, ctx, pr.tenant_id, pr.workspace_id, pr.id)[0] >= VIEWER):
                continue
            if len(items) == limit:
                more = True
                break
            items.append(project_view(db, pr))
            shown = pr
        if more or len(rows) < batch:
            break
    # The cursor names the last project shown, never a hidden one: it decodes to an id and a time,
    # and a member mustn't learn of projects they can't see (the next page re-reads past them).
    return {"items": items, "next_cursor": _project_cursor(shown) if more and shown is not None else None}


def _project_for(db, ctx, project_id: str, level: int, action: str) -> Project:
    proj = get_project(db, project_id)
    authorize(db, ctx, action, level, tenant_id=proj.tenant_id, workspace_id=proj.workspace_id, project_id=proj.id)
    return proj


@router.get("/projects/{project_id}", tags=["projects"])
def get_project_(project_id: str, db: DB, ctx: CTX):
    return project_view(db, _project_for(db, ctx, project_id, VIEWER, "project.read"))


class ProjectPatch(BaseModel):
    require_approval: list[str] | None = None
    idle_window_s: int | None = Field(default=None, ge=60)


@router.patch("/projects/{project_id}", tags=["projects"])
def patch_project(project_id: str, body: ProjectPatch, db: DB, ctx: CTX):
    proj = _project_for(db, ctx, project_id, OWNER, "project.update")
    pol = dict(proj.policy)
    pol.update(body.model_dump(exclude_none=True))
    proj.policy = pol
    audit(db, ctx, "project.update", tenant_id=proj.tenant_id, project_id=proj.id, result="ok", new_policy=pol)
    db.commit()
    return project_view(db, proj)


@router.delete("/projects/{project_id}", status_code=202, tags=["projects"])
def delete_project(project_id: str, request: Request, db: DB, ctx: CTX, key: IdemKey = None,
                   dry_run: DryRun = False):
    """dry_run=true shows what the delete would remove, and changes nothing."""
    proj = _project_for(db, ctx, project_id, OWNER, "project.delete")
    if dry_run:
        from ..states import can_transition

        if proj.state != "deleting" and not can_transition(proj.state, "deleting"):
            raise errors.Conflict(f"project is {proj.state}", scope=proj.id,
                                  next_step="Wait for the current operation to finish.")
        live = db.scalars(select(Resource).where(Resource.project_id == proj.id, Resource.deleted_at.is_(None)))
        return {"estimate": None, "admission": {"allowed": True},
                "requires_approval": needs_approval(ctx, proj, "project.delete"),
                "impact": {"resources": [{"id": x.id, "kind": x.kind, "name": x.name} for x in live]}}
    return start_project_delete(db, ctx, _p(request), proj, key)


def start_project_delete(db, ctx, platform, proj: Project, key: str | None = None) -> JSONResponse:
    """Submit `project.delete` for an authorized caller: the API's path, and the operator's
    `python -m control_plane wipe-projects` (control_plane/wipe.py), so both tear down the same way."""
    r = replay(db, tenant_scope=proj.tenant_id, scope_id=proj.id, key=key, type="project.delete", request={})
    if r:
        return r
    approval = needs_approval(ctx, proj, "project.delete")
    revert_to = {proj.id: proj.state}  # undone if the delete is cancelled or rejected before it starts
    if not approval and proj.state not in ("deleting",):
        from ..states import can_transition, transition

        if can_transition(proj.state, "deleting"):
            transition(proj, "deleting")
        else:
            raise errors.Conflict(f"project is {proj.state}", scope=proj.id,
                                  next_step="Wait for the current operation to finish.")
    return accept(db, ctx, platform, type="project.delete", tenant_id=proj.tenant_id, scope_id=proj.id,
                  request={}, key=key, workspace_id=proj.workspace_id, project_id=proj.id, requires_approval=approval,
                  params={"revert_to": revert_to})


def _project_compute(db, proj: Project, p) -> list[Resource]:
    return [r for r in db.scalars(select(Resource).where(Resource.project_id == proj.id, Resource.deleted_at.is_(None)))
            if p.is_compute(r)]


@router.post("/projects/{project_id}:suspend", status_code=202, tags=["projects"])
def suspend_project(project_id: str, request: Request, db: DB, ctx: CTX, key: IdemKey = None,
                    dry_run: DryRun = False):
    """dry_run=true shows the compute the suspend would release, and changes nothing."""
    proj = _project_for(db, ctx, project_id, EDITOR, "project.suspend")
    if dry_run:
        running = [c for c in _project_compute(db, proj, _p(request)) if c.state in ("ready", "degraded")]
        return {"estimate": None, "admission": {"allowed": True},
                "requires_approval": needs_approval(ctx, proj, "project.suspend"),
                "impact": {"suspends": [{"id": c.id, "kind": c.kind, "name": c.name} for c in running]}}
    r = replay(db, tenant_scope=proj.tenant_id, scope_id=proj.id, key=key, type="project.suspend", request={})
    if r:
        return r
    return accept(db, ctx, _p(request), type="project.suspend", tenant_id=proj.tenant_id, scope_id=proj.id,
                  request={}, params={"reason": "suspended on request; the next connection resumes it"}, key=key,
                  workspace_id=proj.workspace_id, project_id=proj.id,
                  requires_approval=needs_approval(ctx, proj, "project.suspend"))


@router.post("/projects/{project_id}:resume", status_code=202, tags=["projects"])
def resume_project(project_id: str, request: Request, db: DB, ctx: CTX, key: IdemKey = None, dry_run: DryRun = False):
    """Resume is admitted against limits and budget before any compute starts (SUB-03, FIN-02)."""
    p = _p(request)
    proj = _project_for(db, ctx, project_id, EDITOR, "project.resume")
    r = replay(db, tenant_scope=proj.tenant_id, scope_id=proj.id, key=key, type="project.resume", request={})
    if r:
        return r
    from ..strata.inactivity import refuse_if_paused

    refuse_if_paused(db, proj)  # paused for inactivity: POST /strata/v1/projects/{id}:restore instead
    compute = [c for c in _project_compute(db, proj, p) if c.state == "suspended"]
    cu = sum(start_cu(c.spec) for c in compute) or 0.0
    plan = project_plan(db, proj)
    est = estimate({"compute.cu_s": cu * 3600}, plan)
    preview = _admission_preview(db, p, tenant=get_tenant(db, proj.tenant_id), project=proj, region=proj.region,
                                 cu=cu, what="resume") if cu else {"allowed": True}
    if dry_run:
        return {"estimate": est, "admission": preview}
    _require_admitted(preview)
    revert_to = {c.id: c.state for c in compute}  # undone if cancelled or rejected before it starts
    if proj.state == "suspended":
        revert_to[proj.id] = proj.state
    for c in compute:
        from ..states import transition

        transition(c, "resuming")
    if proj.state == "suspended":
        from ..states import transition

        transition(proj, "resuming")
    return accept(db, ctx, p, type="project.resume", tenant_id=proj.tenant_id, scope_id=proj.id, request={},
                  params={"revert_to": revert_to}, key=key, workspace_id=proj.workspace_id, project_id=proj.id,
                  estimate=est,
                  requires_approval=needs_approval(ctx, proj, "project.resume"), extra=lambda op: {"admission": preview})


def _refuse_transfer_if_paused(db, proj: Project) -> None:
    """A project paused for inactivity isn't moved, to another workspace or tenant: restore it first
    (its pause, backups and deadline belong to where it is)."""
    from ..strata.inactivity import paused_row

    row = paused_row(db, proj.id)
    if row is not None:
        raise errors.ProjectPaused("a project paused for inactivity can't be transferred: restore it first",
                                   scope=proj.id, auto_paused=True,
                                   next_step="Restore it from the Strata dashboard (or POST "
                                             f"/strata/v1/projects/{proj.id}:restore), then transfer it.")


class TransferIn(BaseModel):
    workspace_id: str


@router.post("/projects/{project_id}:transfer", tags=["projects"])
def transfer_project(project_id: str, body: TransferIn, db: DB, ctx: CTX):
    """Move a project between workspaces (PRJ-07): only workspace-granted reach changes."""
    proj = _project_for(db, ctx, project_id, OWNER, "project.transfer")
    _refuse_transfer_if_paused(db, proj)
    dest = get_workspace(db, body.workspace_id)
    authorize(db, ctx, "project.transfer", EDITOR, tenant_id=dest.tenant_id, workspace_id=dest.id)
    old = proj.workspace_id
    proj.workspace_id = dest.id
    for r in db.scalars(select(Resource).where(Resource.project_id == proj.id)):
        r.workspace_id = dest.id
    audit(db, ctx, "project.transfer", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
          from_workspace=old, to_workspace=dest.id)
    db.commit()
    return project_view(db, proj)


# ---- services (PRJ-02) -------------------------------------------------------------------------------------

@router.get("/projects/{project_id}/services", tags=["services"])
def list_services(project_id: str, request: Request, db: DB, ctx: CTX):
    proj = _project_for(db, ctx, project_id, VIEWER, "service.list")
    p = _p(request)
    plan = project_plan(db, proj)
    enabled = {r.service: resource_view(r) for r in db.scalars(select(Resource).where(
        Resource.project_id == proj.id, Resource.kind == "service", Resource.deleted_at.is_(None)))}
    catalog = [{"service": a.manifest.service, "display_name": a.manifest.display_name,
                "entitled": a.manifest.service in plan.services, "dependencies": list(a.manifest.dependencies),
                "limits": a.manifest.limits.get(plan.name, {}), "enabled": a.manifest.service in enabled}
               for a in p.registry.all() if a.manifest.service != "workspace"
               and (a.manifest.service != "cache" or cache_offered(p.settings))]  # Strata Cache: CP_STRATA_CACHE
    return {"items": list(enabled.values()), "catalog": catalog}


class ServiceIn(BaseModel):
    service: str


@router.post("/projects/{project_id}/services", status_code=202, tags=["services"])
def enable_service(project_id: str, body: ServiceIn, request: Request, db: DB, ctx: CTX, key: IdemKey = None,
                   dry_run: DryRun = False):
    """dry_run=true checks the request and shows the services it would enable, and changes nothing."""
    p = _p(request)
    proj = _project_for(db, ctx, project_id, EDITOR, "service.enable")
    request_ = body.model_dump()
    if not dry_run:
        r = replay(db, tenant_scope=proj.tenant_id, scope_id=proj.id, key=key, type="service.enable",
                   request=request_)
        if r:
            return r
    t = get_tenant(db, proj.tenant_id)
    require_tenant_ready(t)
    from ..strata.inactivity import refuse_if_paused

    refuse_if_paused(db, proj)
    adapter = p.registry.get(body.service)
    if body.service == "workspace":
        raise errors.InvalidRequest("workspace resources are not a project service")
    if body.service == "cache":  # Strata Cache: only with CP_STRATA_CACHE=on
        cache_require_offered(p.settings)
    plan = project_plan(db, proj)
    if body.service not in plan.services:
        raise errors.Forbidden(f"{body.service} is not included in the {plan.name} plan", scope=proj.id,
                               next_step="Upgrade the plan to enable it.")
    tiers = set(adapter.manifest.isolation_tiers)
    if t.policy.get("forbid_logical_sharing") and not (tiers - {"shared-logical"}):
        raise errors.Forbidden(f"{body.service} is offered only as logically shared, which tenant policy forbids",
                               scope=t.id, next_step="Ask a tenant administrator to review the isolation policy.")
    # Cross-engine orchestration: the engines this one depends on start first, in declared order,
    # under this one operation. A missing dependency is enabled with it; one already ready is reused.
    chain: list[str] = []

    def visit(svc: str) -> None:
        for dep in p.registry.get(svc).manifest.dependencies:
            visit(dep)
        if svc not in chain:
            chain.append(svc)

    visit(body.service)
    new_deps: list[str] = []
    for dep in chain[:-1]:
        dep_res = db.scalars(select(Resource).where(Resource.project_id == proj.id, Resource.kind == "service",
                                                    Resource.service == dep, Resource.deleted_at.is_(None))).first()
        if dep_res is None:
            if dep == "mercury" or dep not in plan.services:
                raise errors.Conflict(f"{body.service} needs {dep} enabled first", scope=proj.id,
                                      next_step=f"Enable {dep}, then retry.")
            new_deps.append(dep)
        elif dep_res.state not in ("ready", "failed"):
            raise errors.Conflict(f"{dep}, which {body.service} needs, is being changed by another operation",
                                  scope=proj.id, next_step="Wait for that operation to finish, then retry.",
                                  operation_id=dep_res.last_operation_id)
    key_ = uniq_key(proj.id, None, "service", body.service)
    existing = db.scalars(select(Resource).where(Resource.tenant_id == proj.tenant_id, Resource.uniq_key == key_)).first()
    already = errors.Conflict(f"{body.service} is already enabled or being enabled", scope=proj.id,
                              next_step="Check the existing operation.")
    if existing is not None:
        # Two concurrent enables yield one service; the same request racing itself gets a replay.
        already.details.update(resource_id=existing.id, operation_id=existing.last_operation_id)
        if dry_run:
            raise already
        return conflict_or_replay(db, already, tenant_scope=proj.tenant_id, scope_id=proj.id, key=key,
                                  type="service.enable", request=request_)
    if dry_run:
        return {"estimate": None, "admission": {"allowed": True}, "enables": chain[-1:] + new_deps,
                "requires_approval": needs_approval(ctx, proj, "service.enable")}
    res = Resource(tenant_id=proj.tenant_id, workspace_id=proj.workspace_id, project_id=proj.id, service=body.service,
                   kind="service", name=body.service, region=proj.region, isolation=proj.isolation, uniq_key=key_,
                   adapter_version=adapter.manifest.version)
    db.add(res)
    for dep in new_deps:
        db.add(Resource(tenant_id=proj.tenant_id, workspace_id=proj.workspace_id, project_id=proj.id, service=dep,
                        kind="service", name=dep, region=proj.region, isolation=proj.isolation,
                        uniq_key=uniq_key(proj.id, None, "service", dep),
                        adapter_version=p.registry.get(dep).manifest.version))
    try:
        db.flush()
    except IntegrityError:
        db.rollback()  # before touching any loaded object again
        return conflict_or_replay(db, already, tenant_scope=proj.tenant_id, scope_id=proj.id, key=key,
                                  type="service.enable", request=request_)
    resp = accept(db, ctx, p, type="service.enable", tenant_id=proj.tenant_id, scope_id=proj.id, request=request_,
                  key=key, workspace_id=proj.workspace_id, project_id=proj.id, resource_id=res.id,
                  requires_approval=needs_approval(ctx, proj, "service.enable"), params={"chain": chain})
    res.last_operation_id = resp.headers.get("Operation-Id")
    for r in db.scalars(select(Resource).where(Resource.project_id == proj.id, Resource.kind == "service",
                                               Resource.service.in_(new_deps), Resource.deleted_at.is_(None))):
        r.last_operation_id = res.last_operation_id
    db.commit()
    return resp


@router.delete("/projects/{project_id}/services/{service}", status_code=202, tags=["services"])
def disable_service(project_id: str, service: str, request: Request, db: DB, ctx: CTX, key: IdemKey = None,
                    confirm: bool = False):
    """Disabling lists dependents and the data-retention effect before it proceeds."""
    p = _p(request)
    proj = _project_for(db, ctx, project_id, OWNER, "service.disable")
    res = db.scalars(select(Resource).where(Resource.project_id == proj.id, Resource.kind == "service",
                                            Resource.service == service, Resource.deleted_at.is_(None))).first()
    if res is None:
        raise errors.NotFound("service not enabled")
    r = replay(db, tenant_scope=proj.tenant_id, scope_id=proj.id, key=key, type="service.disable",
               request={"service": service})
    if r:
        return r
    entities = [resource_view(x) for x in db.scalars(select(Resource).where(Resource.parent_id == res.id,
                                                                             Resource.deleted_at.is_(None)))]
    dependents = [a.manifest.service for a in p.registry.all() if service in a.manifest.dependencies
                  and db.scalars(select(Resource).where(Resource.project_id == proj.id, Resource.kind == "service",
                                                        Resource.service == a.manifest.service,
                                                        Resource.deleted_at.is_(None))).first()]
    impact = {"entities": [{"id": e["id"], "kind": e["kind"], "name": e["name"]} for e in entities],
              "dependent_services": dependents,
              "data_retention": p.registry.get(service).manifest.data_retention_on_disable}
    if dependents:
        raise errors.Conflict(f"disable {', '.join(dependents)} first", scope=proj.id,
                              next_step="Disable dependent services, then retry.", impact=impact)
    if not confirm:
        return JSONResponse({"confirm_required": True, "impact": impact,
                             "next_step": "Repeat with ?confirm=true to proceed."}, status_code=409)
    from ..states import transition

    revert_to = {res.id: res.state}  # undone if cancelled or rejected before it starts
    if res.state not in ("deleting",):
        transition(res, "deleting")
    return accept(db, ctx, p, type="service.disable", tenant_id=proj.tenant_id, scope_id=proj.id,
                  request={"service": service}, params={"revert_to": revert_to}, key=key,
                  workspace_id=proj.workspace_id, project_id=proj.id, resource_id=res.id,
                  extra=lambda op: {"impact": impact})


# ---- entities, branches, endpoints (PRJ-03, PRJ-04, SUB-09) -------------------------------------------------

class ResourceIn(BaseModel):
    service: str
    kind: str
    name: str
    parent_id: str | None = None
    spec: dict[str, Any] = {}


def _validate_capacity(spec: dict, plan) -> None:
    """SUB-09: bounds in product units, validated before anything is applied. Customers never set
    scaling thresholds."""
    lo, hi = spec.get("min_cu", 0), spec.get("max_cu", 1)
    if not isinstance(lo, (int, float)) or not isinstance(hi, (int, float)) or lo < 0 or hi <= 0:
        raise errors.InvalidRequest("min_cu must be >= 0 and max_cu > 0")
    if lo > hi:
        raise errors.InvalidRequest(f"min_cu ({lo}) is above max_cu ({hi})", next_step="Set min_cu <= max_cu.")
    if hi > plan.max_cu:
        raise errors.InvalidRequest(f"max_cu {hi} exceeds the {plan.name} plan limit of {plan.max_cu}",
                                    next_step="Lower max_cu or upgrade.")
    if lo > plan.max_min_cu:
        raise errors.InvalidRequest(f"an always-ready floor of {lo} CU is above the {plan.name} plan's "
                                    f"{plan.max_min_cu}", next_step="Lower min_cu or upgrade.")
    if spec.get("suspend_when_idle") is False and plan.must_suspend_when_idle:
        raise errors.InvalidRequest(f"the {plan.name} plan suspends idle resources", next_step="Upgrade to hold "
                                    "resources resident.")
    if any("threshold" in k or k in ("cpu", "memory", "queue_depth") for k in spec):
        raise errors.InvalidRequest("scaling thresholds are not customer settings; set min_cu and max_cu only")


def _ref_in_environment(db, ctx: Ctx, target) -> bool:
    """A branch (or backup) a new entity's spec names is in the caller's environment: a backup is
    in its resource's (in_environment, as GET answers)."""
    if isinstance(target, Backup):
        target = db.get(Resource, target.resource_id)
    return target is not None and in_environment(ctx, target)


def _adapter_validate(adapter, proj: Project, res: Resource, parent: Resource | None, plan_name: str) -> None:
    snap = Snapshot(res.id or "res_" + "0" * 20, proj.tenant_id, proj.workspace_id, proj.id, res.parent_id, res.service,
                    res.kind, res.name, res.spec, {}, {}, proj.region, proj.isolation, 0.0, res.generation or 1, {})
    psnap = None
    if parent is not None:
        psnap = Snapshot(parent.id, parent.tenant_id, parent.workspace_id, parent.project_id, parent.parent_id,
                         parent.service, parent.kind, parent.name, parent.spec, parent.observed, parent.outputs,
                         parent.region, parent.isolation, parent.current_cu, parent.generation, {})
    problems = adapter.validate(ActionRequest("validate", "create", snap, psnap, plan_name))
    if problems:
        raise errors.InvalidRequest("; ".join(problems), next_step="Correct the request and retry.")


@router.post("/projects/{project_id}/resources", status_code=202, tags=["resources"])
def create_resource(project_id: str, body: ResourceIn, request: Request, db: DB, ctx: CTX, key: IdemKey = None,
                    dry_run: DryRun = False):
    p = _p(request)
    proj = _project_for(db, ctx, project_id, EDITOR, "resource.create")
    request_ = body.model_dump()
    r = replay(db, tenant_scope=proj.tenant_id, scope_id=proj.id, key=key, type="resource.create", request=request_)
    if r:
        return r
    t = get_tenant(db, proj.tenant_id)
    require_tenant_ready(t)
    if proj.state not in ("ready", "suspended"):
        raise errors.Conflict(f"project is {proj.state}", scope=proj.id, next_step="Wait until the project is ready.")
    from ..strata.inactivity import refuse_if_paused

    refuse_if_paused(db, proj)
    check_name(body.name)
    adapter = p.registry.get(body.service)
    kind = adapter.manifest.kinds.get(body.kind)
    if kind is None or body.kind == "service":
        raise errors.InvalidRequest(f"{body.service} has no entity kind '{body.kind}'",
                                    next_step=f"One of {[k for k in adapter.manifest.kinds if k != 'service']}.")
    plan = project_plan(db, proj)
    if kind.parent == "service":
        parent = db.scalars(select(Resource).where(Resource.project_id == proj.id, Resource.kind == "service",
                                                   Resource.service == body.service, Resource.deleted_at.is_(None))).first()
        if parent is None or parent.state != "ready":
            raise errors.Conflict(f"enable {body.service} first", scope=proj.id,
                                  next_step=f"POST /v1/projects/{proj.id}/services {{\"service\": \"{body.service}\"}}")
    else:
        parent = db.get(Resource, body.parent_id) if body.parent_id else None
        if parent is None or parent.project_id != proj.id or parent.kind != kind.parent or parent.deleted_at:
            raise errors.InvalidRequest(f"a {body.kind} needs parent_id of a {kind.parent} in this project")
    if ctx.environment_id and parent.environment_id not in (None, ctx.environment_id):
        raise errors.NotFound("not found")  # PRJ-06: another environment is invisible
    env_id = parent.environment_id or ctx.environment_id
    siblings = count_live(db, Resource, Resource.parent_id == parent.id, Resource.deleted_at.is_(None))
    if body.kind == "branch":
        check(siblings, override(t, "max_branches_per_database", plan.max_branches_per_database), name="branches",
              scope=f"database:{parent.id}", plan=plan.name)
    elif body.kind == "endpoint":
        check(siblings, override(t, "max_endpoints_per_branch", plan.max_endpoints_per_branch), name="endpoints",
              scope=f"branch:{parent.id}", plan=plan.name)
    else:
        check(siblings, override(t, "max_entities_per_service", plan.max_entities_per_service), name="entities",
              scope=f"service:{parent.id}", plan=plan.name)
        declared = adapter.manifest.limits.get(plan.name, {})
        for lname in ("databases_per_service", "concurrent_sessions", "buckets"):
            if declared.get(lname) and body.kind in {"databases_per_service": "database",
                                                    "concurrent_sessions": "session", "buckets": "bucket"}[lname]:
                check(siblings, declared[lname], name=lname, scope=f"project:{proj.id}/service:{body.service}",
                      plan=plan.name)
    spec = dict(body.spec)
    from ..templates import REFERENCE_FIELDS, SYSTEM_SET_FIELDS, reference_problem

    if set(spec) & SYSTEM_SET_FIELDS:
        raise errors.InvalidRequest(f"{sorted(set(spec) & SYSTEM_SET_FIELDS)} is set by the platform",
                                    next_step=f"Restore a backup with POST /v1/projects/{proj.id}/backups/"
                                              "{backup_id}:restore.")
    if ctx.environment_id:
        # PRJ-06: an identity bound to one environment copies only from its own environment. The
        # database a branch hangs under belongs to no environment, so the parent check above lets
        # it through; the branch it copies is checked here, with the 404 any object of another
        # environment gets (production's branch is as invisible here as on GET), before
        # reference_problem, so a real branch elsewhere and a made-up ID answer alike. Every path
        # that creates a branch for a caller comes through here (the terminal's `branch create`,
        # the MCP server's create_branch, the CLI).
        for field in sorted(REFERENCE_FIELDS):
            ref_id = spec.get(field)
            if ref_id in (None, ""):
                continue
            model = Backup if field == "restore_from_backup" else Resource
            target = db.get(model, ref_id) if isinstance(ref_id, str) else None
            if target is None or target.project_id != proj.id or not _ref_in_environment(db, ctx, target):
                raise errors.NotFound("not found")
    problem = reference_problem(db, tenant_id=proj.tenant_id, project_id=proj.id, kind=body.kind,
                                parent_id=parent.id, spec=spec)
    if problem:
        raise errors.InvalidRequest(problem, next_step="Name a live branch of the same database.")
    if kind.compute:
        _validate_capacity(spec, plan)
        from ..environments import check_spec

        check_spec(db.get(Environment, env_id) if env_id else None, spec)
    from ..templates import new_resource

    # The same construction a template uses, so both paths give the same resource (PRJ-05).
    res = new_resource(db, proj, service=body.service, kind=body.kind, name=body.name, parent=parent, spec=spec,
                       registry=p.registry, plan=plan)
    res.environment_id = env_id
    _adapter_validate(adapter, proj, res, parent, plan.name)
    est, preview = None, {"allowed": True}
    if kind.compute:
        cu = start_cu(spec)
        planned = adapter.plan(ActionRequest("plan", "create", Snapshot(
            "res_" + "0" * 20, proj.tenant_id, proj.workspace_id, proj.id, parent.id, body.service, body.kind,
            body.name, spec, {}, {}, proj.region, proj.isolation, 0.0, 1, {}), None, plan.name))
        est = estimate(planned.estimate or {p.compute_unit(res): cu * 3600}, plan)
        preview = _admission_preview(db, p, tenant=t, project=proj, region=proj.region, cu=cu, what="create",
                                     environment_id=env_id)
    if dry_run:
        db.rollback()
        return {"estimate": est, "admission": preview}
    _require_admitted(preview)
    db.add(res)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()  # before touching any loaded object again
        return conflict_or_replay(db, errors.Conflict(f"a {body.kind} named {body.name} already exists here",
                                                      scope=proj.id, next_step="Choose another name."),
                                  tenant_scope=proj.tenant_id, scope_id=proj.id, key=key, type="resource.create",
                                  request=request_)
    return accept(db, ctx, p, type="resource.create", tenant_id=proj.tenant_id, scope_id=proj.id, request=request_,
                  key=key, workspace_id=proj.workspace_id, project_id=proj.id, resource_id=res.id, estimate=est,
                  requires_approval=needs_approval(ctx, proj, "resource.create"),
                  extra=(lambda op: {"admission": preview}) if kind.compute else None)


@router.get("/projects/{project_id}/resources", tags=["resources"])
def list_resources(project_id: str, db: DB, ctx: CTX, kind: str | None = None, service: str | None = None,
                   parent_id: str | None = None, include_deleted: bool = False):
    proj = _project_for(db, ctx, project_id, VIEWER, "resource.list")
    stmt = select(Resource).where(Resource.project_id == proj.id)
    if not include_deleted:
        stmt = stmt.where(Resource.deleted_at.is_(None))
    for col, val in ((Resource.kind, kind), (Resource.service, service), (Resource.parent_id, parent_id)):
        if val:
            stmt = stmt.where(col == val)
    if ctx.environment_id:
        stmt = stmt.where(Resource.environment_id == ctx.environment_id)
    return {"items": [resource_view(r) for r in db.scalars(stmt.order_by(Resource.created_at))]}


@router.get("/projects/{project_id}/resources/{resource_id}", tags=["resources"])
def get_resource_(project_id: str, resource_id: str, response: Response, db: DB, ctx: CTX):
    proj = _project_for(db, ctx, project_id, VIEWER, "resource.read")
    r = get_resource(db, proj, resource_id, include_deleted=True, ctx=ctx)  # lineage stays queryable
    response.headers["ETag"] = str(r.generation)
    return resource_view(r)


class ResourcePatch(BaseModel):
    spec: dict[str, Any]


@router.patch("/projects/{project_id}/resources/{resource_id}", status_code=202, tags=["resources"])
def update_resource(project_id: str, resource_id: str, body: ResourcePatch, request: Request, db: DB, ctx: CTX,
                    key: IdemKey = None, if_match: Annotated[str | None, Header()] = None):
    p = _p(request)
    proj = _project_for(db, ctx, project_id, EDITOR, "resource.update")
    request_ = {"resource_id": resource_id, **body.model_dump()}
    r = replay(db, tenant_scope=proj.tenant_id, scope_id=proj.id, key=key, type="resource.update", request=request_)
    if r:
        return r
    res = get_resource(db, proj, resource_id, ctx=ctx)
    if if_match is not None and if_match.strip('"W/ ') != str(res.generation):
        raise errors.PreconditionFailed("resource changed since you read it", scope=res.id,
                                        next_step="Re-read the resource and retry.", generation=res.generation)
    adapter = p.registry.get(res.service)
    kind = adapter.manifest.kinds[res.kind]
    if "update" not in kind.actions:
        raise errors.Unsupported(f"{res.service} {res.kind} cannot be updated")
    from ..templates import REFERENCE_FIELDS

    # What an entity was created from is fixed: a changed from_branch would be used by a retried
    # create, which copies whatever database it names (TM-MGMT-2).
    fixed = sorted(k for k in set(body.spec) & REFERENCE_FIELDS if body.spec[k] != res.spec.get(k))
    if fixed:
        raise errors.InvalidRequest(f"{', '.join(fixed)} is set when the {res.kind} is created and can't be changed",
                                    scope=res.id, next_step="Create a new branch from the branch you want.")
    new_spec = {**res.spec, **body.spec}
    plan = project_plan(db, proj)
    if kind.compute:
        _validate_capacity(new_spec, plan)
        from ..environments import check_spec

        check_spec(db.get(Environment, res.environment_id) if res.environment_id else None, new_spec)
    probe = Resource(id=res.id, parent_id=res.parent_id, service=res.service, kind=res.kind, name=res.name,
                     spec=new_spec, generation=res.generation + 1)
    _adapter_validate(adapter, proj, probe, db.get(Resource, res.parent_id) if res.parent_id else None, plan.name)
    if res.state not in ("ready", "suspended", "failed", "degraded"):
        raise errors.Conflict(f"{res.kind} is {res.state}", scope=res.id, next_step="Retry once the change in flight finishes.")
    from ..states import transition

    return_to = "suspended" if res.state == "suspended" else "ready"
    # What a cancel or reject before the update starts puts back (_revert_pending).
    before = {"revert_to": {res.id: res.state}, "previous_spec": dict(res.spec),
              "previous_generation": res.generation}
    if new_spec == res.spec and res.state == "ready":
        # Nothing changes: the update re-applies the spec without holding the resource in
        # updating or scaling, so suspend and delete stay available meanwhile.
        before = {}
    else:
        only_capacity = set(body.spec) <= {"min_cu", "max_cu"} and res.state == "ready" and kind.compute
        transition(res, "scaling" if only_capacity else "updating")
        res.spec = new_spec
        res.generation += 1
    return accept(db, ctx, p, type="resource.update", tenant_id=proj.tenant_id, scope_id=proj.id, request=request_,
                  params={"return_to": return_to, **before},
                  key=key, workspace_id=proj.workspace_id, project_id=proj.id, resource_id=res.id,
                  requires_approval=needs_approval(ctx, proj, "resource.update"))


@router.delete("/projects/{project_id}/resources/{resource_id}", status_code=202, tags=["resources"])
def delete_resource(project_id: str, resource_id: str, request: Request, db: DB, ctx: CTX, key: IdemKey = None):
    p = _p(request)
    proj = _project_for(db, ctx, project_id, EDITOR, "resource.delete")
    r = replay(db, tenant_scope=proj.tenant_id, scope_id=proj.id, key=key, type="resource.delete",
               request={"resource_id": resource_id})
    if r:
        return r
    res = get_resource(db, proj, resource_id, ctx=ctx)
    if res.kind == "service":
        raise errors.InvalidRequest("disable a service with DELETE /projects/{id}/services/{service}")
    approval = needs_approval(ctx, proj, "resource.delete")
    revert_to = {res.id: res.state}  # undone if cancelled or rejected before it starts
    if not approval:
        from ..states import can_transition, transition

        if not can_transition(res.state, "deleting"):
            raise errors.Conflict(f"{res.kind} is {res.state}", scope=res.id, next_step="Retry shortly.")
        transition(res, "deleting")
    return accept(db, ctx, p, type="resource.delete", tenant_id=proj.tenant_id, scope_id=proj.id,
                  request={"resource_id": resource_id}, key=key, workspace_id=proj.workspace_id, project_id=proj.id,
                  resource_id=res.id, requires_approval=approval, params={"revert_to": revert_to})


def _compute_action(project_id, resource_id, request, db, ctx, key, action: str, dry_run: bool = False):
    p = _p(request)
    proj = _project_for(db, ctx, project_id, EDITOR, f"resource.{action}")
    type_ = f"resource.{action}" if action != "rotate_credentials" else "credentials.rotate"
    request_ = {"resource_id": resource_id}
    r = replay(db, tenant_scope=proj.tenant_id, scope_id=proj.id, key=key, type=type_, request=request_)
    if r:
        return r
    res = get_resource(db, proj, resource_id, ctx=ctx)
    kind = p.registry.get(res.service).manifest.kinds[res.kind]
    if action not in kind.actions:
        raise errors.Unsupported(f"{res.service} {res.kind} does not support {action}",
                                 next_step="See /v1/meta for each kind's actions.")
    from ..states import transition

    est, preview, params = None, None, None
    if action == "resume":
        from ..strata.inactivity import refuse_if_paused

        refuse_if_paused(db, proj)
        if res.state == "ready":
            raise errors.Conflict("already running", scope=res.id)
        cu = start_cu(res.spec)
        est = estimate({p.compute_unit(res): cu * 3600}, project_plan(db, proj))
        preview = _admission_preview(db, p, tenant=get_tenant(db, proj.tenant_id), project=proj, region=res.region,
                                     cu=cu, what="resume")
        if dry_run:
            return {"estimate": est, "admission": preview}
        _require_admitted(preview)
        params = {"revert_to": {res.id: res.state}}  # undone if cancelled or rejected before it starts
        transition(res, "resuming")
    elif action == "suspend":
        if res.state not in ("ready", "degraded"):
            raise errors.Conflict(f"{res.kind} is {res.state}", scope=res.id)
        params = {"reason": "suspended on request; the next connection resumes it"}
    return accept(db, ctx, p, type=type_, tenant_id=proj.tenant_id, scope_id=proj.id, request=request_,
                  params=params,
                  key=key, workspace_id=proj.workspace_id, project_id=proj.id, resource_id=res.id, estimate=est,
                  requires_approval=needs_approval(ctx, proj, type_),
                  extra=(lambda op: {"admission": preview}) if preview else None)


@router.post("/projects/{project_id}/resources/{resource_id}:suspend", status_code=202, tags=["resources"])
def suspend_resource(project_id: str, resource_id: str, request: Request, db: DB, ctx: CTX, key: IdemKey = None):
    return _compute_action(project_id, resource_id, request, db, ctx, key, "suspend")


@router.post("/projects/{project_id}/resources/{resource_id}:resume", status_code=202, tags=["resources"])
def resume_resource(project_id: str, resource_id: str, request: Request, db: DB, ctx: CTX, key: IdemKey = None,
                    dry_run: DryRun = False):
    return _compute_action(project_id, resource_id, request, db, ctx, key, "resume", dry_run)


@router.post("/projects/{project_id}/resources/{resource_id}:rotate-credentials", status_code=202, tags=["resources"])
def rotate_credentials(project_id: str, resource_id: str, request: Request, db: DB, ctx: CTX, key: IdemKey = None):
    return _compute_action(project_id, resource_id, request, db, ctx, key, "rotate_credentials")


@router.post("/projects/{project_id}/resources/{resource_id}/credentials:reveal", tags=["resources"])
def reveal_credentials(project_id: str, resource_id: str, request: Request, db: DB, ctx: CTX):
    """Server-side secrets are held as references; revealing one is an audited editor action."""
    p = _p(request)
    proj = _project_for(db, ctx, project_id, EDITOR, "credentials.reveal")
    from ..authz import refuse_operator_secrets
    from ..keys import require_key

    refuse_operator_secrets(db, ctx, proj.tenant_id, "credentials.reveal")
    require_key(db, proj.tenant_id)
    res = get_resource(db, proj, resource_id, ctx=ctx)
    refs = res.outputs.get("secret_refs", {})
    if not refs:
        raise errors.NotFound("this resource has no credentials")
    values = {name: read_secret(db, p.vault, ref, tenant_id=proj.tenant_id) for name, ref in refs.items()}
    out = {"user": res.outputs.get("user"), "database": res.outputs.get("database"), **values}
    conn = res.outputs.get("connect", {})
    if conn.get("driver") == "postgres" and "password" in values:
        out["connection_uri"] = (f"postgresql://{conn['user']}:{values['password']}@{conn['host']}:{conn['port']}/"
                                 f"{conn['database']}" + (f"?sslmode={conn['sslmode']}" if conn.get("sslmode") else ""))
    audit(db, ctx, "credentials.reveal", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=res.id, result="ok")
    db.commit()
    return out


class DataGrantIn(BaseModel):
    principal_id: str


@router.post("/projects/{project_id}/resources/{resource_id}/data-grants", status_code=201, tags=["resources"])
def grant_data(project_id: str, resource_id: str, body: DataGrantIn, db: DB, ctx: CTX):
    """Data access is granted separately from management access (TEN-02): a data grant lets a
    principal read through one read-only endpoint as that endpoint's database role."""
    from ..models import RoleBinding

    proj = _project_for(db, ctx, project_id, OWNER, "data_grant.create")
    ep = get_resource(db, proj, resource_id, ctx=ctx)
    if ep.kind != "endpoint" or ep.spec.get("mode") != "read_only":
        raise errors.InvalidRequest("data grants apply to read-only endpoints")
    target = db.get(Principal, body.principal_id)
    if target is None or target.tenant_id != proj.tenant_id:
        raise errors.NotFound("principal not found")
    exists = db.scalars(select(RoleBinding).where(RoleBinding.principal_id == target.id,
                                                  RoleBinding.scope_type == "data_endpoint",
                                                  RoleBinding.scope_id == ep.id)).first()
    if exists is None:
        db.add(RoleBinding(tenant_id=proj.tenant_id, principal_id=target.id, scope_type="data_endpoint",
                           scope_id=ep.id, role="reader", granted_by=ctx.principal_id))
    audit(db, ctx, "data_grant.create", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=ep.id,
          result="ok", principal_id=target.id)
    db.commit()
    return {"principal_id": target.id, "endpoint_id": ep.id, "role": "reader"}


# ---- backups and restore (DAT-01, DAT-03, DAT-04) -------------------------------------------------------------

@router.get("/projects/{project_id}/backups", tags=["backups"])
def list_backups(project_id: str, db: DB, ctx: CTX, resource_id: str | None = None):
    proj = _project_for(db, ctx, project_id, VIEWER, "backup.list")
    stmt = select(Backup).where(Backup.project_id == proj.id, Backup.deleted_at.is_(None))
    if resource_id:
        stmt = stmt.where(Backup.resource_id == resource_id)
    return {"items": [backup_view(b) for b in db.scalars(stmt.order_by(Backup.created_at))
                      if in_environment(ctx, db.get(Resource, b.resource_id))]}


@router.get("/projects/{project_id}/backup-coverage", tags=["backups"])
def backup_coverage(project_id: str, request: Request, db: DB, ctx: CTX):
    p = _p(request)
    proj = _project_for(db, ctx, project_id, VIEWER, "backup.coverage")
    plan = project_plan(db, proj)
    items = []
    for svc in db.scalars(select(Resource).where(Resource.project_id == proj.id, Resource.kind == "service",
                                                 Resource.deleted_at.is_(None))):
        m = p.registry.get(svc.service).manifest
        items.append({"service": svc.service, "covers": list(m.backup_coverage) or ["nothing: not backed up"],
                      "recovery_point_s": m.recovery.get("rpo_s"), "interval_s": plan.backup_interval_s,
                      "retention_s": plan.backup_retention_s, "point_in_time_window_s": plan.pitr_window_s})
    return {"items": items}


class BackupIn(BaseModel):
    resource_id: str


@router.post("/projects/{project_id}/backups", status_code=202, tags=["backups"])
def create_backup(project_id: str, body: BackupIn, request: Request, db: DB, ctx: CTX, key: IdemKey = None):
    """A manual backup. Allowed even when a cap stops chargeable work, so data can be exported."""
    p = _p(request)
    proj = _project_for(db, ctx, project_id, EDITOR, "backup.create")
    from ..keys import require_key

    require_key(db, proj.tenant_id)  # CMP-02
    request_ = body.model_dump()
    r = replay(db, tenant_scope=proj.tenant_id, scope_id=proj.id, key=key, type="backup.create", request=request_)
    if r:
        return r
    res = get_resource(db, proj, body.resource_id, ctx=ctx)
    kind = p.registry.get(res.service).manifest.kinds[res.kind]
    if "backup" not in kind.actions:
        raise errors.Unsupported(f"{res.service} {res.kind} cannot be backed up")
    plan = project_plan(db, proj)
    b = Backup(tenant_id=proj.tenant_id, workspace_id=proj.workspace_id, project_id=proj.id, resource_id=res.id,
               service=res.service, kind="manual", region=proj.region,
               expires_at=clock.now() + timedelta(seconds=plan.backup_retention_s))
    db.add(b)
    db.flush()
    resp = accept(db, ctx, p, type="backup.create", tenant_id=proj.tenant_id, scope_id=proj.id, request=request_,
                  params={"backup_id": b.id},
                  key=key, workspace_id=proj.workspace_id, project_id=proj.id, resource_id=res.id,
                  extra=lambda op: {"backup": backup_view(b)})
    b.operation_id = resp.headers.get("Operation-Id")
    db.commit()
    return resp


class RestoreIn(BaseModel):
    target: Literal["new_branch", "overwrite"] = "new_branch"
    name: str | None = None
    confirm: bool = False


@router.post("/projects/{project_id}/backups/{backup_id}:restore", status_code=202, tags=["backups"])
def restore_backup(project_id: str, backup_id: str, body: RestoreIn, request: Request, db: DB, ctx: CTX,
                   key: IdemKey = None):
    """Restore is an operation (DAT-03): into a new branch by default; overwriting needs confirmation."""
    p = _p(request)
    proj = _project_for(db, ctx, project_id, EDITOR, "backup.restore")
    from ..keys import require_key

    require_key(db, proj.tenant_id)  # CMP-02
    request_ = {"backup_id": backup_id, **body.model_dump()}
    r = replay(db, tenant_scope=proj.tenant_id, scope_id=proj.id, key=key, type="backup.restore", request=request_)
    if r:
        return r
    from ..strata.inactivity import refuse_if_paused

    refuse_if_paused(db, proj)  # restore the project first; its backups can be downloaded meanwhile
    b = db.get(Backup, backup_id)
    if b is None or b.project_id != proj.id or b.deleted_at is not None or b.state != "ready" or \
            not in_environment(ctx, db.get(Resource, b.resource_id)):
        raise errors.NotFound("backup not found")
    source = db.get(Resource, b.resource_id)
    from ..states import transition

    if body.target == "overwrite":
        if not body.confirm:
            raise errors.PreconditionFailed("overwriting a running database needs explicit confirmation",
                                            scope=source.id, next_step="Resend with confirm=true, or restore into a new branch.")
        if source.deleted_at is not None:
            raise errors.Conflict("the source no longer exists; restore into a new branch")
        params = {"revert_to": {source.id: source.state}}  # undone if cancelled before it starts
        transition(source, "updating", f"restoring backup {b.id}")
        target = source
        audit(db, ctx, "backup.restore.overwrite", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=source.id,
              result="confirmed", backup_id=b.id)
    else:
        params = None  # a cancel before it starts discards the new branch (_revert_pending)
        name = body.name or f"restore-{b.id[-8:]}"
        check_name(name)
        if source.kind != "branch":
            raise errors.Unsupported("restore into a new branch applies to database branches")
        target = Resource(tenant_id=proj.tenant_id, workspace_id=proj.workspace_id, project_id=proj.id,
                          parent_id=source.parent_id, service=source.service, kind="branch", name=name,
                          spec={"restore_from_backup": b.id}, region=proj.region, isolation=proj.isolation,
                          uniq_key=uniq_key(proj.id, source.parent_id, "branch", name),
                          adapter_version=source.adapter_version, environment_id=source.environment_id)
        db.add(target)
        try:
            db.flush()
        except IntegrityError:
            db.rollback()  # before touching any loaded object again
            return conflict_or_replay(db, errors.Conflict(f"a branch named {name} exists",
                                                          next_step="Choose another name."),
                                      tenant_scope=proj.tenant_id, scope_id=proj.id, key=key, type="backup.restore",
                                      request=request_)
    return accept(db, ctx, p, type="backup.restore", tenant_id=proj.tenant_id, scope_id=proj.id, request=request_,
                  key=key, workspace_id=proj.workspace_id, project_id=proj.id, resource_id=target.id, params=params)


@router.get("/projects/{project_id}/backups/{backup_id}/download", tags=["backups"])
def download_backup(project_id: str, backup_id: str, request: Request, db: DB, ctx: CTX):
    """Export path that does not need the engine running (FIN-03)."""
    from pathlib import Path

    p = _p(request)
    proj = _project_for(db, ctx, project_id, EDITOR, "backup.download")
    from ..authz import refuse_operator_secrets

    # A backup is the whole database: its end users' password hashes and tokens, the app's own
    # secrets in its tables. A copy outlives the grant, as a revealed key would (TM-ACCESS-3).
    refuse_operator_secrets(db, ctx, proj.tenant_id, "backup.download")
    from ..keys import require_key

    require_key(db, proj.tenant_id)  # CMP-02
    b = db.get(Backup, backup_id)
    if b is None or b.project_id != proj.id or b.deleted_at is not None or b.state != "ready" or \
            not in_environment(ctx, db.get(Resource, b.resource_id)):
        raise errors.NotFound("backup not found")
    data = p.vault.decrypt(Path(b.artifact["path"]).read_bytes())
    audit(db, ctx, "backup.download", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=b.resource_id,
          result="ok", backup_id=b.id, bytes=len(data))
    db.commit()
    return Response(data, media_type="application/octet-stream")


# ---- observability (OBS-01, OBS-02, OBS-03, OBS-04) ---------------------------------------------------------

@router.get("/projects/{project_id}/health", tags=["observability"])
def health(project_id: str, request: Request, db: DB, ctx: CTX):
    p = _p(request)
    proj = _project_for(db, ctx, project_id, VIEWER, "project.health")
    now = clock.now()
    services = []
    for svc in db.scalars(select(Resource).where(Resource.project_id == proj.id, Resource.kind == "service",
                                                 Resource.deleted_at.is_(None))):
        h = p.registry.get(svc.service).health()
        # An environment-bound identity (PRJ-06) sees its own environment's resources only.
        degraded = [r for r in db.scalars(select(Resource).where(Resource.project_id == proj.id,
                                                                 Resource.service == svc.service,
                                                                 Resource.deleted_at.is_(None)))
                    if r.state in ("degraded", "unavailable", "failed")
                    and (not ctx.environment_id or r.environment_id == ctx.environment_id)]
        state = "degraded" if degraded or h.get("status") != "healthy" else svc.state
        services.append({"service": svc.service, "state": state, "since": svc.state_changed_at.isoformat(),
                         "engine_health": h, "observed_at": svc.observed_at.isoformat() if svc.observed_at else None,
                         "observed_age_s": round((now - svc.observed_at).total_seconds(), 3) if svc.observed_at else None,
                         "affected_resources": [{"id": r.id, "kind": r.kind, "state": r.state,
                                                 "reason": r.state_reason, "since": r.state_changed_at.isoformat()}
                                                for r in degraded]})
    incidents = [{"id": i.id, "title": i.title, "services": i.services, "since": i.created_at.isoformat()}
                 for i in db.scalars(select(Incident).where(Incident.region == proj.region,
                                                            Incident.resolved_at.is_(None)))
                 if not i.services or set(i.services) & {s["service"] for s in services}]
    ops_q = select(Operation).where(Operation.project_id == proj.id, Operation.tenant_id == proj.tenant_id)
    if ctx.environment_id:  # its environment's operations, as GET /operations/{id} allows it
        ops_q = ops_q.where(Operation.resource_id.in_(
            select(Resource.id).where(Resource.environment_id == ctx.environment_id)))
    ops = db.scalars(ops_q.order_by(Operation.created_at.desc()).limit(10)).all()
    return {"project": project_view(db, proj), "services": services, "platform_incidents": incidents,
            "recent_operations": [{"id": o.id, "type": o.type, "state": o.state, "at": o.updated_at.isoformat(),
                                   "failure_class": o.failure_class} for o in ops],
            "generated_at": now.isoformat()}


@router.get("/projects/{project_id}/logs", tags=["observability"])
def logs(project_id: str, db: DB, ctx: CTX, request_id: str | None = None, service: str | None = None,
         level: str | None = None, q: str | None = None, since: str | None = None, limit: int = 200):
    proj = _project_for(db, ctx, project_id, VIEWER, "logs.read")
    stmt = select(LogEntry).where(LogEntry.tenant_id == proj.tenant_id, LogEntry.project_id == proj.id)
    if ctx.environment_id:  # an environment-bound identity reads its environment's resources' logs only
        stmt = stmt.where(LogEntry.resource_id.in_(
            select(Resource.id).where(Resource.environment_id == ctx.environment_id)))
    if request_id:
        stmt = stmt.where(LogEntry.request_id == request_id)
    if service:  # one service, or several comma-separated (the dashboard's "all data-plane sources")
        stmt = stmt.where(LogEntry.service.in_(service.split(",")[:20]))
    if level:
        stmt = stmt.where(LogEntry.level.in_(level.split(",")[:4]))
    if q:
        stmt = stmt.where(LogEntry.message.contains(q))
    if since:
        from datetime import datetime

        try:
            when = clock.as_utc(datetime.fromisoformat(since))
        except ValueError:
            raise errors.InvalidRequest("since must be an ISO 8601 time",
                                        next_step="e.g. since=2026-01-31T09:00:00Z") from None
        stmt = stmt.where(LogEntry.created_at >= when)
    if limit < 1:
        raise errors.InvalidRequest("limit must be at least 1")
    rows = db.scalars(stmt.order_by(LogEntry.id.desc()).limit(min(limit, 1000))).all()
    return {"items": [{"at": e.created_at.isoformat(), "service": e.service, "level": e.level, "message": e.message,
                       "request_id": e.request_id, "resource_id": e.resource_id, "region": e.region, "attrs": e.attrs}
                      for e in rows]}


@router.get("/projects/{project_id}/metrics", tags=["observability"])
def metrics(project_id: str, request: Request, db: DB, ctx: CTX):
    """The console's metrics. OpenTelemetry export sends these same values (OBS-05)."""
    from ..telemetry import console_metrics

    proj = _project_for(db, ctx, project_id, VIEWER, "metrics.read")
    return console_metrics(db, proj, _p(request).registry, environment_id=ctx.environment_id)


@router.get("/projects/{project_id}/metrics/series", tags=["observability"])
def metric_series(project_id: str, db: DB, ctx: CTX, metric: str = "management.requests", minutes: int = 60,
                  step_s: int = 60):
    """Request rate, latency percentiles and errors over time (OBS-03). Percentiles are within the
    published tolerance of the exact values."""
    from ..series import TOLERANCE, query

    proj = _project_for(db, ctx, project_id, VIEWER, "metrics.read")
    now = clock.now()
    if ctx.environment_id:
        # The series are kept per project (every environment's requests together), so an identity
        # bound to one environment (PRJ-06) reads none: its own resources are in GET /metrics and /logs.
        return {"metric": metric, "tolerance": TOLERANCE, "points": [], "environment_id": ctx.environment_id}
    return {"metric": metric, "tolerance": TOLERANCE,
            "points": query(db, proj.id, metric, now - timedelta(minutes=min(minutes, 7 * 1440)), now, step_s)}


@router.get("/projects/{project_id}/usage", tags=["billing"])
def project_usage(project_id: str, db: DB, ctx: CTX, period: str | None = None):
    proj = _project_for(db, ctx, project_id, VIEWER, "usage.read")
    return summary(db, proj.tenant_id, period or period_of(clock.now()), proj.id)


# ---- operations (API-03) ----------------------------------------------------------------------------------------

def _op_for(db, ctx, op_id: str, level: int, action: str) -> Operation:
    op = db.get(Operation, op_id)
    if op is None:
        raise errors.NotFound("operation not found")
    if op.tenant_id is None:
        require_platform(ctx)
        return op
    if op.project_id:
        proj = db.get(Project, op.project_id)
        if op.type == "project.transfer_tenant" and (proj is None or proj.tenant_id != op.tenant_id):
            # The accepting tenant's own operation, before the project became its own (or after a
            # failed attempt): the destination's administrators, as for accepting it.
            from ..authz import require_tenant_admin

            require_tenant_admin(db, ctx, op.tenant_id, action)
            return op
        if proj is None or proj.tenant_id != op.tenant_id:
            # The project moved to another tenant (PRJ-07): its earlier operations stay the
            # history of the tenant that ran them, and no one can act on them any more, nor read
            # them through the project: not the old owner (it lost the project), nor the new one.
            if ctx.is_platform and level <= VIEWER:
                return op
            raise errors.NotFound("operation not found")
        authorize(db, ctx, action, level, tenant_id=proj.tenant_id, workspace_id=proj.workspace_id,
                  project_id=proj.id)
        if ctx.environment_id and not _in_environment(db, op.resource_id, ctx.environment_id):
            raise errors.NotFound("operation not found")  # an environment-bound identity sees its own only
    elif op.workspace_id:
        authorize(db, ctx, action, level, tenant_id=op.tenant_id, workspace_id=op.workspace_id)
    elif not ctx.is_platform:
        # Tenant-level operations (onboarding, offboarding, keys): tenant administrators, or the
        # requester reading its own. Not every credential that carries the tenant's ID.
        from ..authz import is_tenant_admin, require_tenant_admin

        if ctx.kind == "operator":
            require_tenant_admin(db, ctx, op.tenant_id, action)
        elif not is_tenant_admin(db, ctx, op.tenant_id) and not (
                level <= VIEWER and ctx.principal_id and ctx.principal_id == op.requester_id):
            raise errors.NotFound("operation not found")
    return op


def _in_environment(db, resource_id: str | None, environment_id: str) -> bool:
    res = db.get(Resource, resource_id) if resource_id else None
    return res is not None and res.environment_id == environment_id


@router.get("/operations/{op_id}", tags=["operations"])
def get_operation(op_id: str, db: DB, ctx: CTX):
    """The same fields whichever client started or reads it (CX-01, CX-06)."""
    return operation_view(db, _op_for(db, ctx, op_id, VIEWER, "operation.read"))


@router.get("/projects/{project_id}/operations", tags=["operations"])
def list_operations(project_id: str, db: DB, ctx: CTX, limit: int = 50, state: str | None = None,
                    type: str | None = None, automatic: bool = True):
    """Newest first. `state` (e.g. failed) and `type` (e.g. backup.create) narrow it; several
    values are comma-separated. `automatic=false` leaves out what scale-to-zero does by itself
    (the controller pausing an idle database, a request waking it), counted in
    `automatic_hidden`; each item says whether it is `automatic`."""
    proj = _project_for(db, ctx, project_id, VIEWER, "operation.list")
    # The current owner's operations only: a transferred project's earlier ones are its old owner's.
    stmt = select(Operation).where(Operation.project_id == proj.id, Operation.tenant_id == proj.tenant_id)
    if state:
        stmt = stmt.where(Operation.state.in_(state.split(",")[:20]))
    if type:
        stmt = stmt.where(Operation.type.in_(type.split(",")[:20]))
    if ctx.environment_id:
        stmt = stmt.where(Operation.resource_id.in_(
            select(Resource.id).where(Resource.environment_id == ctx.environment_id)))
    is_auto = Operation.type.in_(AUTOMATIC_OPERATIONS) & (Operation.requester_id == SYSTEM.principal_id)
    hidden = 0
    if not automatic:
        hidden = db.scalar(select(func.count()).select_from(stmt.where(is_auto).subquery())) or 0
        stmt = stmt.where(~is_auto)
    ops = db.scalars(stmt.order_by(Operation.created_at.desc()).limit(min(limit, 200)))
    items = []
    for o in ops:
        v = operation_view(db, o)
        v["automatic"] = o.type in AUTOMATIC_OPERATIONS and o.requester_id == SYSTEM.principal_id
        items.append(v)
    return {"items": items, "automatic_hidden": hidden}


# What scale-to-zero does by itself: pausing an idle database (or one at a cap) and waking it for a
# request. Hidden from the Operations page unless asked for, when the system started them.
AUTOMATIC_OPERATIONS = ("resource.suspend", "resource.resume")


@router.post("/operations/{op_id}:cancel", tags=["operations"])
def cancel_operation(op_id: str, request: Request, db: DB, ctx: CTX):
    op = _op_for(db, ctx, op_id, EDITOR, "operation.cancel")
    cancel_op(db, ctx, op)
    db.commit()
    return operation_view(db, op)


def cancel_op(db, ctx, op: Operation) -> None:
    """Cancel an authorized caller's operation: at once if no step has run, else at the current
    step if that step allows it; otherwise Conflict. Not committed."""
    from ..operations import WORKFLOWS

    if op.state in ("succeeded", "failed", "cancelled"):
        raise errors.Conflict(f"operation already {op.state}", scope=op.id)
    wf = WORKFLOWS[op.type]
    if op.state in ("accepted", "awaiting_approval") and op.current_step == 0:
        op.state, op.failure_class, op.finished_at = "cancelled", "cancelled", clock.now()
        op.failure_reason = "cancelled before any step ran"
        _revert_pending(db, op)
    elif op.current_step < len(op.steps) and wf.step(op).cancellable:
        op.cancel_requested = True
    else:
        raise errors.Conflict("the current step cannot be cancelled", scope=op.id,
                              next_step="Wait for the operation to finish, then reverse it.")
    audit(db, ctx, "operation.cancel", tenant_id=op.tenant_id, project_id=op.project_id, operation_id=op.id,
          result=op.state)


@router.post("/operations/{op_id}:retry", tags=["operations"])
def retry_operation(op_id: str, request: Request, db: DB, ctx: CTX):
    """Retry a failed operation under the same ID, from the step that failed. Steps that completed
    are kept and not run again: what they allocated is reused and not charged again."""
    from ..operations import retry

    op = _op_for(db, ctx, op_id, EDITOR, "operation.retry")
    retry(db, op, _p(request))
    audit(db, ctx, "operation.retry", tenant_id=op.tenant_id, project_id=op.project_id, operation_id=op.id,
          result="accepted")
    db.commit()
    from ..operations import API_RUN

    if op.type in API_RUN:  # run here: the controller can't (e.g. strata/functions needs AWS)
        API_RUN[op.type](_p(request), op.id)
        db.refresh(op)
    return operation_view(db, op)


@router.get("/operations/{op_id}/events", tags=["operations"])
def operation_events(op_id: str, db: DB, ctx: CTX):
    """The operation's timeline: what happened to each step, in order (started, waiting for what,
    retry scheduled, interrupted and resumed, retried, completed, failed)."""
    op = _op_for(db, ctx, op_id, VIEWER, "operation.read")
    events = [{"step": s["name"], **e} for s in op.steps for e in s.get("history", [])]
    events.sort(key=lambda e: e["at"])
    return {"operation_id": op.id, "state": op.state, "events": events}


# States a handler moves an object into before accepting its operation (update, scale, resume,
# delete, disable). An operation cancelled or rejected before its first step undoes them.
PRE_TRANSITION_STATES = ("updating", "scaling", "resuming", "deleting")
NOT_STARTED = "operation cancelled before it started"


def _revert_pending(db, op: Operation) -> None:
    """An operation cancelled or rejected before any step ran leaves nothing mid-transition: a
    create (a resource, a restore into a new branch, an environment, a manual backup) leaves
    nothing half-made behind, nor holds a name; and an object a handler moved into updating,
    scaling, resuming or deleting goes back to the state recorded when the operation was accepted.

    Nothing ran, so nothing was allocated or released: the state is set back directly. Some of
    these reverts are not forward transitions (scaling -> ready, deleting -> ready), which
    states.transition refuses by design."""
    from ..states import TERMINAL

    now = clock.now()
    creates = op.type in ("resource.create", "service.enable", "backup.restore_to_point") or \
        (op.type == "backup.restore" and op.request.get("target", "new_branch") == "new_branch")
    if creates and op.resource_id:
        r = db.get(Resource, op.resource_id)
        if r is not None and r.state == "creating":
            r.state, r.deleted_at, r.uniq_key = TERMINAL, now, None
    if op.type == "backup.create" and op.request.get("backup_id"):
        b = db.get(Backup, op.request["backup_id"])
        if b is not None and b.state == "creating":
            b.state, b.deleted_at = "cancelled", now  # never taken: nothing to keep or restore
    if op.type == "environment.create" and op.request.get("environment_id"):
        env = db.get(Environment, op.request["environment_id"])
        if env is not None and env.state == "creating" and env.deleted_at is None:
            env.state, env.deleted_at, env.uniq_key = "deleted", now, None  # frees the name
    if op.type == "service.enable" and op.project_id:
        # Dependencies this enable created with it (e.g. ec for vector) go too; ones that already
        # existed were never touched by it.
        for r in db.scalars(select(Resource).where(
                Resource.project_id == op.project_id, Resource.kind == "service",
                Resource.service.in_(op.request.get("chain") or []), Resource.deleted_at.is_(None),
                Resource.state == "creating", Resource.last_operation_id == op.id)):
            r.state, r.deleted_at, r.uniq_key = TERMINAL, now, None
    if op.type == "project.create" and op.project_id:
        pr = db.get(Project, op.project_id)
        if pr is not None and pr.state == "creating":
            pr.state, pr.deleted_at, pr.uniq_key = TERMINAL, now, None
    if op.type == "project.transfer_tenant":
        from ..transfers import withdraw_unstarted

        withdraw_unstarted(db, op)
    for oid, previous in (op.request.get("revert_to") or {}).items():
        obj = db.get(Resource, oid) or db.get(Project, oid)
        if obj is None or obj.deleted_at is not None or obj.state == previous \
                or obj.state not in PRE_TRANSITION_STATES or previous in PRE_TRANSITION_STATES:
            continue
        obj.state, obj.state_reason, obj.state_changed_at = previous, NOT_STARTED, now
        if isinstance(obj, Resource) and op.type == "resource.update" and "previous_spec" in op.request:
            obj.spec = op.request["previous_spec"]
            obj.generation = op.request.get("previous_generation", obj.generation)


# The level a person needs to start each operation that policy can hold for approval (the handlers'
# own checks): the delegating person approves only while they still hold it. EDITOR otherwise.
OPERATION_LEVEL = {"project.delete": OWNER, "service.disable": OWNER}


@router.post("/operations/{op_id}:approve", tags=["operations"])
def approve_operation(op_id: str, db: DB, ctx: CTX):
    """An agent's action that policy holds for approval waits for the delegating person or a
    project owner. The agent cannot approve its own request."""
    op = _op_for(db, ctx, op_id, VIEWER, "operation.approve")
    if op.state != "awaiting_approval":
        raise errors.Conflict(f"operation is {op.state}", scope=op.id)
    if ctx.is_delegated or ctx.kind == "agent":
        raise errors.Forbidden("an agent cannot approve actions", scope=op.id)
    proj = db.get(Project, op.project_id)
    if proj is None or proj.tenant_id != op.tenant_id:  # _op_for lets only the transfer's own through
        raise errors.Conflict("this operation does not wait on a project of its tenant", scope=op.id)
    level = effective_level(db, ctx, proj.tenant_id, proj.workspace_id, proj.id)[0]
    is_owner = level >= OWNER
    if ctx.principal_id != op.on_behalf_of and not is_owner:
        raise errors.Forbidden("only the delegating person or a project owner can approve", scope=op.id)
    if not is_owner:
        # The delegating person approves only while they could still do it themselves, and only
        # while the delegation that requested it stands.
        from ..models import Delegation

        dlg = db.get(Delegation, op.delegation_id) if op.delegation_id else None
        if level < OPERATION_LEVEL.get(op.type, EDITOR) \
                or (op.delegation_id and (dlg is None or dlg.revoked_at is not None)):
            raise errors.Forbidden("you can no longer approve this: your access or the delegation changed",
                                   scope=op.id, next_step="Ask a project owner.")
    _apply_pending_transition(db, op)
    op.state, op.approved_by = "accepted", ctx.principal_id
    audit(db, ctx, "operation.approve", tenant_id=op.tenant_id, project_id=op.project_id, operation_id=op.id,
          result="approved")
    db.commit()
    return operation_view(db, op)


def _apply_pending_transition(db, op: Operation) -> None:
    from ..states import can_transition, transition

    target = {"resource.delete": "deleting", "project.delete": "deleting"}.get(op.type)
    if not target:
        return
    obj = db.get(Resource, op.resource_id) if op.type == "resource.delete" else db.get(Project, op.project_id)
    if obj is not None and can_transition(obj.state, target):
        transition(obj, target)


@router.post("/operations/{op_id}:reject", tags=["operations"])
def reject_operation(op_id: str, db: DB, ctx: CTX):
    op = _op_for(db, ctx, op_id, EDITOR, "operation.reject")
    if op.state != "awaiting_approval":
        raise errors.Conflict(f"operation is {op.state}", scope=op.id)
    if ctx.kind == "agent":
        raise errors.Forbidden("an agent cannot reject actions")
    op.state, op.failure_class, op.failure_reason, op.finished_at = "cancelled", "rejected", \
        f"rejected by {ctx.principal_id}", clock.now()
    _revert_pending(db, op)
    audit(db, ctx, "operation.reject", tenant_id=op.tenant_id, project_id=op.project_id, operation_id=op.id,
          result="rejected")
    db.commit()
    return operation_view(db, op)


# ---- data path (SUB-03): what a connection to an endpoint does ---------------------------------------------

class ConnectIn(BaseModel):
    endpoint_id: str
    user: str
    password: str


@router.post("/dataplane/connect", tags=["data-path"])
def connect(body: ConnectIn, request: Request, db: DB):
    """Stands in for the connection layer in front of the engine. A connection to a suspended
    endpoint resumes it without the developer acting, after admission against limits and budget."""
    from ..crypto import eq
    from ..operations import submit

    import time as _time

    started = _time.perf_counter()
    p = _p(request)
    res = db.get(Resource, body.endpoint_id)
    if res is None or res.deleted_at is not None or res.kind not in ("endpoint", "session"):
        raise errors.Unauthorized("authentication failed")
    ref = res.outputs.get("secret_refs", {}).get("password")
    if not ref or res.outputs.get("user") != body.user or \
            not eq(read_secret(db, p.vault, ref, tenant_id=res.tenant_id), body.password):
        _data_path_event(db, res, started, ok=False, level="warn",
                         message=f"connection refused: authentication failed for user {body.user[:63]!r}")
        db.commit()
        raise errors.Unauthorized("authentication failed")
    from ..keys import require_key

    try:
        require_key(db, res.tenant_id)  # CMP-02: no data served while the tenant's key is refused
    except errors.ControlPlaneError:
        _data_path_event(db, res, started, ok=False, level="warn",
                         message="connection refused: the tenant's customer-managed key is unavailable")
        db.commit()
        raise
    proj = db.get(Project, res.project_id)
    from ..strata import inactivity

    row = inactivity.paused_row(db, res.project_id)
    if row is not None:
        # Paused for inactivity: refused, never woken (unlike a database asleep from scale to zero).
        _data_path_event(db, res, started, ok=False, level="warn", message=f"connection refused: {row.state} project "
                                                                           "(paused for inactivity)")
        db.commit()
        raise inactivity.paused_error(row, proj)
    res.last_activity_at = clock.now()
    if res.project_id and not getattr(getattr(request, "state", None), "strata_wake", False):
        # A direct connection is activity; a data-plane request's wake is counted by the request itself.
        inactivity.touch_in(db, p, res.project_id, "postgres")
    if res.state in ACTIVE_COMPUTE:
        _data_path_event(db, res, started, ok=True)
        db.commit()
        return {"status": "ready", "endpoint": res.outputs.get("host"), "connect": res.outputs.get("connect")}
    if res.state != "suspended":
        db.commit()
        return JSONResponse({"status": res.state, "retry_after_s": 1}, status_code=503)
    cu = start_cu(res.spec)
    try:
        p.admission.check(db, tenant=db.get(Tenant, res.tenant_id), project=proj, region=res.region,
                          need_cu_s=cu * p.settings.admission_window_s, what="resume",
                          environment_id=res.environment_id)
    except errors.ControlPlaneError as exc:
        db.commit()
        raise exc  # refused: nothing allocated, the reason is returned
    from ..states import transition

    transition(res, "resuming")
    _data_path_event(db, res, started, ok=True, message=f"connection to suspended {res.kind} {res.name}: resuming")
    op = submit(db, SYSTEM, type="resource.resume", tenant_id=res.tenant_id, scope_id=res.project_id,
                request={"resource_id": res.id, "trigger": "connection"},
                ttl_hours=p.settings.idempotency_ttl_hours, workspace_id=res.workspace_id, project_id=res.project_id,
                resource_id=res.id, idempotency_key=f"connect:{res.id}:{res.state_changed_at.isoformat()}")
    db.commit()
    return JSONResponse({"status": "resuming", "operation_id": op.id,
                         "resume_target_s": p.registry.get(res.service).manifest.resume_target_s}, status_code=202)


def _data_path_event(db, res: Resource, started: float, *, ok: bool, message: str | None = None,
                     level: str = "info") -> None:
    """Connection decisions are part of the database's logs (OBS-02) and its connection series (OBS-03)."""
    import time as _time

    from ..observability import log as write_log
    from ..series import record

    ms = (_time.perf_counter() - started) * 1000
    record(db, tenant_id=res.tenant_id, project_id=res.project_id, metric="data.connections", latencies_ms=[ms],
           errors=0 if ok else 1, environment_id=res.environment_id)
    if message:
        write_log(db, tenant_id=res.tenant_id, project_id=res.project_id, region=res.region, service=res.service,
                  resource_id=res.id, level=level, message=message, source="data-path")


class ActivityIn(BaseModel):
    endpoint_id: str
    load_cu: float | None = None


@router.post("/dataplane/activity", tags=["data-path"])
def activity(body: ActivityIn, request: Request, db: DB):
    """Load and activity reported by the data plane. The platform scales between min_cu and
    max_cu; customers never set thresholds (SUB-09)."""
    from ..crypto import dataplane_caller

    p = _p(request)
    if not dataplane_caller(request):
        raise errors.Unauthorized("data-plane credential required")
    # Metering and resizing lock the compute's row and its tenant's allowance; the controller's
    # metering pass takes the same rows for the tenant's other computes, in its own order. When
    # the two cross, Postgres cancels one (found at 800 running databases in the capacity test).
    # A report is safe to repeat, so the one cancelled starts again.
    for attempt in range(LOCK_CONFLICT_RETRIES + 1):
        try:
            return _activity(p, body, db)
        except OperationalError as exc:
            if attempt == LOCK_CONFLICT_RETRIES or not lock_conflict(exc):
                raise
            db.rollback()


LOCK_CONFLICT_RETRIES = 2


def lock_conflict(exc: OperationalError) -> bool:
    """A deadlock (40P01) or serialization failure (40001): the transaction did nothing, and the
    same work tried again normally succeeds."""
    return getattr(getattr(exc, "orig", None), "sqlstate", None) in ("40P01", "40001")


def _activity(p, body: ActivityIn, db):
    res = db.get(Resource, body.endpoint_id)
    if res is None or res.deleted_at is not None:
        raise errors.NotFound("not found")
    res.last_activity_at = clock.now()
    if body.load_cu is not None and res.state == "ready" and res.current_cu > 0:
        lo, hi = float(res.spec.get("min_cu", 0)), float(res.spec.get("max_cu", 1))
        target = max(lo, 0.25, min(hi, body.load_cu))
        if target != res.current_cu:
            p.meter(db, res)
            try:
                p.capacity.allocate(db, res, target, software_version=res.placement.get("software_version", ""))
            except errors.CapacityExhausted:
                pass  # stay at the current size; the floor is already held
    db.commit()
    return {"current_cu": res.current_cu, "min_cu": res.spec.get("min_cu", 0), "max_cu": res.spec.get("max_cu", 1)}


# ---- workspace resources (TEN-07) ------------------------------------------------------------------------------

class WorkspaceResourceIn(BaseModel):
    kind: Literal["notebook", "sql_file", "dataset"]
    name: str
    content: Any = None


@router.post("/workspaces/{workspace_id}/resources", status_code=202, tags=["workspaces"])
def create_workspace_resource(workspace_id: str, body: WorkspaceResourceIn, request: Request, db: DB, ctx: CTX,
                              key: IdemKey = None):
    p = _p(request)
    w = get_workspace(db, workspace_id)
    authorize(db, ctx, "workspace_resource.create", EDITOR, tenant_id=w.tenant_id, workspace_id=w.id)
    request_ = body.model_dump()
    r = replay(db, tenant_scope=w.tenant_id, scope_id=w.id, key=key, type="resource.create", request=request_)
    if r:
        return r
    require_tenant_ready(get_tenant(db, w.tenant_id))
    check_name(body.name)
    t = get_tenant(db, w.tenant_id)
    res = Resource(tenant_id=w.tenant_id, workspace_id=w.id, project_id=None, service="workspace", kind=body.kind,
                   name=body.name, spec={"content": body.content}, region=t.home_region,
                   uniq_key=uniq_key(w.id, None, body.kind, body.name), adapter_version="1.0")
    db.add(res)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()  # before touching any loaded object again
        return conflict_or_replay(db, errors.Conflict(f"a {body.kind} named {body.name} exists in this workspace",
                                                      scope=w.id, next_step="Choose another name."),
                                  tenant_scope=w.tenant_id, scope_id=w.id, key=key, type="resource.create",
                                  request=request_)
    size = len(str(body.content or "").encode())
    p.ledger.record(db, event_id=f"{res.id}:created", tenant_id=w.tenant_id, workspace_id=w.id, service="workspace",
                    resource_id=res.id, unit="workspace.byte_hour", quantity=float(size), region=t.home_region,
                    isolation="shared", occurred_at=clock.now())
    return accept(db, ctx, p, type="resource.create", tenant_id=w.tenant_id, scope_id=w.id, request=request_, key=key,
                  workspace_id=w.id, resource_id=res.id)


@router.get("/workspaces/{workspace_id}/resources", tags=["workspaces"])
def list_workspace_resources(workspace_id: str, db: DB, ctx: CTX):
    w = get_workspace(db, workspace_id)
    authorize(db, ctx, "workspace_resource.list", VIEWER, tenant_id=w.tenant_id, workspace_id=w.id)
    return {"items": [resource_view(r) for r in db.scalars(select(Resource).where(
        Resource.workspace_id == w.id, Resource.project_id.is_(None), Resource.deleted_at.is_(None)))]}


def _workspace_reader(db, ctx, w: Workspace) -> None:
    """Workspace members per their grants; a project's service identity reads only the
    resources of the workspace its project belongs to."""
    if ctx.kind == "service":
        sp = db.get(Principal, ctx.principal_id)
        proj = db.get(Project, sp.project_id) if sp and sp.project_id else None
        if proj is not None and proj.workspace_id == w.id and proj.deleted_at is None:
            return
        raise errors.NotFound("not found")
    authorize(db, ctx, "workspace_resource.read", VIEWER, tenant_id=w.tenant_id, workspace_id=w.id)


@router.get("/workspaces/{workspace_id}/resources/{resource_id}/content", tags=["workspaces"])
def read_workspace_resource(workspace_id: str, resource_id: str, db: DB, ctx: CTX):
    w = get_workspace(db, workspace_id)
    _workspace_reader(db, ctx, w)
    r = db.get(Resource, resource_id)
    if r is None or r.workspace_id != w.id or r.project_id is not None or r.deleted_at is not None:
        raise errors.NotFound("not found")
    audit(db, ctx, "workspace_resource.read", tenant_id=w.tenant_id, workspace_id=w.id, resource_id=r.id, result="ok")
    db.commit()
    return {"id": r.id, "kind": r.kind, "name": r.name, "content": r.spec.get("content")}


@router.delete("/workspaces/{workspace_id}/resources/{resource_id}", status_code=202, tags=["workspaces"])
def delete_workspace_resource(workspace_id: str, resource_id: str, request: Request, db: DB, ctx: CTX,
                              key: IdemKey = None):
    w = get_workspace(db, workspace_id)
    authorize(db, ctx, "workspace_resource.delete", EDITOR, tenant_id=w.tenant_id, workspace_id=w.id)
    r = db.get(Resource, resource_id)
    if r is None or r.workspace_id != w.id or r.project_id is not None or r.deleted_at is not None:
        raise errors.NotFound("not found")
    from ..states import transition

    revert_to = {r.id: r.state}  # undone if cancelled before it starts
    transition(r, "deleting")
    return accept(db, ctx, _p(request), type="resource.delete", tenant_id=w.tenant_id, scope_id=w.id,
                  request={"resource_id": r.id}, key=key, workspace_id=w.id, resource_id=r.id,
                  params={"revert_to": revert_to})


# ---- alerts (OBS-04) -----------------------------------------------------------------------------------------

@router.get("/tenants/{tenant_id}/alerts", tags=["observability"])
def list_alerts(tenant_id: str, db: DB, ctx: CTX, project_id: str | None = None, state: str | None = None):
    from ..models import Alert

    get_tenant(db, tenant_id)
    alert_reader(db, ctx, tenant_id)
    stmt = select(Alert).where(Alert.tenant_id == tenant_id)
    if project_id:
        stmt = stmt.where(Alert.project_id == project_id)
    if state:
        stmt = stmt.where(Alert.state == state)
    items = [_alert_view(a) for a in db.scalars(stmt.order_by(Alert.created_at)) if alert_visible(db, ctx, a)]
    from ..integrations import links_for

    tickets = links_for(db, [a["id"] for a in items])
    for a in items:
        a["tickets"] = tickets.get(a["id"], [])
    # Totals by state, test alerts (from "Send a test") left out: they say nothing about the project.
    totals = {"open": 0, "acknowledged": 0, "resolved": 0}
    for a in items:
        if not a["test"]:
            totals[a["state"]] = totals.get(a["state"], 0) + 1
    return {"items": items, "totals": totals, "tests": sum(1 for a in items if a["test"])}


def alert_reader(db, ctx, tenant_id: str, action: str = "alert.read") -> None:
    """Who may read a tenant's alerts at all (GET /tenants/{id}/alerts and GET /alerts/{id} alike):
    the platform; an operator through an active grant, as for the rest of the tenant; any other
    credential of the tenant except a publishable key, which ships inside client apps. Which alerts
    each reader sees is alert_visible."""
    from ..authz import deny, require_tenant_admin

    if ctx.is_platform:
        return
    if ctx.kind == "operator":
        require_tenant_admin(db, ctx, tenant_id, action)
        return
    if ctx.tenant_id != tenant_id:
        raise errors.NotFound("not found")
    if ctx.kind == "publishable":
        deny(db, ctx, action, "publishable-key", tenant_id, None, None)
        raise errors.Forbidden("a publishable key cannot read alerts", scope=tenant_id,
                               next_step="Use a member's credential.")


def alert_visible(db, ctx, a) -> bool:
    """A project's alert: whoever reads that project. A tenant-level alert (budgets, the tenant's
    channels, keys): the tenant's members, i.e. a credential with a tenant role (not a project or
    environment identity) or an operator with a grant. Call after alert_reader."""
    from ..authz import has_tenant_role

    if ctx.is_platform:
        return True
    if a.project_id:
        pr = db.get(Project, a.project_id)
        return pr is not None and effective_level(db, ctx, a.tenant_id, pr.workspace_id, pr.id)[0] >= VIEWER
    return ctx.kind == "operator" or has_tenant_role(db, ctx, a.tenant_id)


def _alert_view(a) -> dict:
    from ..notify import resolved_at, rule_id_of

    return {"id": a.id, "kind": a.kind, "severity": a.severity, "reason": a.reason,
            "action_required": a.action_required, "project_id": a.project_id, "resource_id": a.resource_id,
            "state": a.state, "assignee_id": a.assignee_id, "history": a.history, "created_at": a.created_at.isoformat(),
            "test": a.kind == "test", "rule_id": rule_id_of(a), "resolved_at": resolved_at(a)}


class AlertAction(BaseModel):
    action: Literal["acknowledge", "assign", "resolve"]
    assignee_id: str | None = None
    note: str | None = None


@router.post("/alerts/{alert_id}/actions", tags=["observability"])
def alert_action(alert_id: str, body: AlertAction, db: DB, ctx: CTX):
    from ..authz import require_tenant_admin
    from ..models import Alert

    a = db.get(Alert, alert_id)
    if a is None or (ctx.tenant_id != a.tenant_id and ctx.kind != "operator"):
        raise errors.NotFound("not found")
    require_tenant_admin(db, ctx, a.tenant_id, f"alert.{body.action}")
    if body.action == "assign":
        who = db.get(Principal, body.assignee_id) if body.assignee_id else None
        if body.assignee_id and (who is None or who.tenant_id != a.tenant_id):
            raise errors.InvalidRequest("assign to a member of this tenant", next_step="Use a member's principal ID.")
        a.assignee_id = body.assignee_id
    a.state = {"acknowledge": "acknowledged", "assign": a.state if a.state != "open" else "acknowledged",
               "resolve": "resolved"}[body.action]
    a.history = [*a.history, {"at": clock.now().isoformat(), "event": body.action, "by": ctx.principal_id,
                              "assignee_id": body.assignee_id, "note": body.note}]
    from ..integrations import PROVIDERS, TICKETING
    from ..notify import enqueue

    # Chat and ticketing channels follow the alert: a resolve closes its tickets and posts the
    # all-clear; an acknowledgement or assignment is noted on the ticket. (Email and webhook
    # channels keep their behaviour: they hear about raising, and a metric's recovery.)
    if body.action == "resolve":
        enqueue(db, a, "resolved", kinds=set(PROVIDERS))
    else:
        enqueue(db, a, {"acknowledge": "acknowledged", "assign": "assigned"}[body.action], kinds=TICKETING)
    audit(db, ctx, f"alert.{body.action}", tenant_id=a.tenant_id, project_id=a.project_id, resource_id=a.id, result="ok")
    db.commit()
    return _alert_view(a)


# ---- platform operations ----------------------------------------------------------------------------------------

class OperatorIn(BaseModel):
    name: str
    email: str


@router.post("/platform/operators", status_code=201, tags=["platform"])
def create_operator(body: OperatorIn, db: DB, ctx: CTX):
    require_platform(ctx)
    op = Principal(tenant_id=None, kind="operator", name=body.name, email=body.email, auth_source="sso")
    db.add(op)
    db.flush()
    plaintext, prefix, digest = new_api_token()
    from ..models import Credential

    db.add(Credential(principal_id=op.id, tenant_id=None, name="operator", prefix=prefix, secret_hash=digest))
    db.commit()
    return {"principal_id": op.id, "token": plaintext}


class OperatorGrantIn(BaseModel):
    operator_id: str
    tenant_id: str
    role: Literal["viewer", "editor"] = "viewer"
    reason: str = Field(min_length=5)
    ttl_s: int = Field(default=3600, ge=60, le=8 * 3600)


@router.post("/platform/operator-grants", status_code=201, tags=["platform"])
def grant_operator(body: OperatorGrantIn, db: DB, ctx: CTX):
    """Operator access is time-limited, scoped to one tenant, and logged in that tenant's audit (TEN-02)."""
    require_platform(ctx)
    get_tenant(db, body.tenant_id)
    g = OperatorGrant(operator_id=body.operator_id, tenant_id=body.tenant_id, role=body.role, reason=body.reason,
                      expires_at=clock.now() + timedelta(seconds=body.ttl_s))
    db.add(g)
    db.flush()
    audit(db, ctx, "operator.grant", tenant_id=body.tenant_id, resource_id=g.id, result="ok",
          operator_id=body.operator_id, role=body.role, reason=body.reason, expires_at=g.expires_at.isoformat())
    db.commit()
    return {"id": g.id, "expires_at": g.expires_at.isoformat()}


class IncidentIn(BaseModel):
    region: str
    title: str
    services: list[str] = []


@router.post("/platform/incidents", status_code=201, tags=["platform"])
def open_incident(body: IncidentIn, db: DB, ctx: CTX):
    """Open a platform incident. Every project it affects gets an incident alert, delivered to the
    tenant's channels (OBS-04)."""
    from ..observability import raise_alert

    require_platform(ctx)
    i = Incident(region=body.region, title=body.title, services=body.services)
    db.add(i)
    db.flush()
    affected = 0
    for proj in db.scalars(select(Project).where(Project.region == body.region, Project.deleted_at.is_(None))):
        if body.services and not db.scalars(select(Resource.id).where(
                Resource.project_id == proj.id, Resource.kind == "service", Resource.service.in_(body.services),
                Resource.deleted_at.is_(None))).first():
            continue
        if raise_alert(db, tenant_id=proj.tenant_id, project_id=proj.id, kind="incident", severity="warning",
                       reason=f"platform incident in {body.region}: {body.title}",
                       action_required="No action needed unless the incident notes say otherwise; follow "
                                       "the project's health page for updates.",
                       dedupe_key=f"incident:{i.id}:{proj.id}"):
            affected += 1
    db.commit()
    return {"id": i.id, "projects_alerted": affected}


@router.post("/platform/incidents/{incident_id}:resolve", tags=["platform"])
def resolve_incident(incident_id: str, db: DB, ctx: CTX):
    require_platform(ctx)
    i = db.get(Incident, incident_id)
    if i is None:
        raise errors.NotFound("not found")
    i.resolved_at = clock.now()
    db.commit()
    return {"id": i.id, "resolved_at": i.resolved_at.isoformat()}


class FailureIn(BaseModel):
    type: Literal["host_lost", "zone_lost"] = "host_lost"
    region: str
    host: str | None = None
    zone: str | None = None


@router.post("/platform/failures", status_code=202, tags=["platform"])
def report_failure(body: FailureIn, db: DB, ctx: CTX):
    """A failure event from the compute layer; starts failure-triggered workflows (API-06, HA-11)."""
    require_platform(ctx)
    ev = Event(type=f"failure.{body.type}", payload=body.model_dump())
    db.add(ev)
    db.commit()
    return {"event_id": ev.id}


@router.post("/platform/signing-keys:rotate", tags=["platform"])
def rotate_keys(request: Request, db: DB, ctx: CTX):
    require_platform(ctx)
    k = _p(request).signer.rotate(db)
    db.commit()
    return {"kid": k.kid}


@router.post("/platform/signing-keys/{kid}:revoke", tags=["platform"])
def revoke_key(kid: str, request: Request, db: DB, ctx: CTX):
    require_platform(ctx)
    _p(request).signer.revoke(db, kid)
    db.commit()
    return {"kid": kid, "revoked": True}


# ---- meta (API-01, API-04, API-08) ------------------------------------------------------------------------------

@router.get("/meta", tags=["meta"])
def meta(request: Request):
    from ..capacity import DESIGNS, PRIORITY_DESCRIPTION, PRIORITY_ORDER
    from ..plans import PLANS
    from ..tiers import published as published_tiers

    p = _p(request)
    from ..keys import published as cmk_published
    from ..versions import published as versions

    return {"api_version": "v1", "deprecation_policy": "Breaking changes ship only in a new version; the previous "
            "version stays supported for 12 months after its successor ships.", "versions": versions(),
            "endpoints": {"public": True, "private": bool(p.settings.private_networks)},
            "customer_managed_keys": cmk_published(p.settings.key_check_interval_s),
            "resource_states": published(),
            "adapters": [a.manifest.public() for a in p.registry.all()],
            "plans": {n: {"paid": pl.paid, "availability": pl.availability, "compute_cap_cu_s": pl.compute_cap_cu_s,
                          "max_cu": pl.max_cu, "idle_window_s": pl.idle_window_s, "services": sorted(pl.services),
                          # DAT-02: every plan publishes its restore window and recovery point.
                          "point_in_time_restore": {"window_s": pl.pitr_window_s,
                                                    "recovery_point_s": 0 if pl.pitr_window_s else None},
                          "backup_interval_s": pl.backup_interval_s, "backup_retention_s": pl.backup_retention_s}
                      for n, pl in PLANS.items()},
            "region": p.settings.region, "regions": list(p.settings.regions),
            "priority_classes": [{"class": c, "covers": PRIORITY_DESCRIPTION[c], "gives_way_order": i + 1}
                                 for i, c in enumerate(PRIORITY_ORDER)],
            "compute_designs": DESIGNS, "stores": published_tiers()}

