"""Public free tier: templates (PRJ-05), environments (PRJ-06), transfer between tenants (PRJ-07),
billing (FIN-04), point-in-time restore (DAT-02), alert delivery (OBS-04), telemetry export
(OBS-05) and compliance reports (CMP-06)."""
from __future__ import annotations

import base64
import hashlib
import json
import secrets as pysecrets
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from .. import clock, errors
from ..authz import EDITOR, OWNER, VIEWER, audit, authorize, require_platform, require_tenant_admin, \
    tenant_role
from ..models import (Alert, AlertRule, Backup, ComplianceReport, Environment, Notification, NotificationChannel,
                      Project, ProjectTransfer, Resource, Secret, Template, TelemetryExport, Tenant)
from .common import accept, check_name, get_project, get_resource, get_tenant, get_workspace, replay, \
    require_tenant_ready
from .deps import CTX, DB, IdemKey
from .views import resource_view

router = APIRouter(prefix="/v1")


def _p(request: Request):
    return request.app.state.platform


def _project_for(db, ctx, project_id: str, level: int, action: str) -> Project:
    proj = get_project(db, project_id)
    authorize(db, ctx, action, level, tenant_id=proj.tenant_id, workspace_id=proj.workspace_id, project_id=proj.id)
    return proj


def _member(db, ctx, tenant_id: str) -> Tenant:
    t = get_tenant(db, tenant_id)
    if ctx.tenant_id != tenant_id:
        raise errors.NotFound("not found")
    return t


# ---- templates (PRJ-05) -------------------------------------------------------------------------------

class TemplateIn(BaseModel):
    name: str
    description: str = ""
    spec: dict[str, Any]


@router.get("/templates", tags=["templates"])
def list_templates(db: DB, ctx: CTX, name: str | None = None):
    from ..templates import PLATFORM, ensure_platform_templates, view

    ensure_platform_templates(db)
    pubs = [PLATFORM] + ([ctx.tenant_id] if _sees_tenant_templates(db, ctx) else [])
    stmt = select(Template).where(Template.publisher.in_(pubs))
    if name:
        stmt = stmt.where(Template.name == name)
    items = [view(t) for t in db.scalars(stmt.order_by(Template.publisher, Template.name, Template.version))]
    db.commit()
    return {"items": items}


@router.get("/templates/{template_id}", tags=["templates"])
def get_template(template_id: str, db: DB, ctx: CTX):
    from ..templates import PLATFORM, view

    t = db.get(Template, template_id)
    if t is None or (t.publisher != PLATFORM and not (t.publisher == ctx.tenant_id and
                                                      _sees_tenant_templates(db, ctx))):
        raise errors.NotFound("template not found")
    return view(t)


def _sees_tenant_templates(db, ctx) -> bool:
    """A tenant's own templates are for its members: the credentials that read the tenant
    (GET /v1/tenants/{id}), not a publishable key shipped in a client app, nor an identity scoped
    to one project or environment."""
    from ..authz import has_tenant_role

    return bool(ctx.tenant_id) and has_tenant_role(db, ctx, ctx.tenant_id)


@router.post("/tenants/{tenant_id}/templates", status_code=201, tags=["templates"])
def publish_tenant_template(tenant_id: str, body: TemplateIn, request: Request, db: DB, ctx: CTX):
    """A tenant's own template, visible to its members only. Publishing again makes a new version."""
    from ..templates import publish, view

    get_tenant(db, tenant_id)
    require_tenant_admin(db, ctx, tenant_id, "template.publish")
    check_name(body.name, "template name")
    t = publish(db, _p(request).registry, publisher=tenant_id, name=body.name, description=body.description,
                spec=body.spec, by=ctx.principal_id)
    audit(db, ctx, "template.publish", tenant_id=tenant_id, resource_id=t.id, result="ok", name=t.name,
          version=t.version)
    db.commit()
    return view(t)


@router.post("/platform/templates", status_code=201, tags=["platform"])
def publish_platform_template(body: TemplateIn, request: Request, db: DB, ctx: CTX):
    from ..templates import PLATFORM, ensure_platform_templates, publish, view

    require_platform(ctx)
    check_name(body.name, "template name")
    ensure_platform_templates(db)
    t = publish(db, _p(request).registry, publisher=PLATFORM, name=body.name, description=body.description,
                spec=body.spec, by=ctx.principal_id)
    db.commit()
    return view(t)


@router.post("/templates/{template_id}:deprecate", tags=["templates"])
def deprecate_template(template_id: str, db: DB, ctx: CTX):
    """New projects stop choosing it by default; projects created from it are unaffected."""
    from ..templates import PLATFORM, view

    t = db.get(Template, template_id)
    if t is None or t.publisher not in (PLATFORM, ctx.tenant_id):
        raise errors.NotFound("template not found")
    if t.publisher == PLATFORM:
        require_platform(ctx)
    else:
        require_tenant_admin(db, ctx, t.publisher, "template.deprecate")
    t.deprecated = True
    db.commit()
    return view(t)


# ---- environments (PRJ-06) ------------------------------------------------------------------------------

class EnvironmentIn(BaseModel):
    name: str
    tier: Literal["development", "staging", "preview", "production"] = "development"
    from_environment: str | None = None  # copy this environment's data; empty if unset
    limits: dict[str, float] = {}


def _check_limits(limits: dict, plan) -> dict:
    allowed = {"max_cu", "compute_cap_cu_s"}
    if set(limits) - allowed:
        raise errors.InvalidRequest(f"environment limits are {sorted(allowed)}")
    if "max_cu" in limits and not 0 < limits["max_cu"] <= plan.max_cu:
        raise errors.InvalidRequest(f"max_cu must be above 0 and at most the {plan.name} plan's {plan.max_cu}")
    if "compute_cap_cu_s" in limits and limits["compute_cap_cu_s"] < 0:
        raise errors.InvalidRequest("compute_cap_cu_s must be >= 0")
    return limits


def _env_for(db, ctx, proj: Project, env: str):
    from ..environments import get_env

    e = get_env(db, proj, env)
    if ctx.environment_id and e.id != ctx.environment_id:
        raise errors.NotFound("environment not found")
    return e


@router.get("/projects/{project_id}/environments", tags=["environments"])
def list_environments(project_id: str, db: DB, ctx: CTX):
    from ..environments import ensure_default, view

    proj = _project_for(db, ctx, project_id, VIEWER, "environment.read")
    ensure_default(db, proj)
    stmt = select(Environment).where(Environment.project_id == proj.id, Environment.deleted_at.is_(None))
    if ctx.environment_id:
        stmt = stmt.where(Environment.id == ctx.environment_id)
    items = [view(db, e) for e in db.scalars(stmt.order_by(Environment.created_at))]
    db.commit()
    return {"items": items}


@router.post("/projects/{project_id}/environments", status_code=202, tags=["environments"])
def create_environment(project_id: str, body: EnvironmentIn, request: Request, db: DB, ctx: CTX,
                       key: IdemKey = None):
    from ..environments import branch_name, ensure_default, get_env
    from ..limits import check, count_live, override
    from ..metering import project_plan

    p = _p(request)
    proj = _project_for(db, ctx, project_id, EDITOR, "environment.create")
    request_ = body.model_dump()
    r = replay(db, tenant_scope=proj.tenant_id, scope_id=proj.id, key=key, type="environment.create",
               request=request_)
    if r:
        return r
    t = get_tenant(db, proj.tenant_id)
    require_tenant_ready(t)
    if proj.state not in ("ready", "suspended"):
        raise errors.Conflict(f"project is {proj.state}", scope=proj.id, next_step="Wait until the project is ready.")
    check_name(body.name, "environment name")
    if len(branch_name(body.name)) > 63:
        raise errors.InvalidRequest("environment name is too long")
    plan = project_plan(db, proj)
    limits = _check_limits(body.limits, plan)
    ensure_default(db, proj)
    src = get_env(db, proj, body.from_environment) if body.from_environment else None
    main_db = db.scalars(select(Resource).where(Resource.project_id == proj.id, Resource.kind == "database",
                                                Resource.name == "main", Resource.deleted_at.is_(None))).first()
    if main_db is None:
        raise errors.Conflict("the project has no database yet", scope=proj.id)
    check(count_live(db, Resource, Resource.parent_id == main_db.id, Resource.deleted_at.is_(None)),
          override(t, "max_branches_per_database", plan.max_branches_per_database), name="branches",
          scope=f"database:{main_db.id}", plan=plan.name)
    env = Environment(tenant_id=proj.tenant_id, workspace_id=proj.workspace_id, project_id=proj.id, name=body.name,
                      tier=body.tier, limits=limits, uniq_key=body.name)
    db.add(env)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise errors.Conflict(f"an environment named {body.name} exists", scope=proj.id,
                              next_step="Choose another name.") from None
    # The response's "environment" comes from objects_for, so an idempotent replay carries it too.
    return accept(db, ctx, p, type="environment.create", tenant_id=proj.tenant_id, scope_id=proj.id,
                  request=request_, key=key, workspace_id=proj.workspace_id, project_id=proj.id,
                  params={"environment_id": env.id, "from_branch_id": src.branch_id if src else None})


@router.get("/projects/{project_id}/environments/{env}", tags=["environments"])
def get_environment(project_id: str, env: str, db: DB, ctx: CTX):
    from ..environments import view

    proj = _project_for(db, ctx, project_id, VIEWER, "environment.read")
    out = view(db, _env_for(db, ctx, proj, env))
    db.commit()
    return out


class EnvironmentPatch(BaseModel):
    limits: dict[str, float]


@router.patch("/projects/{project_id}/environments/{env}", tags=["environments"])
def patch_environment(project_id: str, env: str, body: EnvironmentPatch, db: DB, ctx: CTX):
    from ..environments import view
    from ..metering import project_plan

    proj = _project_for(db, ctx, project_id, OWNER, "environment.update")
    e = _env_for(db, ctx, proj, env)
    e.limits = {**e.limits, **_check_limits(body.limits, project_plan(db, proj))}
    audit(db, ctx, "environment.update", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=e.id,
          result="ok", limits=e.limits)
    db.commit()
    return view(db, e)


@router.delete("/projects/{project_id}/environments/{env}", status_code=202, tags=["environments"])
def delete_environment(project_id: str, env: str, request: Request, db: DB, ctx: CTX, key: IdemKey = None):
    from ..environments import DEFAULT

    proj = _project_for(db, ctx, project_id, OWNER, "environment.delete")
    e = _env_for(db, ctx, proj, env)
    r = replay(db, tenant_scope=proj.tenant_id, scope_id=proj.id, key=key, type="environment.delete",
               request={"environment": e.id})
    if r:
        return r
    if e.uniq_key == DEFAULT:
        raise errors.Conflict("the production environment is the project's main branch; delete the project instead",
                              scope=e.id)
    return accept(db, ctx, _p(request), type="environment.delete", tenant_id=proj.tenant_id, scope_id=proj.id,
                  request={"environment": e.id}, params={"environment_id": e.id}, key=key,
                  workspace_id=proj.workspace_id, project_id=proj.id)


class SecretIn(BaseModel):
    value: str = Field(min_length=1, max_length=65536)


@router.put("/projects/{project_id}/environments/{env}/secrets/{name}", tags=["environments"])
def put_env_secret(project_id: str, env: str, name: str, body: SecretIn, request: Request, db: DB, ctx: CTX):
    """An environment's own secrets: identities bound to another environment cannot read them."""
    from ..crypto import put_secret, rotate_secret

    p = _p(request)
    proj = _project_for(db, ctx, project_id, EDITOR, "environment.secret.write")
    e = _env_for(db, ctx, proj, env)
    check_name(name.replace("_", "-").lower(), "secret name")
    full = f"env:{e.id}/{name}"
    sec = db.scalars(select(Secret).where(Secret.project_id == proj.id, Secret.name == full,
                                          Secret.deleted_at.is_(None))).first()
    if sec is None:
        sec = put_secret(db, p.vault, tenant_id=proj.tenant_id, project_id=proj.id, region=proj.region, name=full,
                         value=body.value, environment_id=e.id)
    else:
        rotate_secret(db, p.vault, sec, body.value)
    audit(db, ctx, "environment.secret.write", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=e.id,
          result="ok", secret=name, version=sec.version)
    db.commit()
    return {"name": name, "environment_id": e.id, "version": sec.version}


@router.get("/projects/{project_id}/environments/{env}/secrets", tags=["environments"])
def list_env_secrets(project_id: str, env: str, db: DB, ctx: CTX):
    proj = _project_for(db, ctx, project_id, VIEWER, "environment.read")
    e = _env_for(db, ctx, proj, env)
    prefix = f"env:{e.id}/"
    rows = db.scalars(select(Secret).where(Secret.project_id == proj.id, Secret.environment_id == e.id,
                                           Secret.deleted_at.is_(None)))
    return {"items": [{"name": s.name[len(prefix):], "version": s.version, "updated_at": s.updated_at.isoformat()}
                      for s in rows if s.name.startswith(prefix)]}


@router.get("/projects/{project_id}/environments/{env}/secrets/{name}", tags=["environments"])
def read_env_secret(project_id: str, env: str, name: str, request: Request, db: DB, ctx: CTX):
    from ..crypto import read_secret

    proj = _project_for(db, ctx, project_id, EDITOR, "environment.secret.read")
    from ..authz import refuse_operator_secrets

    refuse_operator_secrets(db, ctx, proj.tenant_id, "environment.secret.read")
    e = _env_for(db, ctx, proj, env)
    sec = db.scalars(select(Secret).where(Secret.project_id == proj.id, Secret.name == f"env:{e.id}/{name}",
                                          Secret.environment_id == e.id, Secret.deleted_at.is_(None))).first()
    if sec is None:
        raise errors.NotFound("secret not found")
    value = read_secret(db, _p(request).vault, sec.id, tenant_id=proj.tenant_id)
    audit(db, ctx, "environment.secret.read", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=e.id,
          result="ok", secret=name)
    db.commit()
    return {"name": name, "value": value, "version": sec.version}


@router.get("/projects/{project_id}/environments/{env}/usage", tags=["environments"])
def environment_usage(project_id: str, env: str, db: DB, ctx: CTX, period: str | None = None):
    from ..metering import period_of, summary

    proj = _project_for(db, ctx, project_id, VIEWER, "usage.read")
    e = _env_for(db, ctx, proj, env)
    return summary(db, proj.tenant_id, period or period_of(clock.now()), proj.id, environment_id=e.id)


# ---- transfer between tenants (PRJ-07) -----------------------------------------------------------------------

class OfferIn(BaseModel):
    to_tenant: str  # tenant ID or slug


@router.post("/projects/{project_id}/transfers", status_code=201, tags=["projects"])
def offer_transfer(project_id: str, body: OfferIn, db: DB, ctx: CTX):
    """An administrator of the project's tenant offers it to another tenant."""
    from ..transfers import OFFER_TTL_S, view

    proj = get_project(db, project_id)
    require_tenant_admin(db, ctx, proj.tenant_id, "project.transfer.offer")
    from ..authz import refuse_operator_lasting

    # The project would belong to another tenant for good, after the grant ends (TM-ACCESS-3).
    refuse_operator_lasting(db, ctx, proj.tenant_id, "project.transfer.offer",
                            "it gives the project (its data, backups and keys) to another tenant")
    from .projects import _refuse_transfer_if_paused

    _refuse_transfer_if_paused(db, proj)
    dest = db.get(Tenant, body.to_tenant) or db.scalars(select(Tenant).where(Tenant.slug == body.to_tenant)).first()
    if dest is None or dest.state == "deleted":
        raise errors.NotFound("destination tenant not found")
    if dest.id == proj.tenant_id:
        raise errors.InvalidRequest("the project is already in that tenant; move it between workspaces instead",
                                    next_step=f"POST /v1/projects/{proj.id}:transfer {{\"workspace_id\": ...}}")
    open_ = db.scalars(select(ProjectTransfer).where(ProjectTransfer.project_id == proj.id,
                                                     ProjectTransfer.state.in_(("offered", "accepted")))).first()
    if open_ is not None:
        raise errors.Conflict("this project already has an open transfer", scope=open_.id,
                              next_step="Cancel it first.")
    x = ProjectTransfer(project_id=proj.id, from_tenant_id=proj.tenant_id, to_tenant_id=dest.id,
                        offered_by=ctx.principal_id, expires_at=clock.now() + timedelta(seconds=OFFER_TTL_S))
    db.add(x)
    db.flush()
    audit(db, ctx, "project.transfer.offer", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=x.id,
          result="ok", to_tenant=dest.id)
    db.commit()
    return view(x)


@router.get("/tenants/{tenant_id}/transfers", tags=["projects"])
def list_transfers(tenant_id: str, db: DB, ctx: CTX):
    from ..transfers import view

    get_tenant(db, tenant_id)
    require_tenant_admin(db, ctx, tenant_id, "project.transfer.list")
    rows = db.scalars(select(ProjectTransfer).where((ProjectTransfer.from_tenant_id == tenant_id) |
                                                    (ProjectTransfer.to_tenant_id == tenant_id))
                      .order_by(ProjectTransfer.created_at))
    out = []
    for x in rows:
        if x.state == "offered" and x.expires_at < clock.now():
            x.state = "expired"
        v = view(x)
        v["direction"] = "outgoing" if x.from_tenant_id == tenant_id else "incoming"
        proj = db.get(Project, x.project_id)
        v["project"] = {"name": proj.name, "region": proj.region} if proj is not None else None
        out.append(v)
    db.commit()
    return {"items": out}


class AcceptIn(BaseModel):
    workspace_id: str


def _open_offer(db, transfer_id: str) -> ProjectTransfer:
    x = db.get(ProjectTransfer, transfer_id)
    if x is None:
        raise errors.NotFound("transfer not found")
    if x.state == "offered" and x.expires_at < clock.now():
        x.state = "expired"
        db.commit()
    return x


@router.post("/transfers/{transfer_id}:accept", status_code=202, tags=["projects"])
def accept_transfer(transfer_id: str, body: AcceptIn, request: Request, db: DB, ctx: CTX, key: IdemKey = None):
    """An administrator of the destination accepts into one of its workspaces. Ownership, billing and
    access move at one recorded instant."""
    from ..transfers import check_destination

    p = _p(request)
    x = _open_offer(db, transfer_id)
    if ctx.tenant_id != x.to_tenant_id and ctx.tenant_id != x.from_tenant_id:
        raise errors.NotFound("transfer not found")
    require_tenant_admin(db, ctx, x.to_tenant_id, "project.transfer.accept")
    from ..authz import refuse_operator_lasting

    refuse_operator_lasting(db, ctx, x.to_tenant_id, "project.transfer.accept",
                            "it takes another tenant's project into this one for good")
    request_ = {"transfer_id": x.id, **body.model_dump()}
    r = replay(db, tenant_scope=x.to_tenant_id, scope_id=x.id, key=key, type="project.transfer_tenant",
               request=request_)
    if r:
        return r
    if x.state != "offered":
        raise errors.Conflict(f"the transfer is {x.state}", scope=x.id)
    w = get_workspace(db, body.workspace_id)
    if w.tenant_id != x.to_tenant_id:
        raise errors.NotFound("workspace not found")
    authorize(db, ctx, "project.transfer.accept", EDITOR, tenant_id=w.tenant_id, workspace_id=w.id)
    proj = get_project(db, x.project_id)
    dest = get_tenant(db, x.to_tenant_id)
    check_destination(db, p, x, proj, dest)
    from ..models import Operation

    if db.scalars(select(Operation.id).where(Operation.project_id == proj.id,
                                             Operation.state.in_(("accepted", "running", "awaiting_approval")))).first():
        raise errors.Conflict("the project has operations in flight", scope=proj.id,
                              next_step="Wait for them to finish, then accept again.", retry_after=5)
    x.state, x.accepted_by, x.to_workspace_id = "accepted", ctx.principal_id, w.id
    resp = accept(db, ctx, p, type="project.transfer_tenant", tenant_id=dest.id, scope_id=x.id, request=request_,
                  key=key, workspace_id=w.id, project_id=proj.id, params={"transfer_id": x.id})
    x.operation_id = resp.headers.get("Operation-Id")
    audit(db, ctx, "project.transfer.accept", tenant_id=dest.id, project_id=proj.id, resource_id=x.id, result="ok")
    db.commit()
    return resp


@router.post("/transfers/{transfer_id}:cancel", tags=["projects"])
def cancel_transfer(transfer_id: str, db: DB, ctx: CTX):
    """The source withdraws, or the destination declines, an offer not yet accepted."""
    from ..transfers import view

    x = _open_offer(db, transfer_id)
    side = x.from_tenant_id if ctx.tenant_id == x.from_tenant_id else x.to_tenant_id
    if ctx.tenant_id not in (x.from_tenant_id, x.to_tenant_id):
        raise errors.NotFound("transfer not found")
    require_tenant_admin(db, ctx, side, "project.transfer.cancel")
    if x.state != "offered":
        raise errors.Conflict(f"the transfer is {x.state}", scope=x.id)
    x.state = "cancelled"
    audit(db, ctx, "project.transfer.cancel", tenant_id=side, project_id=x.project_id, resource_id=x.id, result="ok")
    db.commit()
    return view(x)


# ---- billing (FIN-04) -------------------------------------------------------------------------------------------

class Address(BaseModel):
    country: str = Field(min_length=2, max_length=2)
    postal_code: str | None = None
    line1: str | None = None
    city: str | None = None


class PaymentMethodIn(BaseModel):
    token: str  # from the billing provider's client-side tokenisation; never a card number
    address: Address
    tax_id: str | None = None


def _billing_admin(db, ctx, tenant_id: str) -> Tenant:
    t = get_tenant(db, tenant_id)
    if ctx.is_platform:
        return t
    if ctx.tenant_id != tenant_id:
        raise errors.NotFound("not found")
    if tenant_role(db, ctx.person_id or ctx.principal_id, t.id) not in ("owner", "admin", "billing") \
            or ctx.is_delegated:
        raise errors.Forbidden("billing needs a tenant owner, admin or billing role", scope=t.id)
    return t


@router.post("/tenants/{tenant_id}/billing/payment-method", tags=["billing"])
def add_payment_method(tenant_id: str, body: PaymentMethodIn, request: Request, db: DB, ctx: CTX):
    """Attach a card through the billing provider. Fraud screening and declines are the provider's
    decision; the control plane limits repeated declines."""
    from ..billing import account_view, attach_card
    from ..models import Principal

    t = _billing_admin(db, ctx, tenant_id)
    email = db.get(Principal, ctx.principal_id).email if ctx.principal_id and not ctx.is_platform else None
    acct = attach_card(db, _p(request).billing, t, token=body.token, address=body.address.model_dump(),
                       tax_id=body.tax_id, email=email)
    audit(db, ctx, "billing.payment_method", tenant_id=t.id, result="ok", brand=acct.payment_method.get("brand"),
          last4=acct.payment_method.get("last4"))
    db.commit()
    return account_view(acct)


@router.get("/tenants/{tenant_id}/billing", tags=["billing"])
def billing_overview(tenant_id: str, db: DB, ctx: CTX):
    from ..billing import account_view, history
    from ..metering import tenant_plan
    from ..models import BillingAccount

    t = _billing_admin(db, ctx, tenant_id)
    return {"tenant_id": t.id, "plan": t.plan, "effective_plan": tenant_plan(t).name, "paid_opt_in": t.paid_opt_in,
            "account": account_view(db.get(BillingAccount, t.id)), "plan_history": history(db, t.id)}


class ContractIn(BaseModel):
    tenant_id: str
    commit_amount: float = Field(gt=0)
    term_months: int = Field(default=12, ge=1, le=60)
    discount: float = Field(default=0.15, ge=0, lt=1)


@router.post("/platform/billing/contracts", status_code=201, tags=["platform"])
def create_contract(body: ContractIn, request: Request, db: DB, ctx: CTX):
    """A signed contract, created by the account team in the billing system."""
    from ..billing import account

    require_platform(ctx)
    t = get_tenant(db, body.tenant_id)
    p = _p(request)
    acct = account(db, p.billing, t)
    c = p.billing.create_contract(acct.customer_ref, commit_amount=body.commit_amount, term_months=body.term_months,
                                  discount=body.discount)
    db.commit()
    return c


@router.post("/tenants/{tenant_id}/invoices/{period}:issue", tags=["billing"])
def issue_invoice(tenant_id: str, period: str, request: Request, db: DB, ctx: CTX):
    """Close a period and send its invoice to the billing system (normally a scheduled job)."""
    from ..billing import invoice_view, issue

    require_platform(ctx)
    t = get_tenant(db, tenant_id)
    p = _p(request)
    inv = issue(db, p.billing, t, period, p.ledger)
    db.commit()
    return invoice_view(inv)


@router.get("/tenants/{tenant_id}/invoices", tags=["billing"])
def list_invoices(tenant_id: str, db: DB, ctx: CTX):
    from ..billing import invoice_view
    from ..models import Invoice

    t = _billing_admin(db, ctx, tenant_id)
    return {"items": [invoice_view(i) for i in db.scalars(select(Invoice).where(Invoice.tenant_id == t.id)
                                                          .order_by(Invoice.period))]}


# ---- point-in-time restore (DAT-02) ----------------------------------------------------------------------------

def _point_at(backup: Backup) -> datetime:
    """When a base backup's snapshot was taken, in UTC (compared as times, never as strings)."""
    return clock.as_utc(datetime.fromisoformat(backup.artifact["pitr_point"]["at"]))


def _pitr_window(db, p, proj: Project, branch: Resource) -> dict:
    from ..metering import project_plan

    plan = project_plan(db, proj)
    now = clock.now()
    # The branch's history starts when its journaling last started (pitr_since): an in-place restore,
    # an unseal or a plan change starts a new one, and the journal from before is gone. Only bases
    # taken since then can be replayed onto; none while journaling is off.
    since = branch.observed.get("pitr_since")
    since = clock.as_utc(datetime.fromisoformat(since)) if since else None
    bases = [b for b in db.scalars(select(Backup).where(Backup.resource_id == branch.id, Backup.state == "ready",
                                                        Backup.deleted_at.is_(None)))
             if b.artifact.get("pitr_point") and since is not None and _point_at(b) >= since]
    earliest_base = min((_point_at(b) for b in bases), default=None)
    floor = now - timedelta(seconds=plan.pitr_window_s)
    earliest = max(earliest_base, floor, since) if earliest_base else None
    return {"branch_id": branch.id, "plan": plan.name, "window_s": plan.pitr_window_s, "recovery_point_s": 0,
            "journaling_since": branch.observed.get("pitr_since"),
            "earliest": earliest.isoformat() if earliest and plan.pitr_window_s else None,
            "latest": now.isoformat() if plan.pitr_window_s and earliest else None, "_bases": bases}


@router.get("/projects/{project_id}/resources/{resource_id}/recovery-window", tags=["backups"])
def recovery_window(project_id: str, resource_id: str, request: Request, db: DB, ctx: CTX):
    proj = _project_for(db, ctx, project_id, VIEWER, "backup.coverage")
    br = get_resource(db, proj, resource_id, ctx=ctx)
    if br.kind != "branch":
        raise errors.InvalidRequest("point-in-time restore applies to database branches")
    out = _pitr_window(db, _p(request), proj, br)
    out.pop("_bases")
    return out


class PointIn(BaseModel):
    at: datetime
    name: str | None = None


@router.post("/projects/{project_id}/resources/{resource_id}:restore-to-point", status_code=202, tags=["backups"])
def restore_to_point(project_id: str, resource_id: str, body: PointIn, request: Request, db: DB, ctx: CTX,
                     key: IdemKey = None):
    """Restore a branch as it was at a moment within the plan's window, into a new branch (DAT-02, DAT-03)."""
    from ..templates import new_resource

    p = _p(request)
    proj = _project_for(db, ctx, project_id, EDITOR, "backup.pitr")
    from ..keys import require_key

    require_key(db, proj.tenant_id)  # CMP-02
    at = clock.as_utc(body.at)
    request_ = {"resource_id": resource_id, "at": at.isoformat(), "name": body.name}
    r = replay(db, tenant_scope=proj.tenant_id, scope_id=proj.id, key=key, type="backup.restore_to_point",
               request=request_)
    if r:
        return r
    from ..strata.inactivity import refuse_if_paused

    refuse_if_paused(db, proj)
    src = get_resource(db, proj, resource_id, ctx=ctx)
    if src.kind != "branch" or not p.registry.get(src.service).supports_pitr:
        raise errors.Unsupported("point-in-time restore applies to database branches")
    win = _pitr_window(db, p, proj, src)
    if not win["window_s"]:
        raise errors.Forbidden(f"the {win['plan']} plan has no point-in-time restore", scope=proj.id,
                               next_step="Restore from a backup, or upgrade to a paid plan.")
    since = src.observed.get("pitr_since")
    if since and win["window_s"] and at < clock.as_utc(datetime.fromisoformat(since)) \
            and at >= clock.now() - timedelta(seconds=win["window_s"]):
        raise errors.InvalidRequest(
            f"{at.isoformat()} is before this branch's history starts ({since}): it was restored in place, "
            "unsealed or changed plan then, and its changes from before are not kept", scope=src.id,
            next_step="Choose a later time, or restore from a backup taken before then.",
            earliest=win["earliest"], journaling_since=since)
    if win["earliest"] is None:
        raise errors.PreconditionFailed("no restore point is available yet", scope=src.id,
                                        next_step="Journaling has just started; retry after the first backup.",
                                        retry_after=60)
    if at > clock.now() or at < datetime.fromisoformat(win["earliest"]):
        raise errors.InvalidRequest(f"{at.isoformat()} is outside the recovery window", scope=src.id,
                                    next_step=f"Choose a time between {win['earliest']} and now.",
                                    earliest=win["earliest"], latest=clock.now().isoformat())
    base = max((b for b in win["_bases"] if _point_at(b) <= at), key=_point_at)
    name = body.name or f"pitr-{at.strftime('%Y%m%d%H%M%S')}"
    check_name(name)
    from ..metering import project_plan

    parent = db.get(Resource, src.parent_id)
    target = new_resource(db, proj, service=src.service, kind="branch", name=name, parent=parent, spec={},
                          registry=p.registry, plan=project_plan(db, proj))
    target.environment_id = src.environment_id
    db.add(target)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise errors.Conflict(f"a branch named {name} exists", next_step="Choose another name.") from None
    audit(db, ctx, "backup.restore_to_point", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=src.id,
          result="accepted", at=at.isoformat(), base_backup_id=base.id)
    return accept(db, ctx, p, type="backup.restore_to_point", tenant_id=proj.tenant_id, scope_id=proj.id,
                  request=request_, key=key, workspace_id=proj.workspace_id, project_id=proj.id, resource_id=target.id,
                  params={"source_id": src.id, "base_backup_id": base.id},
                  extra=lambda op: {"resource": resource_view(target), "base_backup_id": base.id})


# ---- alert delivery and rules (OBS-04) ------------------------------------------------------------------------

CHANNEL_KINDS = ("email", "webhook", "slack", "slack_bot", "teams", "servicenow", "freshservice", "jira",
                 "github_issues")


class ChannelIn(BaseModel):
    kind: Literal["email", "webhook", "slack", "slack_bot", "teams", "servicenow", "freshservice", "jira",
                  "github_issues"]
    target: str = Field(default="", description="email and webhook: the address or URL")
    # Integrations (control_plane/integrations.py): non-secret settings, shown back in listings ...
    config: dict[str, Any] = Field(default_factory=dict)
    # ... and write-only credentials: kept in the vault, never returned, logged or audited.
    secrets: dict[str, str] = Field(default_factory=dict, repr=False)
    alert_kinds: list[str] = []
    min_severity: Literal["info", "warning", "critical"] = "info"
    project_id: str | None = None


@router.post("/tenants/{tenant_id}/notification-channels", status_code=201, tags=["observability"])
def create_channel(tenant_id: str, body: ChannelIn, request: Request, db: DB, ctx: CTX):
    from ..crypto import put_secret
    from ..notify import channel_view, validate_target

    p = _p(request)
    t = get_tenant(db, tenant_id)
    require_tenant_admin(db, ctx, tenant_id, "notification_channel.create")
    from ..authz import refuse_operator_lasting

    # A new destination for the tenant's alerts (a webhook, Slack, a ticketing system) keeps
    # receiving them after the grant ends; so does its signing secret, shown once to its creator.
    refuse_operator_lasting(db, ctx, tenant_id, "notification_channel.create",
                            "it adds a destination the tenant's alerts are sent to")
    from ..integrations import PROVIDERS, configure

    config = creds = None
    target = body.target
    if body.kind in PROVIDERS:
        config, creds, target = configure(body.kind, body.config, body.secrets)
    else:
        validate_target(body.kind, body.target, p.settings)
    if body.kind != "email":
        from ..verification import require_verified

        require_verified(t, "sending alerts to a webhook" if body.kind == "webhook"
                         else f"sending alerts to {PROVIDERS[body.kind].label}")
    if body.project_id:
        proj = get_project(db, body.project_id)
        if proj.tenant_id != t.id:
            raise errors.NotFound("project not found")
    c = NotificationChannel(tenant_id=t.id, kind=body.kind, target=target[:500], alert_kinds=body.alert_kinds,
                            min_severity=body.min_severity, project_id=body.project_id, config=config)
    if creds is not None:
        from ..crypto import secret_ref

        sec = put_secret(db, p.vault, tenant_id=t.id, project_id=None, region=t.home_region,
                         name=f"alert-channel-{body.kind}", value=json.dumps(creds))
        c.credentials_ref = secret_ref(sec)
    signing_secret = None
    if body.kind == "webhook":
        signing_secret = "whsec_" + pysecrets.token_urlsafe(32)
        sec = put_secret(db, p.vault, tenant_id=t.id, project_id=None, region=t.home_region,
                         name="webhook-signing", value=signing_secret)
        from ..crypto import secret_ref

        c.secret_ref = secret_ref(sec)
    db.add(c)
    db.flush()
    audit(db, ctx, "notification_channel.create", tenant_id=t.id, resource_id=c.id, result="ok", kind=c.kind)
    db.commit()
    out = channel_view(c)
    if signing_secret:
        out["signing_secret"] = signing_secret  # shown once
        out["signature"] = "X-CP-Signature: sha256=HMAC_SHA256(secret, X-CP-Timestamp + '.' + body)"
    out["delivery_target_s"] = p.settings.notification_target_s
    return out


@router.get("/tenants/{tenant_id}/notification-channels", tags=["observability"])
def list_channels(tenant_id: str, db: DB, ctx: CTX):
    from ..notify import channel_view

    get_tenant(db, tenant_id)
    require_tenant_admin(db, ctx, tenant_id, "notification_channel.list")
    return {"items": [channel_view(c) for c in db.scalars(select(NotificationChannel).where(
        NotificationChannel.tenant_id == tenant_id, NotificationChannel.deleted_at.is_(None)))]}


@router.delete("/tenants/{tenant_id}/notification-channels/{channel_id}", tags=["observability"])
def delete_channel(tenant_id: str, channel_id: str, db: DB, ctx: CTX):
    get_tenant(db, tenant_id)
    require_tenant_admin(db, ctx, tenant_id, "notification_channel.delete")
    c = db.get(NotificationChannel, channel_id)
    if c is None or c.tenant_id != tenant_id or c.deleted_at is not None:
        raise errors.NotFound("channel not found")
    c.deleted_at, c.enabled = clock.now(), False
    from ..models import Secret

    for ref in (c.secret_ref, c.credentials_ref):  # its signing key and credentials go with it
        sec = db.get(Secret, ref.split("/")[-1].split("#")[0]) if ref else None
        if sec is not None and sec.tenant_id == tenant_id:
            sec.deleted_at = clock.now()
    audit(db, ctx, "notification_channel.delete", tenant_id=tenant_id, resource_id=c.id, result="ok")
    db.commit()
    return {"deleted": True}


@router.post("/tenants/{tenant_id}/notification-channels/{channel_id}:test", status_code=202,
             tags=["observability"])
def test_channel(tenant_id: str, channel_id: str, db: DB, ctx: CTX):
    """Raise a test alert for this channel only; the controller delivers it like any other. A
    ticketing channel opens a test ticket and then resolves it."""
    from ..observability import raise_alert

    get_tenant(db, tenant_id)
    require_tenant_admin(db, ctx, tenant_id, "notification_channel.test")
    c = db.get(NotificationChannel, channel_id)
    if c is None or c.tenant_id != tenant_id or c.deleted_at is not None:
        raise errors.NotFound("channel not found")
    # Marked as a test (kind "test"), severity info, and resolved as soon as its delivery is done
    # (notify.finish_test): it never stays open, and History's totals leave it out.
    a = raise_alert(db, tenant_id=tenant_id, kind="test", severity="info",
                    reason=f"test notification for channel {c.id}",
                    action_required="Nothing: this is a test from the Alerts page.",
                    project_id=c.project_id, channel_id=c.id)
    if not db.scalars(select(Notification.id).where(Notification.alert_id == a.id)).first():
        from ..notify import resolve

        resolve(a, note="test complete: nothing to deliver")
    audit(db, ctx, "notification_channel.test", tenant_id=tenant_id, resource_id=c.id, result="ok", kind=c.kind)
    db.commit()
    return {"alert_id": a.id, "channel_id": c.id}


@router.get("/alerts/{alert_id}", tags=["observability"])
def get_alert(alert_id: str, db: DB, ctx: CTX):
    """The full record: what happened, who acted, and every delivery attempt."""
    from ..notify import notification_view

    from .projects import alert_reader, alert_visible

    a = db.get(Alert, alert_id)
    if a is None or (ctx.tenant_id != a.tenant_id and ctx.kind != "operator" and not ctx.is_platform):
        raise errors.NotFound("not found")
    # The same rules as the tenant's alert list: an operator through a grant, never a publishable
    # key, and a tenant-level alert only for the tenant's members.
    alert_reader(db, ctx, a.tenant_id)
    if not alert_visible(db, ctx, a):
        raise errors.NotFound("not found")
    from ..authz import is_tenant_admin
    from ..integrations import links_for

    # Channel targets (addresses, webhook hosts) are for those who may list the channels: tenant
    # administrators, and operators through a grant (require_tenant_admin). Others see the kind only.
    show_targets = ctx.kind == "operator" or is_tenant_admin(db, ctx, a.tenant_id)
    channels = {c.id: c for c in db.scalars(select(NotificationChannel).where(NotificationChannel.tenant_id == a.tenant_id))}
    deliveries = []
    for n in db.scalars(select(Notification).where(Notification.alert_id == a.id).order_by(Notification.created_at)):
        v = notification_view(n)
        ch = channels.get(n.channel_id)
        v["channel_kind"], v["channel_target"] = (ch.kind, ch.target if show_targets else None) \
            if ch is not None else (None, None)
        if not show_targets and v["last_error"]:
            v["last_error"] = "delivery error (the details are for tenant administrators)"  # may name the target
        deliveries.append(v)
    from ..notify import resolved_at, rule_id_of

    return {"tickets": links_for(db, [a.id]).get(a.id, []),"id": a.id, "kind": a.kind, "severity": a.severity, "reason": a.reason,
            "action_required": a.action_required, "project_id": a.project_id, "resource_id": a.resource_id,
            "state": a.state, "assignee_id": a.assignee_id, "history": a.history, "test": a.kind == "test",
            "rule_id": rule_id_of(a), "resolved_at": resolved_at(a),
            "created_at": a.created_at.isoformat(), "updated_at": a.updated_at.isoformat(), "deliveries": deliveries}


class RuleIn(BaseModel):
    name: str
    metric: str
    comparator: Literal[">", ">=", "<", "<="] = ">"
    threshold: float
    severity: Literal["info", "warning", "critical"] = "warning"
    environment: str | None = None
    window_minutes: int | None = Field(default=None, ge=1, le=1440,
                                       description="for windowed metrics (error_rate_pct, p95_latency_ms, ...)")


@router.post("/projects/{project_id}/alert-rules", status_code=201, tags=["observability"])
def create_rule(project_id: str, body: RuleIn, db: DB, ctx: CTX):
    from ..notify import METRICS, rule_view

    proj = _project_for(db, ctx, project_id, EDITOR, "alert_rule.create")
    if body.metric not in METRICS:
        raise errors.InvalidRequest(f"unknown metric {body.metric}", next_step=f"One of {sorted(METRICS)}.")
    env_id = _env_for(db, ctx, proj, body.environment).id if body.environment else None
    r = AlertRule(tenant_id=proj.tenant_id, project_id=proj.id, environment_id=env_id, name=body.name[:100],
                  metric=body.metric, comparator=body.comparator, threshold=body.threshold, severity=body.severity,
                  window_minutes=body.window_minutes)
    db.add(r)
    db.flush()
    audit(db, ctx, "alert_rule.create", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=r.id, result="ok")
    db.commit()
    return rule_view(r)


@router.get("/projects/{project_id}/alert-rules", tags=["observability"])
def list_rules(project_id: str, db: DB, ctx: CTX):
    from ..notify import METRICS, rule_id_of, rule_view

    proj = _project_for(db, ctx, project_id, VIEWER, "alert_rule.list")
    open_by_rule: dict[str, list[str]] = {}
    for a in db.scalars(select(Alert).where(Alert.tenant_id == proj.tenant_id, Alert.project_id == proj.id,
                                            Alert.kind == "metric", Alert.state != "resolved")
                        .order_by(Alert.created_at)):
        if rule_id_of(a):
            open_by_rule.setdefault(rule_id_of(a), []).append(a.id)
    return {"items": [rule_view(r, open_by_rule.get(r.id)) for r in db.scalars(select(AlertRule).where(
        AlertRule.project_id == proj.id, AlertRule.deleted_at.is_(None)))], "metrics": METRICS}


@router.delete("/projects/{project_id}/alert-rules/{rule_id}", tags=["observability"])
def delete_rule(project_id: str, rule_id: str, db: DB, ctx: CTX):
    proj = _project_for(db, ctx, project_id, EDITOR, "alert_rule.delete")
    r = db.get(AlertRule, rule_id)
    if r is None or r.project_id != proj.id or r.deleted_at is not None:
        raise errors.NotFound("rule not found")
    r.deleted_at = clock.now()
    from ..notify import resolve_rule_alerts

    resolve_rule_alerts(db, r, note="rule deleted")  # nothing would ever clear them otherwise
    db.commit()
    return {"deleted": True}


@router.get("/alerting", tags=["observability"])
def alerting_meta(request: Request):
    """What is published about alerting: the delivery target and the metrics rules can watch."""
    from ..notify import BACKOFF_S, MAX_ATTEMPTS, METRICS, RATE_PER_MIN

    p = _p(request)
    return {"delivery_target_s": p.settings.notification_target_s, "retry": {"attempts": MAX_ATTEMPTS,
            "backoff_s": BACKOFF_S, "backoff": "doubling"}, "channels": list(CHANNEL_KINDS),
            "rate_limit_per_channel_per_min": RATE_PER_MIN, "metrics": METRICS,
            "platform_alerts": ["cap", "budget", "incident", "deployment_failed", "recovery"]}


# ---- telemetry export (OBS-05) --------------------------------------------------------------------------------

class ExportIn(BaseModel):
    endpoint: str  # an OTLP/HTTP base URL, e.g. https://otel.example.com:4318
    headers: dict[str, str] = {}
    signals: list[Literal["logs", "metrics", "traces"]] = ["logs", "metrics", "traces"]


@router.post("/projects/{project_id}/telemetry-exports", status_code=201, tags=["observability"])
def create_export(project_id: str, body: ExportIn, request: Request, db: DB, ctx: CTX):
    from ..crypto import put_secret, secret_ref
    from ..notify import validate_target
    from ..telemetry import export_view

    p = _p(request)
    proj = _project_for(db, ctx, project_id, OWNER, "telemetry_export.create")
    from ..authz import refuse_operator_lasting

    refuse_operator_lasting(db, ctx, proj.tenant_id, "telemetry_export.create",
                            "it sends the project's logs, metrics and traces to a collector outside")
    validate_target("webhook", body.endpoint, p.settings)
    from ..verification import require_verified

    require_verified(get_tenant(db, proj.tenant_id), "exporting telemetry to an external collector")
    exp = TelemetryExport(tenant_id=proj.tenant_id, project_id=proj.id, endpoint=body.endpoint,
                          signals=list(dict.fromkeys(body.signals)))
    if body.headers:
        sec = put_secret(db, p.vault, tenant_id=proj.tenant_id, project_id=proj.id, region=proj.region,
                         name="otlp-headers", value=json.dumps(body.headers))
        exp.headers_ref = secret_ref(sec)
    db.add(exp)
    db.flush()
    audit(db, ctx, "telemetry_export.create", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=exp.id,
          result="ok", endpoint=body.endpoint)
    db.commit()
    return export_view(exp)


@router.get("/projects/{project_id}/telemetry-exports", tags=["observability"])
def list_exports(project_id: str, db: DB, ctx: CTX):
    from ..telemetry import export_view

    proj = _project_for(db, ctx, project_id, VIEWER, "telemetry_export.list")
    return {"items": [export_view(e) for e in db.scalars(select(TelemetryExport).where(
        TelemetryExport.project_id == proj.id, TelemetryExport.deleted_at.is_(None)))]}


@router.post("/projects/{project_id}/telemetry-exports/{export_id}:flush", tags=["observability"])
def flush_export(project_id: str, export_id: str, request: Request, db: DB, ctx: CTX):
    """Export now rather than on the next controller pass."""
    from ..telemetry import Exporter, export_view

    proj = _project_for(db, ctx, project_id, OWNER, "telemetry_export.flush")
    exp = db.get(TelemetryExport, export_id)
    if exp is None or exp.project_id != proj.id or exp.deleted_at is not None:
        raise errors.NotFound("export not found")
    sent = Exporter(_p(request)).export(db, exp, force_metrics=True)
    db.commit()
    return {"sent": sent, **export_view(exp)}


@router.delete("/projects/{project_id}/telemetry-exports/{export_id}", tags=["observability"])
def delete_export(project_id: str, export_id: str, db: DB, ctx: CTX):
    proj = _project_for(db, ctx, project_id, OWNER, "telemetry_export.delete")
    exp = db.get(TelemetryExport, export_id)
    if exp is None or exp.project_id != proj.id or exp.deleted_at is not None:
        raise errors.NotFound("export not found")
    exp.deleted_at, exp.enabled = clock.now(), False
    db.commit()
    return {"deleted": True}


# ---- compliance reports (CMP-06) ------------------------------------------------------------------------------

class ReportIn(BaseModel):
    framework: Literal["soc2", "iso27001", "pentest", "other"]
    title: str
    period: str
    filename: str
    media_type: str = "application/pdf"
    content_base64: str


def report_view(r: ComplianceReport) -> dict:
    return {"id": r.id, "framework": r.framework, "title": r.title, "period": r.period, "filename": r.filename,
            "media_type": r.media_type, "sha256": r.sha256, "size_bytes": r.size_bytes,
            "published_at": r.created_at.isoformat(), "current": r.superseded_at is None}


@router.post("/platform/compliance/reports", status_code=201, tags=["platform"])
def publish_report(body: ReportIn, request: Request, db: DB, ctx: CTX):
    """GRC publishes a report (e.g. the SOC 2 Type II report). The previous one of the same framework
    stays downloadable but is no longer current."""
    p = _p(request)
    require_platform(ctx)
    try:
        data = base64.b64decode(body.content_base64, validate=True)
    except ValueError:
        raise errors.InvalidRequest("content_base64 is not valid base64") from None
    r = ComplianceReport(framework=body.framework, title=body.title, period=body.period,
                         filename=Path(body.filename).name, media_type=body.media_type,
                         sha256=hashlib.sha256(data).hexdigest(), size_bytes=len(data), published_by=ctx.principal_id)
    db.add(r)
    db.flush()
    folder = Path(p.settings.data_dir) / "compliance"
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = folder / f"{r.id}.enc"
    path.write_bytes(p.vault.encrypt(data))
    r.artifact = {"path": str(path)}
    for old in db.scalars(select(ComplianceReport).where(ComplianceReport.framework == body.framework,
                                                         ComplianceReport.id != r.id,
                                                         ComplianceReport.superseded_at.is_(None))):
        old.superseded_at = clock.now()
    db.commit()
    return report_view(r)


CONTROLS_REPORT = "controls"


@router.get("/tenants/{tenant_id}/compliance/reports", tags=["security"])
def tenant_reports(tenant_id: str, db: DB, ctx: CTX, include_superseded: bool = False):
    """Current compliance reports for tenant administrators, plus the control mapping, generated now."""
    get_tenant(db, tenant_id)
    require_tenant_admin(db, ctx, tenant_id, "compliance.report.list")
    stmt = select(ComplianceReport).order_by(ComplianceReport.created_at.desc())
    if not include_superseded:
        stmt = stmt.where(ComplianceReport.superseded_at.is_(None))
    items = [report_view(r) for r in db.scalars(stmt)]
    items.append({"id": CONTROLS_REPORT, "framework": "controls", "title": "Control-plane control mapping "
                  "(SOC 2 TSC and ISO/IEC 27001:2022 Annex A)", "period": "generated on download",
                  "filename": "control-mapping.json", "media_type": "application/json", "current": True})
    return {"items": items, "audit_export": f"/v1/tenants/{tenant_id}/audit/export"}


@router.get("/tenants/{tenant_id}/compliance/reports/{report_id}/download", tags=["security"])
def download_report(tenant_id: str, report_id: str, request: Request, db: DB, ctx: CTX):
    from ..compliance import mapping
    from ..models import RecoveryTest

    p = _p(request)
    get_tenant(db, tenant_id)
    require_tenant_admin(db, ctx, tenant_id, "compliance.report.download")
    if report_id == CONTROLS_REPORT:
        drills = [{"scenario": d.scenario, "passed": d.passed, "at": d.started_at.isoformat()}
                  for d in db.scalars(select(RecoveryTest).where(RecoveryTest.scenario != "isolation_canary")  # every 5 min
                                      .order_by(RecoveryTest.started_at.desc()).limit(20))]
        doc = {"generated_at": clock.now().isoformat(), "for_tenant": tenant_id,
               "frameworks": ["SOC 2 (2017 TSC)", "ISO/IEC 27001:2022 Annex A"], "controls": mapping(),
               "recent_recovery_tests": drills}
        data, media, filename = json.dumps(doc, indent=2).encode(), "application/json", "control-mapping.json"
    else:
        r = db.get(ComplianceReport, report_id)
        if r is None:
            raise errors.NotFound("report not found")
        data = p.vault.decrypt(Path(r.artifact["path"]).read_bytes())
        if hashlib.sha256(data).hexdigest() != r.sha256:
            raise errors.Unavailable("the stored report failed its integrity check", retry_after=60)
        media, filename = r.media_type, r.filename
    audit(db, ctx, "compliance.report.download", tenant_id=tenant_id, resource_id=report_id, result="ok",
          bytes=len(data))
    db.commit()
    return Response(data, media_type=media, headers={"Content-Disposition": f'attachment; filename="{filename}"',
                                                     "X-Content-SHA256": hashlib.sha256(data).hexdigest()})
