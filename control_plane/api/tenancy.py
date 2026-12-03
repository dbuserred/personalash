"""Tenants, sign-up, members, grants, agents, delegations, tokens, operator access."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import timedelta
from typing import Literal

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from typing import Annotated

from pydantic import BaseModel, Field, StringConstraints
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError

from .. import clock, errors
from ..authz import (AUD_MCP, OWNER, VIEWER, audit, authorize, is_tenant_admin,
                     level_of, require_platform, require_tenant_admin, tenant_role)
from ..crypto import new_api_token, parse_api_token, sha256
from ..metering import issue_allowances, period_of, summary
from ..models import (AuditEvent, Budget, Credential, Delegation, Principal, Project, Resource,
                      RoleBinding, Tenant, Workspace)
from ..plans import PLANS
from .common import accept, check_name, get_project, get_tenant, get_workspace, replay
from .deps import CTX, DB, IdemKey
from .views import mutation, tenant_view, workspace_view

router = APIRouter(prefix="/v1")
EmailStr = Annotated[str, StringConstraints(pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$", max_length=200)]


def _platform(request: Request):
    return request.app.state.platform


def _token_for(db, principal: Principal, name: str, ttl_s: int | None = None) -> str:
    plaintext, prefix, digest = new_api_token()
    db.add(Credential(principal_id=principal.id, tenant_id=principal.tenant_id, name=name, prefix=prefix,
                      secret_hash=digest,
                      expires_at=clock.now() + timedelta(seconds=ttl_s) if ttl_s else None))
    return plaintext


def _bind(db, tenant_id: str, principal_id: str, scope_type: str, scope_id: str, role: str, by: str | None):
    rb = db.scalars(select(RoleBinding).where(RoleBinding.principal_id == principal_id,
                                              RoleBinding.scope_type == scope_type,
                                              RoleBinding.scope_id == scope_id)).first()
    if rb is None:
        rb = RoleBinding(tenant_id=tenant_id, principal_id=principal_id, scope_type=scope_type, scope_id=scope_id,
                         role=role, granted_by=by)
        db.add(rb)
    else:
        rb.role = role
    return rb


# ---- sign-up and onboarding (TEN-04) --------------------------------------------------------------

class SignUp(BaseModel):
    email: EmailStr
    name: str = Field(min_length=1, max_length=200)
    tenant_slug: str | None = None
    region: str | None = None
    auth_source: Literal["email", "git", "sso"] = "email"


def _new_tenant(db, request: Request, ctx, *, slug: str, name: str, region: str, plan: str, admin_email: str,
                admin_name: str, billing_ref: str | None, auth_source: str, key: str | None, allowed_regions=None,
                created_by_account: str | None = None, created_by_email: str | None = None):
    """`created_by_account` / `created_by_email`: who is creating it, for the cap on Free
    organizations per account (limits.check_free_orgs). Neither: not attributed and not capped
    (a platform administrator's contracted onboarding)."""
    from ..limits import check_free_orgs, creator_email

    p = _platform(request)
    if region not in p.settings.regions:
        raise errors.InvalidRequest(f"unknown region {region}", next_step=f"One of {list(p.settings.regions)}.")
    created_by_email = creator_email(created_by_email)
    if plan in PLANS and not PLANS[plan].paid:
        # Locks this creator's Free-organization count until the tenant below is committed.
        check_free_orgs(db, p.settings, account_id=created_by_account, email=created_by_email)
    t = Tenant(slug=slug, name=name, home_region=region, plan=plan, billing_ref=billing_ref,
               policy={"allowed_regions": allowed_regions or [region]}, cell=_assign_cell(db, p.settings),
               created_by_account=created_by_account, created_by_email=created_by_email)
    db.add(t)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        # CX-07: a name another tenant holds is refused like any unavailable name.
        raise errors.Conflict("that name is unavailable", next_step="Choose another tenant name.")
    if p.directory is not None:
        try:
            # Global uniqueness lives in the global directory. If it is down, new sign-ups fail
            # closed; existing tenants are unaffected (HA-06).
            p.directory.reserve(tenant_id=t.id, slug=slug, home_region=region)
        except errors.ControlPlaneError as exc:
            db.rollback()
            if exc.code == "conflict":
                raise
            raise errors.Unavailable("sign-up is unavailable while the global directory is impaired",
                                           next_step="Retry shortly; existing projects are unaffected.",
                                           retry_after=30)
    user = Principal(tenant_id=t.id, kind="user", name=admin_name, email=admin_email, auth_source=auth_source)
    db.add(user)
    db.flush()
    _bind(db, t.id, user.id, "tenant", t.id, "owner", ctx.principal_id)
    ws = Workspace(tenant_id=t.id, name="default", owner_id=user.id, is_default=True)
    db.add(ws)
    db.flush()
    _bind(db, t.id, user.id, "workspace", ws.id, "owner", ctx.principal_id)
    token = _token_for(db, user, "signup")
    request_ = {"slug": slug, "email": admin_email, "plan": plan, "region": region}
    resp = accept(db, ctx, p, type="tenant.onboard", tenant_id=t.id, scope_id="onboard", request=request_, key=None,
                  extra=lambda op: {"tenant": tenant_view(t), "user": {"id": user.id, "email": user.email},
                                    "workspace": workspace_view(ws), "token": token})
    if key:  # sign-up retries are keyed globally: the tenant does not exist yet
        from ..models import IdempotencyKey
        from ..operations import request_hash

        op_id = json.loads(resp.body)["operation"]["id"]
        db.add(IdempotencyKey(tenant_scope="signup", scope_id="signup", key=key,
                              request_hash=request_hash("tenant.onboard", request_), operation_id=op_id,
                              expires_at=clock.now() + timedelta(hours=p.settings.idempotency_ttl_hours)))
        db.commit()
    return resp


def _assign_cell(db, settings) -> str:
    """The least-loaded cell with room (HA-07)."""
    from sqlalchemy import func

    # Only tenants that still exist hold a place: an offboarded (deleted) tenant frees its slot.
    counts = dict(db.execute(select(Tenant.cell, func.count()).where(Tenant.state != "deleted")
                             .group_by(Tenant.cell)).all())
    open_cells = [c for c in settings.cells if counts.get(c, 0) < settings.max_tenants_per_cell]
    if not open_cells:
        raise errors.CapacityExhausted("every cell in this region is full", retry_after=3600,
                                       next_step="Sign-up resumes when a new cell opens.")
    return min(open_cells, key=lambda c: (counts.get(c, 0), c))


def _signup_replay(db, request: Request, key: str | None, request_: dict):
    from ..operations import find_replay

    op = find_replay(db, tenant_scope="signup", scope_id="signup", key=key, type="tenant.onboard", request=request_)
    if op is None:
        return None
    t = db.get(Tenant, op.tenant_id)
    user = db.scalars(select(Principal).where(Principal.tenant_id == t.id, Principal.kind == "user")
                      .order_by(Principal.created_at)).first()
    ws = db.scalars(select(Workspace).where(Workspace.tenant_id == t.id, Workspace.is_default.is_(True))).first()
    # A replay reports the original outcome and issues no credential. Anyone who knows the email and
    # the key could otherwise replay it and receive an owner token for someone else's tenant. A
    # reply that never arrived is recovered by signing in again, or by a new sign-up.
    body = mutation(db, op, True, tenant=tenant_view(t), user={"id": user.id, "email": user.email},
                    workspace=workspace_view(ws))
    body["message"] += (" The credential was shown once, in the original reply; a replay doesn't issue one."
                        " If it was lost, sign in again (SSO, Git, or contact the tenant owner).")
    return JSONResponse(body, status_code=200, headers={"Operation-Id": op.id, "Idempotent-Replayed": "true"})


@router.post("/signup", status_code=202, tags=["tenants"])
def signup(body: SignUp, request: Request, db: DB, key: IdemKey = None):
    """Self-serve sign-up: a free-plan tenant, no payment method, a default workspace (TEN-04)."""
    from ..authz import Ctx

    p = _platform(request)
    region = body.region or p.settings.region
    # The address's local part, reduced to what a name allows (plus-addressing, dots, anything else).
    local = re.sub(r"[^a-z0-9]+", "-", body.email.split("@")[0].lower()).strip("-")[:40].strip("-")
    slug = body.tenant_slug or f"{local or 'dev'}-{sha256(body.email)[:6]}"
    check_name(slug, "tenant name")
    request_ = {"slug": slug, "email": body.email, "plan": "free", "region": region}
    r = _signup_replay(db, request, key, request_)
    if r is not None:
        return r
    ctx = Ctx(principal_id=None, kind="system", tenant_id=None, client=request.headers.get("x-client", "api"),
              request_id=request.state.request_id)
    # Capped per address (limits.check_free_orgs): this API has no account beyond the email.
    resp = _new_tenant(db, request, ctx, slug=slug, name=body.name + "'s tenant", region=region, plan="free",
                       admin_email=body.email, admin_name=body.name, billing_ref=None,
                       auth_source=body.auth_source, key=key, created_by_email=body.email)
    # FIN-03: an email sign-up starts unverified, with restricted egress, until the link is followed.
    from ..verification import send

    out = json.loads(resp.body)
    try:
        out["verification"] = send(db, p.settings, db.get(Principal, out["user"]["id"]),
                                   base_url=p.settings.public_url or str(request.base_url).rstrip("/"))
        db.commit()
    except Exception:  # noqa: BLE001 - sign-up never fails for want of an email
        # The relay's own error (host names, its replies) is for operators, not for whoever signs up.
        import logging

        logging.getLogger("control_plane.mail").exception("verification email failed")
        db.rollback()
        out["verification"] = {"sent": False, "reason": "the verification email could not be sent",
                               "next_step": "Request another: POST /v1/me/verification."}
    return JSONResponse(out, status_code=resp.status_code, headers={"Operation-Id": resp.headers["Operation-Id"]})


class TenantCreate(BaseModel):
    slug: str
    name: str
    home_region: str
    plan: str = "payg"
    billing_ref: str | None = None
    admin_email: EmailStr
    admin_name: str = "Administrator"
    allowed_regions: list[str] | None = None
    paid_opt_in: bool = True


@router.post("/tenants", status_code=202, tags=["tenants"])
def create_tenant(body: TenantCreate, request: Request, db: DB, ctx: CTX, key: IdemKey = None):
    """Contracted onboarding by a platform administrator: home region, first admin, plan, billing reference.
    Not attributed to any account, so not under the cap on Free organizations per account: the
    operator acts deliberately, and a contracted customer may need more."""
    require_platform(ctx)
    check_name(body.slug, "tenant name")
    if body.plan not in PLANS:
        raise errors.InvalidRequest(f"unknown plan {body.plan}", next_step=f"One of {sorted(PLANS)}.")
    request_ = body.model_dump()
    r = _signup_replay(db, request, key, {"slug": body.slug, "email": body.admin_email, "plan": body.plan,
                                          "region": body.home_region})
    if r is not None:
        return r
    resp = _new_tenant(db, request, ctx, slug=body.slug, name=body.name, region=body.home_region, plan=body.plan,
                       admin_email=body.admin_email, admin_name=body.admin_name, billing_ref=body.billing_ref,
                       auth_source="sso", key=key, allowed_regions=body.allowed_regions)
    t = db.scalars(select(Tenant).where(Tenant.slug == body.slug)).one()
    t.paid_opt_in = body.paid_opt_in and PLANS[body.plan].paid
    t.verified = True  # contracted onboarding: the account team has verified the customer
    db.commit()
    del request_
    return resp


GONE_STATES = ("offboarding", "deleted")


@router.get("/tenants", tags=["tenants"])
def list_tenants(db: DB, ctx: CTX, active: bool = False, newest: bool = False, limit: int | None = None):
    """Operators see every tenant. `active=true` leaves out offboarded ones (a staging canary
    creates and offboards one every few minutes), `newest=true` lists the most recent first, and
    `limit` caps the list (1-1000)."""
    if ctx.is_platform:
        q = select(Tenant)
        if active:
            q = q.where(Tenant.state.notin_(GONE_STATES))
        q = q.order_by(Tenant.created_at.desc() if newest else Tenant.created_at)
        if limit is not None:
            if not 1 <= limit <= 1000:
                raise errors.InvalidRequest("limit must be between 1 and 1000")
            q = q.limit(limit)
        out = {"items": [tenant_view(t) for t in db.scalars(q)]}
        out["counts"] = {"active": db.scalar(select(func.count()).select_from(Tenant)
                                             .where(Tenant.state.notin_(GONE_STATES))) or 0,
                         "offboarded": db.scalar(select(func.count()).select_from(Tenant)
                                                 .where(Tenant.state.in_(GONE_STATES))) or 0}
        return out
    from ..authz import has_tenant_role

    # The same credentials GET /v1/tenants/{id} answers (_tenant_member): a publishable key, or an
    # environment-bound or project-scoped identity, has no tenant role and reads no tenant view.
    t = db.get(Tenant, ctx.tenant_id) if ctx.tenant_id else None
    return {"items": [tenant_view(t)] if t and has_tenant_role(db, ctx, t.id) else []}


def _tenant_member(db, ctx, tenant_id: str) -> Tenant:
    t = get_tenant(db, tenant_id)
    if ctx.is_platform:
        return t
    if ctx.kind == "operator":
        require_tenant_admin(db, ctx, tenant_id, "tenant.read")
        return t
    if ctx.tenant_id != tenant_id:
        raise errors.NotFound("not found")
    from ..authz import has_tenant_role

    if not has_tenant_role(db, ctx, tenant_id):
        # Publishable keys ship inside client apps, and environment-bound or project-scoped
        # identities have no tenant role: none of them reads members, limits or budgets.
        raise errors.Forbidden("this credential can't read tenant information", scope=tenant_id,
                               next_step="Use a member's credential.")
    return t


@router.get("/tenants/{tenant_id}", tags=["tenants"])
def get_tenant_(tenant_id: str, db: DB, ctx: CTX):
    return tenant_view(_tenant_member(db, ctx, tenant_id))


class TenantPatch(BaseModel):
    name: str | None = None
    allowed_regions: list[str] | None = None
    isolation: list[Literal["shared", "dedicated"]] | None = None
    forbid_logical_sharing: bool | None = None
    regulated_regions: list[str] | None = None
    regulated_isolation: list[Literal["shared", "dedicated"]] | None = None
    enforce_sso: bool | None = None  # members must sign in through the tenant's SSO (TEN-02)
    management_access: Literal["public_and_private", "private_only"] | None = None  # API-01
    # platform only
    state: Literal["ready", "suspended"] | None = None
    state_reason: str | None = None
    plan: str | None = None
    limit_overrides: dict[str, float] | None = None


@router.patch("/tenants/{tenant_id}", tags=["tenants"])
def patch_tenant(tenant_id: str, body: TenantPatch, request: Request, db: DB, ctx: CTX):
    t = get_tenant(db, tenant_id)
    changes = body.model_dump(exclude_none=True)
    # Authorized first, whatever the body: an empty PATCH still returns the tenant's full view and
    # writes an audit row in it, so it needs what any change needs (a tenant administrator, or the
    # platform). A stranger gets 404 before learning which fields are the platform's.
    if not ctx.is_platform:
        require_tenant_admin(db, ctx, tenant_id, "tenant.update")
    if {"enforce_sso", "management_access"} & set(changes):
        from ..authz import refuse_operator_lasting

        # The tenant's sign-in and network policy are its own security decisions (TM-ACCESS-3).
        refuse_operator_lasting(db, ctx, tenant_id, "tenant.update",
                                "it changes the tenant's security settings (enforce_sso, management_access)")
    platform_fields = {"state", "state_reason", "plan", "limit_overrides"} & set(changes)
    if platform_fields:
        require_platform(ctx)
    policy = dict(t.policy)
    if changes.get("enforce_sso"):
        from ..models import IdentityProvider

        if db.scalars(select(IdentityProvider).where(IdentityProvider.tenant_id == t.id,
                                                     IdentityProvider.enabled.is_(True))).first() is None:
            raise errors.PreconditionFailed("configure an SSO identity provider before requiring SSO", scope=t.id,
                                            next_step=f"PUT /v1/tenants/{t.id}/sso")
    for k in ("allowed_regions", "isolation", "forbid_logical_sharing", "regulated_regions", "regulated_isolation",
              "enforce_sso", "management_access"):
        if k in changes:
            policy[k] = changes[k]
    if "limit_overrides" in changes:
        policy["limit_overrides"] = {**policy.get("limit_overrides", {}), **changes["limit_overrides"]}
    t.policy = policy
    if "name" in changes:
        t.name = changes["name"]
    if "plan" in changes:
        from ..billing import change_plan

        if changes["plan"] not in PLANS:
            raise errors.InvalidRequest("unknown plan")
        from ..limits import check_free_org_downgrade

        # Back on a Free plan it counts again for the account that created it: refused while that
        # account already holds the cap (an upgrade, by contrast, frees a slot at once).
        check_free_org_downgrade(db, _platform(request).settings, t, changes["plan"])
        change_plan(db, _platform(request), t, plan=changes["plan"], paid_opt_in=t.paid_opt_in,
                    reason="changed by a platform administrator")
    if "state" in changes and t.state in ("ready", "suspended"):
        # TEN-05: suspension blocks new chargeable work, shows the reason, keeps export open.
        t.state, t.state_reason, t.state_changed_at = changes["state"], changes.get("state_reason"), clock.now()
    issue_allowances(db, t, _platform(request).settings)
    audit(db, ctx, "tenant.update", tenant_id=t.id, result="ok", changes=changes)
    db.commit()
    return tenant_view(t)


class Upgrade(BaseModel):
    plan: Literal["payg", "committed"] = "payg"
    accept_charges: bool = False
    billing_ref: str | None = None
    contract_ref: str | None = None


@router.post("/tenants/{tenant_id}:upgrade", tags=["billing"])
def upgrade(tenant_id: str, body: Upgrade, request: Request, db: DB, ctx: CTX):
    """Explicit opt-in to paid use (FIN-03). Free to card needs a payment method on file; card to
    contract needs a signed contract. Usage is cut at the change, so history has no gap or
    duplicate (FIN-04)."""
    from ..billing import account, change_plan

    t = get_tenant(db, tenant_id)
    require_tenant_admin(db, ctx, tenant_id, "tenant.upgrade")
    from ..authz import refuse_operator_lasting

    refuse_operator_lasting(db, ctx, tenant_id, "tenant.upgrade", "it changes the tenant's plan and what it pays")
    if not body.accept_charges:
        raise errors.InvalidRequest("paid use needs explicit opt-in", scope=tenant_id,
                                    next_step="Resend with accept_charges=true.")
    p = _platform(request)
    acct = account(db, p.billing, t)
    contract_ref = None
    if body.plan == "payg" and not acct.payment_method:
        raise errors.PreconditionFailed("pay-as-you-go needs a payment method", scope=tenant_id,
                                        next_step=f"Add a card: POST /v1/tenants/{tenant_id}/billing/payment-method.")
    if body.plan == "committed":
        c = p.billing.contract(body.contract_ref) if body.contract_ref else None
        if c is None or c.get("customer") != acct.customer_ref or not c.get("signed"):
            raise errors.PreconditionFailed("a committed plan needs a signed contract for this tenant",
                                            scope=tenant_id, next_step="Ask your account team for a contract "
                                                                       "reference, then resend with contract_ref.")
        acct.contract = c
        contract_ref = c["ref"]
    change_plan(db, p, t, plan=body.plan, paid_opt_in=True, reason=f"upgrade to {body.plan}",
                contract_ref=contract_ref)
    t.billing_ref = body.billing_ref or contract_ref or t.billing_ref
    audit(db, ctx, "tenant.upgrade", tenant_id=t.id, result="ok", plan=body.plan, contract_ref=contract_ref)
    db.commit()
    return tenant_view(t)


@router.post("/tenants/{tenant_id}:offboard", status_code=202, tags=["tenants"])
def offboard(tenant_id: str, request: Request, db: DB, ctx: CTX, key: IdemKey = None):
    t = get_tenant(db, tenant_id)
    if not ctx.is_platform:
        require_tenant_admin(db, ctx, tenant_id, "tenant.offboard")
        if tenant_role(db, ctx.person_id or ctx.principal_id, tenant_id) != "owner":
            raise errors.Forbidden("only a tenant owner can offboard", scope=tenant_id)
    r = replay(db, tenant_scope=t.id, scope_id=t.id, key=key, type="tenant.offboard", request={})
    if r:
        return r
    return accept(db, ctx, _platform(request), type="tenant.offboard", tenant_id=t.id, scope_id=t.id, request={},
                  key=key)


# ---- limits, usage, audit --------------------------------------------------------------------------------

@router.get("/tenants/{tenant_id}/limits", tags=["limits"])
def tenant_limits(tenant_id: str, request: Request, db: DB, ctx: CTX):
    from ..limits import project_limits, tenant_limits as tl

    t = _tenant_member(db, ctx, tenant_id)
    p = _platform(request)
    rows = tl(db, t, p.settings, request.app.state.ratelimiter)
    for proj in db.scalars(select(Project).where(Project.tenant_id == t.id, Project.deleted_at.is_(None))):
        if ctx.is_platform or level_of(db, ctx.principal_id, t.id, proj.workspace_id, proj.id) >= VIEWER:
            rows.extend(project_limits(db, proj, p.registry))
    db.commit()
    return {"items": rows}


class LimitRequest(BaseModel):
    name: str
    requested: float
    justification: str = ""


@router.post("/tenants/{tenant_id}/limit-requests", status_code=201, tags=["limits"])
def request_limit(tenant_id: str, body: LimitRequest, db: DB, ctx: CTX):
    t = get_tenant(db, tenant_id)
    require_tenant_admin(db, ctx, tenant_id, "limits.request")
    reqs = list(t.policy.get("limit_requests", []))
    reqs.append({**body.model_dump(), "at": clock.now().isoformat(), "by": ctx.principal_id, "state": "pending"})
    t.policy = {**t.policy, "limit_requests": reqs}
    audit(db, ctx, "limits.request", tenant_id=t.id, result="pending", **body.model_dump())
    db.commit()
    return {"state": "pending", "next_step": "A platform operator reviews the request."}


@router.get("/tenants/{tenant_id}/usage", tags=["billing"])
def tenant_usage(tenant_id: str, db: DB, ctx: CTX, period: str | None = None):
    t = _tenant_member(db, ctx, tenant_id)
    from ..authz import has_tenant_role

    if not ctx.is_platform and not has_tenant_role(db, ctx, t.id, ("owner", "admin", "billing")):
        raise errors.Forbidden("usage needs a tenant owner, admin or billing role", scope=t.id)
    return summary(db, t.id, period or period_of(clock.now()))


def _audit_rows(db, tenant_id: str, action: str | None, project_id: str | None, limit: int, after: int | None):
    stmt = select(AuditEvent).where(AuditEvent.tenant_id == tenant_id)
    if action:
        stmt = stmt.where(AuditEvent.action == action)
    if project_id:
        stmt = stmt.where(AuditEvent.project_id == project_id)
    if after:
        stmt = stmt.where(AuditEvent.id > after)
    return list(db.scalars(stmt.order_by(AuditEvent.id).limit(limit)))


def _audit_view(e: AuditEvent) -> dict:
    return {"id": e.id, "tenant_id": e.tenant_id, "project_id": e.project_id, "requester_id": e.requester_id,
            "on_behalf_of": e.on_behalf_of, "actor_id": e.actor_id, "action": e.action, "resource_id": e.resource_id,
            "operation_id": e.operation_id, "decision": e.decision, "policy": e.policy, "result": e.result,
            "client": e.client, "correlation_id": e.correlation_id, "details": e.details,
            "created_at": e.created_at.isoformat()}


@router.get("/tenants/{tenant_id}/audit", tags=["audit"])
def audit_log(tenant_id: str, db: DB, ctx: CTX, action: str | None = None, project_id: str | None = None,
              limit: int = 100, cursor: int | None = None):
    get_tenant(db, tenant_id)
    if not ctx.is_platform:
        require_tenant_admin(db, ctx, tenant_id, "audit.read")
    if limit < 1:
        raise errors.InvalidRequest("limit must be at least 1", next_step="Send a limit from 1 to 500.")
    rows = _audit_rows(db, tenant_id, action, project_id, min(limit, 500), cursor)
    return {"items": [_audit_view(e) for e in rows], "next_cursor": rows[-1].id if len(rows) == min(limit, 500) else None}


@router.get("/tenants/{tenant_id}/audit/export", tags=["audit"])
def audit_export(tenant_id: str, db: DB, ctx: CTX, action: str | None = None, project_id: str | None = None):
    """Filtered audit evidence for this tenant only, as JSON lines (CMP-06)."""
    get_tenant(db, tenant_id)
    require_tenant_admin(db, ctx, tenant_id, "audit.export")
    rows = _audit_rows(db, tenant_id, action, project_id, 100_000, None)
    audit(db, ctx, "audit.export", tenant_id=tenant_id, result="ok", rows=len(rows))
    db.commit()
    return PlainTextResponse("\n".join(json.dumps(_audit_view(e)) for e in rows),
                             media_type="application/x-ndjson")


@router.get("/tenants/{tenant_id}/placement", tags=["security"])
def placement(tenant_id: str, request: Request, db: DB, ctx: CTX):
    """Placement evidence for this tenant's workloads (SUB-06). Hosts appear only as
    tenant-salted fingerprints."""
    t = get_tenant(db, tenant_id)
    require_tenant_admin(db, ctx, tenant_id, "placement.read")
    items = []
    for r in db.scalars(select(Resource).where(Resource.tenant_id == t.id, Resource.deleted_at.is_(None),
                                               Resource.current_cu > 0)):
        proj = db.get(Project, r.project_id) if r.project_id else None
        pl = r.placement
        items.append({"resource_id": r.id, "project_id": r.project_id, "region": pl.get("region"),
                      "isolation": pl.get("isolation"), "cell": pl.get("cell"),
                      "host_fingerprint": hashlib.sha256(f"{t.id}:{pl.get('host')}".encode()).hexdigest()[:16],
                      "software_version": pl.get("software_version"),
                      "matches_policy": bool(proj and pl.get("isolation") == proj.isolation
                                             and pl.get("region") == proj.region)})
    return {"items": items}


# ---- budgets (FIN-06) ---------------------------------------------------------------------------------------

class BudgetIn(BaseModel):
    amount: float = Field(gt=0)
    block: bool = False
    project_id: str | None = None
    thresholds: list[float] = [0.5, 0.8, 1.0]


@router.post("/tenants/{tenant_id}/budgets", status_code=201, tags=["billing"])
def create_budget(tenant_id: str, body: BudgetIn, request: Request, db: DB, ctx: CTX):
    t = get_tenant(db, tenant_id)
    from ..authz import has_tenant_role

    if not has_tenant_role(db, ctx, tenant_id, ("owner", "admin", "billing")):
        require_tenant_admin(db, ctx, tenant_id, "budget.create")
    if body.project_id:
        proj = db.get(Project, body.project_id)
        if proj is None or proj.tenant_id != t.id or proj.deleted_at is not None:
            raise errors.NotFound("project not found")  # the same for another tenant's and a missing one
    b = Budget(tenant_id=t.id, project_id=body.project_id, amount=body.amount, block=body.block,
               thresholds=body.thresholds)
    db.add(b)
    issue_allowances(db, t, _platform(request).settings)
    audit(db, ctx, "budget.create", tenant_id=t.id, result="ok", **body.model_dump())
    db.commit()
    return {"id": b.id, **body.model_dump()}


@router.get("/tenants/{tenant_id}/budgets", tags=["billing"])
def list_budgets(tenant_id: str, db: DB, ctx: CTX):
    _tenant_member(db, ctx, tenant_id)
    return {"items": [{"id": b.id, "amount": b.amount, "block": b.block, "project_id": b.project_id,
                       "thresholds": b.thresholds} for b in db.scalars(select(Budget).where(Budget.tenant_id == tenant_id))]}


# ---- members, agents, service identities, grants -----------------------------------------------------------

class MemberIn(BaseModel):
    email: EmailStr
    name: str
    role: Literal["owner", "admin", "billing", "member"] = "member"


def _principal_view(p: Principal) -> dict:
    return {"id": p.id, "kind": p.kind, "name": p.name, "email": p.email, "status": p.status,
            "project_id": p.project_id, "environment_id": p.environment_id, "auth_source": p.auth_source}


@router.post("/tenants/{tenant_id}/members", status_code=201, tags=["identity"])
def add_member(tenant_id: str, body: MemberIn, db: DB, ctx: CTX):
    get_tenant(db, tenant_id)
    require_tenant_admin(db, ctx, tenant_id, "member.add")
    from ..authz import refuse_operator

    refuse_operator(db, ctx, tenant_id, "member.add")  # its token would outlive the operator's grant
    if body.role == "owner":
        _require_owner(db, ctx, tenant_id, "member.add_owner")
    user = Principal(tenant_id=tenant_id, kind="user", name=body.name, email=body.email)
    db.add(user)
    db.flush()
    _bind(db, tenant_id, user.id, "tenant", tenant_id, body.role, ctx.principal_id)
    ws = Workspace(tenant_id=tenant_id, name=f"default-{user.id[-6:]}", owner_id=user.id, is_default=True)
    db.add(ws)
    db.flush()
    _bind(db, tenant_id, user.id, "workspace", ws.id, "owner", ctx.principal_id)
    token = _token_for(db, user, "invite")
    audit(db, ctx, "member.add", tenant_id=tenant_id, resource_id=user.id, result="ok", role=body.role)
    db.commit()
    return {"principal": _principal_view(user), "default_workspace": workspace_view(ws), "token": token}


@router.get("/tenants/{tenant_id}/members", tags=["identity"])
def list_members(tenant_id: str, db: DB, ctx: CTX):
    _tenant_member(db, ctx, tenant_id)
    return {"items": [{**_principal_view(p), "role": tenant_role(db, p.id, tenant_id)}
                      for p in db.scalars(select(Principal).where(Principal.tenant_id == tenant_id))]}


@router.delete("/tenants/{tenant_id}/members/{principal_id}", tags=["identity"])
def remove_member(tenant_id: str, principal_id: str, db: DB, ctx: CTX):
    """A removed member loses management access on their next request (TEN-02)."""
    require_tenant_admin(db, ctx, tenant_id, "member.remove")
    p = db.get(Principal, principal_id)
    if p is None or p.tenant_id != tenant_id:
        raise errors.NotFound("not found")
    if tenant_role(db, p.id, tenant_id) == "owner":
        _require_owner(db, ctx, tenant_id, "member.remove_owner")
        owners = db.scalars(select(RoleBinding).join(Principal, Principal.id == RoleBinding.principal_id).where(
            RoleBinding.scope_type == "tenant", RoleBinding.scope_id == tenant_id, RoleBinding.role == "owner",
            Principal.status == "active", Principal.id != p.id)).first()
        if owners is None:
            raise errors.Conflict("a tenant keeps at least one owner", scope=tenant_id,
                                  next_step="Add another owner first.")
    p.status = "disabled"
    db.execute(update(Credential).where(Credential.principal_id == p.id, Credential.revoked_at.is_(None))
               .values(revoked_at=clock.now()))
    db.execute(update(Delegation).where((Delegation.person_id == p.id) | (Delegation.agent_id == p.id),
                                        Delegation.revoked_at.is_(None)).values(revoked_at=clock.now()))
    from ..models import StrataMembership

    m = db.scalars(select(StrataMembership).where(StrataMembership.principal_id == p.id,
                                                  StrataMembership.tenant_id == tenant_id)).first()
    strata_role = m.role if m is not None else None
    if m is not None:
        # A Strata organization's member: the same removal as the Team page's (TM-TEAM-5), so the
        # membership doesn't keep the team powers (invitations, the Team page, its agent tokens),
        # and the invitations they sent stop working.
        from ..strata.team import detach

        detach(db, m)
    audit(db, ctx, "member.remove", tenant_id=tenant_id, resource_id=p.id, result="ok",
          **({"strata_role": strata_role} if strata_role else {}))
    db.commit()
    return _principal_view(p)


def _require_owner(db, ctx, tenant_id: str, action: str) -> None:
    """Owner-level changes (making or removing an owner) need an owner: an admin can't promote
    someone to owner, or remove the owners, to get round what only owners may do."""
    from ..authz import deny, has_tenant_role

    if ctx.is_platform:
        return
    if has_tenant_role(db, ctx, tenant_id, ("owner",)):
        from ..iam.enforce import check as iam_check

        iam_check(db, ctx, action, tenant_id=tenant_id, level=3)  # strata:ManageOwners, if IAM is in force
        return
    deny(db, ctx, action, "owner-required", tenant_id, None, None)
    raise errors.Forbidden(f"'{action}' requires a tenant owner", scope=tenant_id,
                           next_step="Ask a tenant owner.")


class AgentIn(BaseModel):
    name: str


@router.post("/tenants/{tenant_id}/agents", status_code=201, tags=["identity"])
def register_agent(tenant_id: str, body: AgentIn, db: DB, ctx: CTX):
    """A registered workload identity for an agent (TEN-03). Grant it access like any principal."""
    require_tenant_admin(db, ctx, tenant_id, "agent.register")
    from ..authz import refuse_operator

    refuse_operator(db, ctx, tenant_id, "agent.register")
    agent = Principal(tenant_id=tenant_id, kind="agent", name=body.name, auth_source="token")
    db.add(agent)
    db.flush()
    token = _token_for(db, agent, "workload")
    audit(db, ctx, "agent.register", tenant_id=tenant_id, resource_id=agent.id, result="ok")
    db.commit()
    return {"principal": _principal_view(agent), "token": token}


class ServiceIdentityIn(BaseModel):
    name: str
    role: Literal["viewer", "editor"] = "editor"
    environment: str | None = None  # bind to one environment (PRJ-06)


@router.post("/projects/{project_id}/service-identities", status_code=201, tags=["identity"])
def service_identity(project_id: str, body: ServiceIdentityIn, db: DB, ctx: CTX):
    proj = get_project(db, project_id)
    authorize(db, ctx, "service_identity.create", OWNER, tenant_id=proj.tenant_id, workspace_id=proj.workspace_id,
              project_id=proj.id)
    from ..authz import refuse_operator

    refuse_operator(db, ctx, proj.tenant_id, "service_identity.create")
    env_id = None
    if body.environment:
        from ..environments import get_env

        env_id = get_env(db, proj, body.environment).id
    sp = Principal(tenant_id=proj.tenant_id, kind="service", name=body.name, project_id=proj.id, auth_source="token",
                   environment_id=env_id)
    db.add(sp)
    db.flush()
    _bind(db, proj.tenant_id, sp.id, "project", proj.id, body.role, ctx.principal_id)
    token = _token_for(db, sp, "service")
    audit(db, ctx, "service_identity.create", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=sp.id, result="ok")
    db.commit()
    return {"principal": _principal_view(sp), "token": token}


class GrantIn(BaseModel):
    principal_id: str
    role: Literal["viewer", "editor", "owner"]


def _grant(db, ctx, *, tenant_id, scope_type, scope_id, workspace_id, project_id, body: GrantIn):
    authorize(db, ctx, f"{scope_type}.share", OWNER, tenant_id=tenant_id, workspace_id=workspace_id,
              project_id=project_id)
    target = db.get(Principal, body.principal_id)
    if target is None or target.tenant_id != tenant_id:
        raise errors.NotFound("principal not found")
    rb = _bind(db, tenant_id, target.id, scope_type, scope_id, body.role, ctx.principal_id)
    audit(db, ctx, f"{scope_type}.share", tenant_id=tenant_id, project_id=project_id, resource_id=scope_id,
          result="ok", principal_id=target.id, role=body.role)
    db.commit()
    return {"principal_id": rb.principal_id, "scope_type": rb.scope_type, "scope_id": rb.scope_id, "role": rb.role}


def _ungrant(db, ctx, *, tenant_id, scope_type, scope_id, workspace_id, project_id, principal_id):
    authorize(db, ctx, f"{scope_type}.unshare", OWNER, tenant_id=tenant_id, workspace_id=workspace_id,
              project_id=project_id)
    rb = db.scalars(select(RoleBinding).where(RoleBinding.principal_id == principal_id,
                                              RoleBinding.scope_type == scope_type,
                                              RoleBinding.scope_id == scope_id)).first()
    if rb:
        db.delete(rb)
    audit(db, ctx, f"{scope_type}.unshare", tenant_id=tenant_id, project_id=project_id, resource_id=scope_id,
          result="ok", principal_id=principal_id)
    db.commit()
    return {"removed": bool(rb)}


@router.post("/workspaces/{workspace_id}/grants", status_code=201, tags=["identity"])
def grant_workspace(workspace_id: str, body: GrantIn, db: DB, ctx: CTX):
    w = get_workspace(db, workspace_id)
    return _grant(db, ctx, tenant_id=w.tenant_id, scope_type="workspace", scope_id=w.id, workspace_id=w.id,
                  project_id=None, body=body)


@router.delete("/workspaces/{workspace_id}/grants/{principal_id}", tags=["identity"])
def ungrant_workspace(workspace_id: str, principal_id: str, db: DB, ctx: CTX):
    w = get_workspace(db, workspace_id)
    return _ungrant(db, ctx, tenant_id=w.tenant_id, scope_type="workspace", scope_id=w.id, workspace_id=w.id,
                    project_id=None, principal_id=principal_id)


@router.post("/projects/{project_id}/grants", status_code=201, tags=["identity"])
def grant_project(project_id: str, body: GrantIn, db: DB, ctx: CTX):
    p = get_project(db, project_id)
    return _grant(db, ctx, tenant_id=p.tenant_id, scope_type="project", scope_id=p.id, workspace_id=p.workspace_id,
                  project_id=p.id, body=body)


@router.delete("/projects/{project_id}/grants/{principal_id}", tags=["identity"])
def ungrant_project(project_id: str, principal_id: str, db: DB, ctx: CTX):
    p = get_project(db, project_id)
    return _ungrant(db, ctx, tenant_id=p.tenant_id, scope_type="project", scope_id=p.id,
                    workspace_id=p.workspace_id, project_id=p.id, principal_id=principal_id)


# ---- delegations and token exchange (TEN-03, API-05) -------------------------------------------------------

class DelegationIn(BaseModel):
    agent_id: str
    scopes: list[str] = []


@router.post("/delegations", status_code=201, tags=["identity"])
def delegate(body: DelegationIn, db: DB, ctx: CTX):
    if ctx.kind != "user" or ctx.is_delegated:
        raise errors.Forbidden("only a person can delegate their access", next_step="Sign in as the person.")
    agent = db.get(Principal, body.agent_id)
    if agent is None or agent.tenant_id != ctx.tenant_id or agent.kind != "agent":
        raise errors.NotFound("agent not found")
    d = Delegation(tenant_id=ctx.tenant_id, person_id=ctx.principal_id, agent_id=agent.id, scopes=body.scopes)
    db.add(d)
    db.flush()
    audit(db, ctx, "delegation.create", resource_id=d.id, result="ok", agent_id=agent.id, scopes=body.scopes)
    db.commit()
    return {"id": d.id, "person_id": d.person_id, "agent_id": d.agent_id, "scopes": d.scopes}


@router.delete("/delegations/{delegation_id}", tags=["identity"])
def revoke_delegation(delegation_id: str, db: DB, ctx: CTX):
    """Revoking the delegation blocks the agent's next call; the person keeps their own access."""
    d = db.get(Delegation, delegation_id)
    if d is None or d.tenant_id != ctx.tenant_id:
        raise errors.NotFound("not found")
    if ctx.principal_id != d.person_id and not is_tenant_admin(db, ctx, d.tenant_id):
        raise errors.Forbidden("only the delegating person or a tenant administrator can revoke this")
    d.revoked_at = d.revoked_at or clock.now()
    audit(db, ctx, "delegation.revoke", resource_id=d.id, result="ok")
    db.commit()
    return {"id": d.id, "revoked_at": d.revoked_at.isoformat()}


@router.get("/delegations", tags=["identity"])
def list_delegations(db: DB, ctx: CTX):
    rows = db.scalars(select(Delegation).where(Delegation.tenant_id == ctx.tenant_id,
                                               (Delegation.person_id == ctx.principal_id) |
                                               (Delegation.agent_id == ctx.principal_id)))
    return {"items": [{"id": d.id, "person_id": d.person_id, "agent_id": d.agent_id, "scopes": d.scopes,
                       "revoked_at": d.revoked_at.isoformat() if d.revoked_at else None} for d in rows]}


class TokenExchange(BaseModel):
    grant_type: str = "urn:ietf:params:oauth:grant-type:token-exchange"
    subject_token: str
    actor_token: str | None = None
    audience: Literal["cp-management", "cp-mcp"] = AUD_MCP
    delegation_id: str | None = None


def _credential_for_token(db, token: str) -> tuple[Principal, Credential]:
    """The exchange accepts exactly the credentials the API itself would: not revoked, not expired,
    (when the tenant requires SSO) issued by SSO, and (when a Strata organization requires MFA)
    held by a person with it. Otherwise an expired or pre-SSO token could be swapped for a fresh
    one and from there for a token that never expires."""
    from ..authz import member_mfa
    from ..crypto import eq
    from ..sso import sso_required

    prefix = parse_api_token(token)
    cred = db.scalars(select(Credential).where(Credential.prefix == prefix)).first() if prefix else None
    now = clock.now()
    if cred is None or cred.revoked_at is not None or not eq(cred.secret_hash, sha256(token)) \
            or (cred.expires_at is not None and clock.as_utc(cred.expires_at) < now):
        raise errors.Unauthorized("invalid subject or actor token")
    p = db.get(Principal, cred.principal_id)
    if p is None or p.status != "active":
        raise errors.Unauthorized("invalid subject or actor token")
    if sso_required(db, p, cred):
        raise errors.Unauthorized("this tenant requires single sign-on",
                                  next_step="Sign in through your organization's identity provider.")
    member_mfa(db, p)
    return p, cred


def _principal_for_token(db, token: str) -> Principal:
    return _credential_for_token(db, token)[0]


def _remaining_s(cred: Credential) -> int | None:
    if cred.expires_at is None:
        return None
    return max(1, int((clock.as_utc(cred.expires_at) - clock.now()).total_seconds()))


@router.post("/oauth/token", tags=["identity"])
def token_exchange(body: TokenExchange, request: Request, db: DB):
    """OAuth 2.0 token exchange (RFC 8693). With an actor token, the issued token names the person
    as subject and the agent as actor, and is bound to an active delegation.

    The issued token is bound to the subject credential (`cid`): every request checks that
    credential, so revoking it (a removed member, a disabled IAM trust binding, a sign-out) ends
    the token too, and the token never lasts longer than the credential has left."""
    if body.grant_type != "urn:ietf:params:oauth:grant-type:token-exchange":
        raise errors.InvalidRequest("unsupported grant_type")
    p = _platform(request)
    subject, cred = _credential_for_token(db, body.subject_token)
    claims = {"sub": subject.id, "aud": body.audience, "tid": subject.tenant_id, "cid": cred.id}
    if body.actor_token:
        agent = _principal_for_token(db, body.actor_token)
        if agent.kind != "agent" or agent.tenant_id != subject.tenant_id:
            raise errors.Unauthorized("actor must be an agent of the same tenant")
        stmt = select(Delegation).where(Delegation.person_id == subject.id, Delegation.agent_id == agent.id,
                                        Delegation.revoked_at.is_(None))
        if body.delegation_id:
            stmt = stmt.where(Delegation.id == body.delegation_id)
        dlg = db.scalars(stmt).first()
        if dlg is None:
            raise errors.Forbidden("no active delegation from this person to this agent",
                                   next_step="The person must delegate access to the agent.")
        claims.update({"act": {"sub": agent.id}, "dlg": dlg.id})
    left = _remaining_s(cred)
    ttl = min(p.settings.token_ttl_s, left) if left is not None else p.settings.token_ttl_s
    token = p.signer.sign(db, claims, ttl)
    db.commit()
    return {"access_token": token, "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "token_type": "Bearer", "expires_in": ttl, "audience": body.audience}


@router.get("/whoami", tags=["identity"])
def whoami(ctx: CTX):
    return {"principal_id": ctx.principal_id, "kind": ctx.kind, "tenant_id": ctx.tenant_id,
            "person_id": ctx.person_id, "agent_id": ctx.agent_id, "delegation_id": ctx.delegation_id,
            "client": ctx.client, "via": ctx.via}


RESERVED_TOKEN_NAMES = frozenset({"sso", "git", "signup", "invite", "session", "strata", "iam"})


class TokenIn(BaseModel):
    name: str = "cli"
    ttl_s: int | None = None


@router.post("/me/tokens", status_code=201, tags=["identity"])
def new_token(body: TokenIn, request: Request, db: DB, ctx: CTX):
    """A new API token for the calling principal. It never turns a short-lived or conditional
    credential into a permanent one:
    - an exchanged `cpt.` access token, and an AWS IAM sign-in (strata/iam), are refused: such a
      session lasts as long as its binding allows, under its token context (aws:PrincipalArn);
    - a Strata dashboard org token makes another org token: the same expiry and token context,
      and it ends with the org tokens (sign-out, "Require MFA", MFA off, password change, removal);
    - under enforced SSO, a member's token lasts no longer than an SSO session;
    - a member of a Strata organization that requires MFA needs it (authentication checks it too).
    """
    from ..authz import member_mfa
    from ..models import IamTokenContext

    if ctx.kind not in ("user", "agent", "service", "operator") or ctx.is_delegated:
        raise errors.Forbidden("tokens are issued to principals, not to delegated sessions")
    if ctx.exchanged:
        raise errors.Forbidden("an exchanged access token can't create API tokens",
                               next_step="Call POST /v1/me/tokens with the API token that was exchanged.")
    p = db.get(Principal, ctx.principal_id)
    caller = db.get(Credential, ctx.credential_id) if ctx.credential_id else None
    tc = db.get(IamTokenContext, caller.id) if caller is not None else None
    if caller is not None and (caller.name == "iam" or (tc is not None and tc.source == "iam")):
        raise errors.Forbidden("an AWS IAM sign-in can't create API tokens: its session lasts as long as its "
                               "trust binding allows", next_step="Sign in with AWS IAM again when the session "
                                                                 "ends (cpctl iam login).")
    member_mfa(db, p)
    name, ttl = body.name, body.ttl_s
    if name in RESERVED_TOKEN_NAMES:
        # These name credentials the platform issues itself; a chosen one must not pass for them
        # (an "sso" token is what an SSO-enforcing tenant lets through).
        raise errors.InvalidRequest(f"the token name {name!r} is reserved", next_step="Choose another name.")
    expires_at = None
    if caller is not None and caller.name == "strata":
        # Another dashboard org token, as short-lived as this one and revoked with it.
        token = _token_for(db, p, "strata")
        db.flush()
        new = db.scalars(select(Credential).where(Credential.prefix == parse_api_token(token))).one()
        expires_at = caller.expires_at
        if ttl and expires_at is not None:  # a shorter lifetime asked for is fine
            expires_at = min(clock.as_utc(expires_at), clock.now() + timedelta(seconds=ttl))
        new.expires_at = expires_at
        if tc is not None:
            db.add(IamTokenContext(credential_id=new.id, tenant_id=tc.tenant_id, source=tc.source,
                                   mfa_at=tc.mfa_at, expires_at=tc.expires_at))
    else:
        t = db.get(Tenant, p.tenant_id) if p.tenant_id else None
        if t is not None and t.policy.get("enforce_sso") and p.kind == "user" \
                and tenant_role(db, p.id, t.id) != "owner":
            # Under SSO, a member's tokens last no longer than their SSO session (TEN-02).
            from ..sso import SSO_CREDENTIAL

            cap = request.app.state.platform.settings.session_token_ttl_s
            name, ttl = SSO_CREDENTIAL, min(ttl or cap, cap)
        token = _token_for(db, p, name, ttl)
    audit(db, ctx, "token.create", result="ok", name=body.name, **({"org_token": True} if expires_at else {}))
    db.commit()
    out: dict = {"token": token}
    if expires_at is not None:
        out["expires_at"] = clock.as_utc(expires_at).isoformat()
    return out


# ---- workspaces (TEN-07) -------------------------------------------------------------------------------------

class WorkspaceIn(BaseModel):
    name: str


def _may_create_workspace(db, ctx, tenant_id: str) -> bool:
    """Creating a workspace (whose creator owns it, and can then create billable projects in it)
    needs a tenant owner or administrator, or a member who can edit (create projects in) one of
    the tenant's default workspaces: a /v1 member's own, a Strata developer's organization
    workspace. Not a read-only member, an agent with no tenant role, a delegation limited to some
    projects, or an environment-bound identity. Delegated: both the person and the agent."""
    from ..authz import EDITOR, TENANT_ADMIN_ROLES, effective_level, has_tenant_role

    if not has_tenant_role(db, ctx, tenant_id):
        return False
    if has_tenant_role(db, ctx, tenant_id, TENANT_ADMIN_ROLES):
        return True
    if not has_tenant_role(db, ctx, tenant_id, ("member",)):
        return False  # billing
    return any(effective_level(db, ctx, tenant_id, w.id, None)[0] >= EDITOR for w in db.scalars(
        select(Workspace).where(Workspace.tenant_id == tenant_id, Workspace.is_default.is_(True))))


@router.post("/workspaces", status_code=201, tags=["workspaces"])
def create_workspace(body: WorkspaceIn, db: DB, ctx: CTX):
    if ctx.kind not in ("user", "agent") or not ctx.tenant_id:
        raise errors.Forbidden("workspaces are created by tenant members")
    from ..authz import EDITOR, deny
    from ..iam.enforce import decide as iam_decide, refuse as iam_refuse

    ok = _may_create_workspace(db, ctx, ctx.tenant_id)
    d = iam_decide(db, ctx, "workspace.create", allowed=ok, level=EDITOR if ok else 0, tenant_id=ctx.tenant_id)
    if d is not None and not d.allowed:
        iam_refuse(db, ctx, "workspace.create", d, tenant_id=ctx.tenant_id)
    if not ok and not (d is not None and d.allowed):
        deny(db, ctx, "workspace.create", "tenant-editor-required", ctx.tenant_id, None, None)
        raise errors.Forbidden("creating a workspace needs a tenant administrator, or a member who can create "
                               "projects", scope=ctx.tenant_id, next_step="Ask a tenant administrator.")
    from ..limits import check, count_live, override
    from ..metering import tenant_plan

    t = get_tenant(db, ctx.tenant_id)
    plan = tenant_plan(t)
    check(count_live(db, Workspace, Workspace.tenant_id == t.id, Workspace.is_default.is_(False)),
          override(t, "max_workspaces", plan.max_workspaces),
          name="workspaces", scope=f"tenant:{t.id}", plan=plan.name)
    owner = ctx.person_id or ctx.principal_id
    w = Workspace(tenant_id=t.id, name=body.name, owner_id=owner)
    db.add(w)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise errors.Conflict("a workspace with that name exists", next_step="Choose another name.")
    _bind(db, t.id, owner, "workspace", w.id, "owner", ctx.principal_id)
    audit(db, ctx, "workspace.create", workspace_id=w.id, resource_id=w.id, result="ok")
    db.commit()
    return workspace_view(w)


@router.get("/workspaces", tags=["workspaces"])
def list_workspaces(db: DB, ctx: CTX):
    if not ctx.tenant_id:
        return {"items": []}
    items = []
    for w in db.scalars(select(Workspace).where(Workspace.tenant_id == ctx.tenant_id)):
        from ..authz import effective_level

        if effective_level(db, ctx, ctx.tenant_id, w.id, None)[0] >= VIEWER:
            items.append(workspace_view(w))
    return {"items": items}


@router.get("/workspaces/{workspace_id}", tags=["workspaces"])
def get_workspace_(workspace_id: str, db: DB, ctx: CTX):
    w = get_workspace(db, workspace_id)
    authorize(db, ctx, "workspace.read", VIEWER, tenant_id=w.tenant_id, workspace_id=w.id)
    return workspace_view(w)

