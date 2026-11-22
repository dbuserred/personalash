"""Domain logic. Every tenant-scoped function takes a Principal and enforces isolation itself,
so the HTTP layer cannot accidentally leak data across tenants."""
from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import errors
from .models import (
    ROLE_RANK,
    ApiKey,
    AuditEvent,
    Resource,
    ResourceStatus,
    Role,
    Tenant,
    TenantStatus,
    utcnow,
)
from .plans import PLANS, RESOURCE_KINDS, get_plan
from .security import Principal, generate_api_key


# ---- helpers -----------------------------------------------------------------

def audit(db: Session, principal: Principal | str, action: str, tenant_id: str | None,
          target: str | None = None, **details) -> None:
    actor = principal if isinstance(principal, str) else principal.actor
    db.add(AuditEvent(tenant_id=tenant_id, actor=actor, action=action, target=target, details=details))


def require_platform_admin(p: Principal) -> None:
    if not p.is_platform_admin:
        raise errors.Forbidden("platform admin required")


def require_role(p: Principal, role: Role) -> None:
    if not p.has_role(role):
        raise errors.Forbidden(f"role '{role.value}' or higher required")


def _get_tenant(db: Session, p: Principal, tenant_id: str, *, lock: bool = False) -> Tenant:
    # Cross-tenant access returns 404, not 403, so tenant IDs can't be enumerated.
    if not p.can_access_tenant(tenant_id):
        raise errors.NotFound("tenant not found")
    stmt = select(Tenant).where(Tenant.id == tenant_id)
    if lock:
        stmt = stmt.with_for_update()  # serialises quota checks on Postgres; no-op on SQLite
    tenant = db.scalars(stmt).first()
    if tenant is None or tenant.status == TenantStatus.deleted:
        raise errors.NotFound("tenant not found")
    return tenant


def _writable_tenant(db: Session, p: Principal, tenant_id: str) -> Tenant:
    tenant = _get_tenant(db, p, tenant_id, lock=True)
    if tenant.status == TenantStatus.deleting:
        raise errors.Conflict("tenant is being deleted")
    if tenant.status == TenantStatus.suspended and not p.is_platform_admin:
        raise errors.Forbidden("tenant is suspended")
    return tenant


def _page(db: Session, stmt, model, limit: int, after: str | None):
    limit = max(1, min(limit, 200))
    if after is not None:
        try:
            cursor = int(after) if model is AuditEvent else after
        except ValueError:
            raise errors.InvalidRequest("invalid cursor")
        stmt = stmt.where(model.id > cursor)
    rows = list(db.scalars(stmt.order_by(model.id).limit(limit + 1)))
    nxt = str(rows[limit - 1].id) if len(rows) > limit else None
    return rows[:limit], nxt


# ---- tenants -----------------------------------------------------------------

def create_tenant(db: Session, p: Principal, slug: str, display_name: str, plan: str,
                  owner_key_name: str) -> tuple[Tenant, str]:
    require_platform_admin(p)
    if plan not in PLANS:
        raise errors.InvalidRequest(f"unknown plan '{plan}'", plans=sorted(PLANS))
    tenant = Tenant(slug=slug, display_name=display_name, plan=plan)
    db.add(tenant)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise errors.Conflict(f"tenant slug '{slug}' already exists")
    plaintext, prefix, digest = generate_api_key()
    key = ApiKey(tenant_id=tenant.id, name=owner_key_name, role=Role.owner, prefix=prefix,
                 secret_hash=digest)
    db.add(key)
    db.flush()
    audit(db, p, "tenant.create", tenant.id, tenant.id, slug=slug, plan=plan)
    audit(db, p, "api_key.create", tenant.id, key.id, role=Role.owner.value)
    db.commit()
    return tenant, plaintext


def list_tenants(db: Session, p: Principal, limit: int = 50, after: str | None = None,
                 include_deleted: bool = False):
    require_platform_admin(p)
    stmt = select(Tenant)
    if not include_deleted:
        stmt = stmt.where(Tenant.status != TenantStatus.deleted)
    return _page(db, stmt, Tenant, limit, after)


def get_tenant(db: Session, p: Principal, tenant_id: str) -> Tenant:
    return _get_tenant(db, p, tenant_id)


def update_tenant(db: Session, p: Principal, tenant_id: str, *, display_name: str | None,
                  plan: str | None, status: TenantStatus | None) -> Tenant:
    tenant = _get_tenant(db, p, tenant_id, lock=True)
    if tenant.status == TenantStatus.deleting:
        raise errors.Conflict("tenant is being deleted")
    changes: dict = {}

    if display_name is not None:
        require_role(p, Role.admin)
        if tenant.status == TenantStatus.suspended and not p.is_platform_admin:
            raise errors.Forbidden("tenant is suspended")
        changes["display_name"] = display_name
        tenant.display_name = display_name

    if plan is not None and plan != tenant.plan:
        require_platform_admin(p)  # billing-affecting: operators only
        if plan not in PLANS:
            raise errors.InvalidRequest(f"unknown plan '{plan}'", plans=sorted(PLANS))
        u = usage(db, p, tenant_id)
        new = get_plan(plan)
        if u.resources.used > new.max_resources or u.units.used > new.max_units:
            raise errors.QuotaExceeded("current usage exceeds target plan limits",
                                       usage=u.model_dump())
        changes["plan"] = {"from": tenant.plan, "to": plan}
        tenant.plan = plan

    if status is not None and status != tenant.status:
        require_platform_admin(p)
        if status not in (TenantStatus.active, TenantStatus.suspended):
            raise errors.InvalidRequest("status may only be set to 'active' or 'suspended'; "
                                        "use DELETE to remove a tenant")
        changes["status"] = {"from": tenant.status.value, "to": status.value}
        tenant.status = status

    if changes:
        audit(db, p, "tenant.update", tenant.id, tenant.id, **changes)
    db.commit()
    return tenant


def delete_tenant(db: Session, p: Principal, tenant_id: str) -> Tenant:
    """Begin asynchronous teardown. Keys are revoked immediately; the reconciler
    deprovisions every resource and then marks the tenant deleted."""
    require_platform_admin(p)
    tenant = _get_tenant(db, p, tenant_id, lock=True)
    if tenant.status == TenantStatus.deleting:
        return tenant
    tenant.status = TenantStatus.deleting
    now = utcnow()
    for key in tenant.api_keys:
        if key.revoked_at is None:
            key.revoked_at = now
    for res in tenant.resources:
        _mark_deleting(res)
    audit(db, p, "tenant.delete", tenant.id, tenant.id)
    db.commit()
    return tenant


# ---- api keys ----------------------------------------------------------------

def _live_keys(db: Session, tenant_id: str):
    return select(ApiKey).where(ApiKey.tenant_id == tenant_id, ApiKey.revoked_at.is_(None))


def create_api_key(db: Session, p: Principal, tenant_id: str, name: str, role: Role):
    require_role(p, Role.admin)
    tenant = _writable_tenant(db, p, tenant_id)
    # No privilege escalation: you can only mint keys at or below your own role.
    if not p.is_platform_admin and ROLE_RANK[role] > ROLE_RANK[p.role]:
        raise errors.Forbidden("cannot create a key with a higher role than your own")
    count = db.scalar(select(func.count()).select_from(_live_keys(db, tenant_id).subquery()))
    limit = get_plan(tenant.plan).max_api_keys
    if count >= limit:
        raise errors.QuotaExceeded("api key quota exceeded", used=count, limit=limit)
    plaintext, prefix, digest = generate_api_key()
    key = ApiKey(tenant_id=tenant_id, name=name, role=role, prefix=prefix, secret_hash=digest)
    db.add(key)
    db.flush()
    audit(db, p, "api_key.create", tenant_id, key.id, role=role.value, name=name)
    db.commit()
    return key, plaintext


def list_api_keys(db: Session, p: Principal, tenant_id: str, limit: int = 50,
                  after: str | None = None, include_revoked: bool = False):
    require_role(p, Role.admin)
    _get_tenant(db, p, tenant_id)
    stmt = select(ApiKey).where(ApiKey.tenant_id == tenant_id)
    if not include_revoked:
        stmt = stmt.where(ApiKey.revoked_at.is_(None))
    return _page(db, stmt, ApiKey, limit, after)


def revoke_api_key(db: Session, p: Principal, tenant_id: str, key_id: str) -> ApiKey:
    require_role(p, Role.admin)
    _get_tenant(db, p, tenant_id, lock=True)
    key = db.scalars(select(ApiKey).where(ApiKey.id == key_id, ApiKey.tenant_id == tenant_id)).first()
    if key is None:
        raise errors.NotFound("api key not found")
    if key.revoked_at is not None:
        return key
    if not p.is_platform_admin and ROLE_RANK[key.role] > ROLE_RANK[p.role]:
        raise errors.Forbidden("cannot revoke a key with a higher role than your own")
    if key.role == Role.owner and not p.is_platform_admin:
        owners = db.scalar(select(func.count()).select_from(
            _live_keys(db, tenant_id).where(ApiKey.role == Role.owner).subquery()))
        if owners <= 1:
            raise errors.Conflict("cannot revoke the last owner key")
    key.revoked_at = utcnow()
    audit(db, p, "api_key.revoke", tenant_id, key.id)
    db.commit()
    return key


# ---- resources ---------------------------------------------------------------

def usage(db: Session, p: Principal, tenant_id: str):
    from .schemas import QuotaLine, UsageOut

    tenant = _get_tenant(db, p, tenant_id)
    plan = get_plan(tenant.plan)
    n, units = db.execute(
        select(func.count(Resource.id), func.coalesce(func.sum(Resource.size), 0))
        .where(Resource.tenant_id == tenant_id)
    ).one()
    keys = db.scalar(select(func.count()).select_from(_live_keys(db, tenant_id).subquery()))
    return UsageOut(
        tenant_id=tenant_id, plan=plan.name,
        resources=QuotaLine(used=n, limit=plan.max_resources),
        units=QuotaLine(used=units, limit=plan.max_units),
        api_keys=QuotaLine(used=keys, limit=plan.max_api_keys),
        allowed_kinds=sorted(plan.allowed_kinds),
    )


def _check_quota(db: Session, p: Principal, tenant: Tenant, kind: str, add_units: int,
                 add_resources: int) -> None:
    plan = get_plan(tenant.plan)
    if kind not in RESOURCE_KINDS:
        raise errors.InvalidRequest(f"unknown resource kind '{kind}'", kinds=sorted(RESOURCE_KINDS))
    if kind not in plan.allowed_kinds:
        raise errors.QuotaExceeded(f"kind '{kind}' not available on plan '{plan.name}'")
    u = usage(db, p, tenant.id)
    if u.resources.used + add_resources > plan.max_resources:
        raise errors.QuotaExceeded("resource count quota exceeded", **u.resources.model_dump())
    if u.units.used + add_units > plan.max_units:
        raise errors.QuotaExceeded("resource unit quota exceeded", **u.units.model_dump())


def _get_resource(db: Session, tenant_id: str, resource_id: str) -> Resource:
    res = db.scalars(select(Resource).where(Resource.id == resource_id,
                                            Resource.tenant_id == tenant_id)).first()
    if res is None:
        raise errors.NotFound("resource not found")
    return res


def _mark_deleting(res: Resource) -> None:
    if res.status != ResourceStatus.deleting:
        res.status = ResourceStatus.deleting
        res.status_message = None
        res.attempts = 0
        res.next_attempt_at = None


def create_resource(db: Session, p: Principal, tenant_id: str, *, name: str, kind: str,
                    size: int, spec: dict) -> Resource:
    require_role(p, Role.member)
    tenant = _writable_tenant(db, p, tenant_id)
    _check_quota(db, p, tenant, kind, add_units=size, add_resources=1)
    res = Resource(tenant_id=tenant_id, name=name, kind=kind, size=size, spec=spec)
    db.add(res)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise errors.Conflict(f"resource '{name}' already exists in this tenant")
    audit(db, p, "resource.create", tenant_id, res.id, name=name, kind=kind, size=size)
    db.commit()
    return res


def list_resources(db: Session, p: Principal, tenant_id: str, limit: int = 50,
                   after: str | None = None, kind: str | None = None):
    require_role(p, Role.viewer)
    _get_tenant(db, p, tenant_id)
    stmt = select(Resource).where(Resource.tenant_id == tenant_id)
    if kind:
        stmt = stmt.where(Resource.kind == kind)
    return _page(db, stmt, Resource, limit, after)


def get_resource(db: Session, p: Principal, tenant_id: str, resource_id: str) -> Resource:
    require_role(p, Role.viewer)
    _get_tenant(db, p, tenant_id)
    return _get_resource(db, tenant_id, resource_id)


def update_resource(db: Session, p: Principal, tenant_id: str, resource_id: str, *,
                    size: int | None, spec: dict | None, if_match: int | None = None) -> Resource:
    require_role(p, Role.member)
    tenant = _writable_tenant(db, p, tenant_id)
    res = _get_resource(db, tenant_id, resource_id)
    if if_match is not None and if_match != res.generation:
        raise errors.PreconditionFailed("resource generation mismatch",
                                        expected=if_match, actual=res.generation)
    if res.status == ResourceStatus.deleting:
        raise errors.Conflict("resource is being deleted")
    changed = {}
    if size is not None and size != res.size:
        if size > res.size:
            _check_quota(db, p, tenant, res.kind, add_units=size - res.size, add_resources=0)
        changed["size"] = {"from": res.size, "to": size}
        res.size = size
    if spec is not None and spec != res.spec:
        changed["spec"] = True
        res.spec = spec
    if changed:
        _bump(res)
        audit(db, p, "resource.update", tenant_id, res.id, **changed)
    db.commit()
    return res


def _bump(res: Resource) -> None:
    res.generation += 1
    res.attempts = 0
    res.next_attempt_at = None
    res.status_message = None
    res.status = ResourceStatus.pending if res.observed_generation == 0 else ResourceStatus.updating


def retry_resource(db: Session, p: Principal, tenant_id: str, resource_id: str) -> Resource:
    require_role(p, Role.member)
    _writable_tenant(db, p, tenant_id)
    res = _get_resource(db, tenant_id, resource_id)
    if res.status != ResourceStatus.failed:
        raise errors.Conflict("only failed resources can be retried")
    _bump(res)
    audit(db, p, "resource.retry", tenant_id, res.id)
    db.commit()
    return res


def delete_resource(db: Session, p: Principal, tenant_id: str, resource_id: str) -> Resource:
    require_role(p, Role.member)
    _writable_tenant(db, p, tenant_id)
    res = _get_resource(db, tenant_id, resource_id)
    if res.status != ResourceStatus.deleting:
        _mark_deleting(res)
        audit(db, p, "resource.delete", tenant_id, res.id)
    db.commit()
    return res


# ---- audit -------------------------------------------------------------------

def list_audit(db: Session, p: Principal, tenant_id: str, limit: int = 50,
               after: str | None = None, action: str | None = None):
    require_role(p, Role.admin)
    _get_tenant(db, p, tenant_id)
    stmt = select(AuditEvent).where(AuditEvent.tenant_id == tenant_id)
    if action:
        stmt = stmt.where(AuditEvent.action == action)
    return _page(db, stmt, AuditEvent, limit, after)
