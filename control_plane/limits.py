"""Fair use: management-API token buckets per tenant and region, and quotas at tenant,
workspace, project and entity scope, each shown with current use and headroom (LIM-01, LIM-02)."""
from __future__ import annotations

import threading

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import clock, errors
from .config import Settings
from .metering import allowance_row, issue_allowances, period_of, project_plan, tenant_plan
from .models import Operation, Project, Resource, Tenant, Workspace


class RateLimiter:
    """Defaults: burst 250 reads refilled at 25/s, burst 200 changes refilled at 10/s (LIM-01).
    Buckets are per tenant and region; a tenant's override raises its own limits only."""

    def __init__(self, settings: Settings):
        self.s = settings
        self._b: dict[tuple, tuple[float, float]] = {}
        self._lock = threading.Lock()

    def limits(self, tenant: Tenant | None, cls: str) -> tuple[int, float]:
        o = (tenant.policy.get("limit_overrides", {}) if tenant else {})
        if cls == "read":
            return int(o.get("read_burst", self.s.read_burst)), float(o.get("read_refill", self.s.read_refill))
        return int(o.get("change_burst", self.s.change_burst)), float(o.get("change_refill", self.s.change_refill))

    def take(self, tenant: Tenant, region: str, cls: str) -> None:
        burst, refill = self.limits(tenant, cls)
        now = clock.now().timestamp()
        key = (tenant.id, region, cls)
        with self._lock:
            tokens, last = self._b.get(key, (float(burst), now))
            tokens = min(float(burst), tokens + (now - last) * refill)
            if tokens < 1:
                wait = (1 - tokens) / refill
                self._b[key] = (tokens, now)
                raise errors.Throttled(
                    f"{cls} rate limit reached: burst {burst}, refill {refill:g}/s",
                    scope=f"tenant:{tenant.id}/region:{region}/{cls}", retry_after=round(wait, 3),
                    next_step=f"Retry after {wait:.2f}s with the same idempotency key, or request higher limits.",
                    limit={"burst": burst, "refill_per_s": refill})
            self._b[key] = (tokens - 1, now)


def count_live(db: Session, model, *conds) -> int:
    return int(db.scalar(select(func.count()).select_from(model).where(*conds)) or 0)


def override(t: Tenant, name: str, default: int) -> int:
    return int(t.policy.get("limit_overrides", {}).get(name, default))


def check(used: int, limit: int, *, name: str, scope: str, plan: str) -> None:
    if limit and used >= limit:
        nxt = ("Upgrade to pay-as-you-go for higher limits." if plan == "free"
               else "Request a higher limit from your tenant administrator.")
        raise errors.QuotaExceeded(f"{name} limit reached ({used}/{limit})", scope=scope, next_step=nxt,
                                   limit=limit, used=used, limit_name=name, upgrade_path="payg" if plan == "free" else None)


def tenant_limits(db: Session, t: Tenant, settings: Settings, rl: RateLimiter) -> list[dict]:
    plan = tenant_plan(t)
    in_flight = count_live(db, Operation, Operation.tenant_id == t.id,
                           Operation.state.in_(("accepted", "running", "awaiting_approval")))
    resuming = count_live(db, Resource, Resource.tenant_id == t.id, Resource.state == "resuming")
    rows = [
        _line("tenant", t.id, "projects", count_live(db, Project, Project.tenant_id == t.id, Project.deleted_at.is_(None)),
              override(t, "max_projects", plan.max_projects)),
        _line("tenant", t.id, "workspaces", count_live(db, Workspace, Workspace.tenant_id == t.id,
                                                      Workspace.is_default.is_(False)),  # every user has one
              override(t, "max_workspaces", plan.max_workspaces)),
        _line("tenant", t.id, "concurrent_operations", in_flight,
              override(t, "max_concurrent_operations", plan.max_concurrent_operations)),
        _line("tenant", t.id, "concurrent_resumes", resuming,
              override(t, "max_concurrent_resumes", plan.max_concurrent_resumes)),
    ]
    for cls in ("read", "change"):
        burst, refill = rl.limits(t, cls)
        rows.append({"scope": f"tenant:{t.id}/region:*", "name": f"{cls}_requests", "limit": burst,
                     "refill_per_s": refill, "used": None, "headroom": None})
    issue_allowances(db, t, settings)
    period = period_of(clock.now())
    for region in t.policy.get("allowed_regions") or [t.home_region]:
        al = allowance_row(db, t.id, region, period)
        cap = None if al.granted_cu_s >= 1e17 else round(al.granted_cu_s, 3)
        rows.append({"scope": f"tenant:{t.id}/region:{region}", "name": "compute_cu_s", "period": period,
                     "limit": cap, "used": round(al.consumed_cu_s, 3), "reserved": round(al.reserved_cu_s, 3),
                     "headroom": None if cap is None else round(cap - al.consumed_cu_s - al.reserved_cu_s, 3),
                     "hard_cap": plan.compute_cap_cu_s is not None})
    return rows


def project_limits(db: Session, proj: Project, registry) -> list[dict]:
    plan = project_plan(db, proj)
    t = db.get(Tenant, proj.tenant_id)
    live = [r for r in db.scalars(select(Resource).where(Resource.project_id == proj.id, Resource.deleted_at.is_(None)))]
    rows = []
    for svc in [r for r in live if r.kind == "service"]:
        entities = [r for r in live if r.parent_id == svc.id]
        rows.append(_line(f"service:{svc.service}", svc.id, "entities", len(entities),
                          override(t, "max_entities_per_service", plan.max_entities_per_service)))
        for name, value in registry.get(svc.service).manifest.limits.get(plan.name, {}).items():
            rows.append({"scope": f"project:{proj.id}/service:{svc.service}", "name": name, "limit": value or None,
                         "used": None, "headroom": None, "declared_by": svc.service})
    for d in [r for r in live if r.kind == "database"]:
        rows.append(_line("database", d.id, "branches", len([r for r in live if r.parent_id == d.id]),
                          override(t, "max_branches_per_database", plan.max_branches_per_database)))
    for b in [r for r in live if r.kind == "branch"]:
        rows.append(_line("branch", b.id, "endpoints", len([r for r in live if r.parent_id == b.id]),
                          override(t, "max_endpoints_per_branch", plan.max_endpoints_per_branch)))
    return rows


def _line(scope_type: str, scope_id: str, name: str, used: int, limit: int) -> dict:
    return {"scope": f"{scope_type}:{scope_id}", "name": name, "limit": limit, "used": used,
            "headroom": max(0, limit - used) if limit else None}
