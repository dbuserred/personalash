"""Fair use: management-API token buckets per tenant and region, and quotas at tenant,
workspace, project and entity scope, each shown with current use and headroom (LIM-01, LIM-02)."""
from __future__ import annotations

import re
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


ANONYMOUS_PATHS = ("/v1/signup", "/v1/oauth/token", "/v1/auth/", "/strata/v1/signup", "/strata/v1/signin",
                   "/strata/v1/verify")
# A Strata project's end-user sign-up and token endpoints (TM-DATAPLANE-4): the project ID is in
# the path, so they can't be a prefix above. The data plane limits them itself (dataplane.
# _anon_limit, with the same burst and refill); the request middleware can use this too.
END_USER_AUTH = re.compile(r"^/p/[^/]+/auth/v1/(signup|token|verify|resend)$")


def is_anonymous_post(path: str) -> bool:
    """A POST that carries no credential yet, limited per client address."""
    return path.startswith(ANONYMOUS_PATHS) or bool(END_USER_AUTH.match(path))


class AnonymousLimiter:
    """Requests that carry no credential yet (sign-up, token exchange, sign-in, email verification)
    have no tenant to charge, so they are limited per client address, in each API process (SR-13).
    It slows guessing and sign-up floods; it isn't a substitute for an edge rate limit."""

    def __init__(self, burst: int, refill: float, max_keys: int = 50_000):
        self.burst, self.refill, self.max_keys = burst, refill, max_keys
        self._b: dict[str, tuple[float, float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        import time

        now = time.monotonic()
        with self._lock:
            if len(self._b) >= self.max_keys:
                self._b = {k: v for k, v in self._b.items()
                           if v[0] + (now - v[1]) * self.refill < self.burst}
            tokens, at = self._b.get(key, (float(self.burst), now))
            tokens = min(float(self.burst), tokens + (now - at) * self.refill)
            if tokens < 1:
                self._b[key] = (tokens, now)
                return False
            self._b[key] = (tokens - 1, now)
            return True


class SharedRateLimiter(RateLimiter):
    """The same buckets, held in the regional metadata store so every replica draws on one bucket
    per tenant, region and class (LIM-01). Taking a token is one conditional UPDATE: the refill and
    the decrement happen in the database, atomically, so concurrent requests on any replica can't
    both spend the last token. If the store can't be reached, the replica falls back to its own
    bucket rather than failing the request."""

    def __init__(self, settings: Settings, sessions):
        super().__init__(settings)
        self.sessions = sessions

    @staticmethod
    def _refilled(burst: int, refill: float, now: float):
        from sqlalchemy import case, literal

        from .models import RateBucket

        elapsed = case((RateBucket.updated_at < now, literal(now) - RateBucket.updated_at), else_=literal(0.0))
        grown = RateBucket.tokens + elapsed * refill
        return case((grown > burst, literal(float(burst))), else_=grown)

    def take(self, tenant: Tenant, region: str, cls: str, db: Session | None = None) -> None:
        """`db`: the request's own session, so a request never holds a second pooled connection
        (under load that deadlocks the pool)."""
        import contextlib
        import logging

        from sqlalchemy import case, literal, update

        from .models import RateBucket

        burst, refill = self.limits(tenant, cls)
        now = clock.now().timestamp()
        key = f"{tenant.id}|{region}|{cls}"
        try:
            with (contextlib.nullcontext(db) if db is not None else self.sessions()) as db:
                if db.get(RateBucket, key) is None:
                    db.add(RateBucket(key=key, tokens=float(burst), updated_at=now))
                    try:
                        db.commit()
                    except Exception:  # noqa: BLE001 - another replica created it first
                        db.rollback()
                level = self._refilled(burst, refill, now)
                taken = db.execute(update(RateBucket).where(RateBucket.key == key, level >= 1).values(
                    tokens=level - 1,
                    updated_at=case((RateBucket.updated_at < now, literal(now)), else_=RateBucket.updated_at)))
                db.commit()
                if taken.rowcount == 1:
                    return
                left = float(db.scalar(select(self._refilled(burst, refill, now)).where(RateBucket.key == key)) or 0)
        except errors.ControlPlaneError:
            raise
        except Exception:  # noqa: BLE001 - never fail a request because the limiter's store is busy
            logging.getLogger(__name__).warning("shared rate limit store unavailable; using this replica's bucket",
                                                exc_info=True)
            return super().take(tenant, region, cls)
        wait = (1 - left) / refill
        raise errors.Throttled(
            f"{cls} rate limit reached: burst {burst}, refill {refill:g}/s",
            scope=f"tenant:{tenant.id}/region:{region}/{cls}", retry_after=round(wait, 3),
            next_step=f"Retry after {wait:.2f}s with the same idempotency key, or request higher limits.",
            limit={"burst": burst, "refill_per_s": refill})

    def available(self, tenant: Tenant, region: str, cls: str) -> float:
        from .models import RateBucket

        burst, refill = self.limits(tenant, cls)
        with self.sessions() as db:
            b = db.get(RateBucket, f"{tenant.id}|{region}|{cls}")
            if b is None:
                return float(burst)
            return min(float(burst), b.tokens + max(0.0, clock.now().timestamp() - b.updated_at) * refill)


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
        left = rl.available(t, settings.region, cls) if hasattr(rl, "available") else None
        rows.append({"scope": f"tenant:{t.id}/region:{settings.region}", "name": f"{cls}_requests", "limit": burst,
                     "refill_per_s": refill, "shared_across_replicas": hasattr(rl, "available"),
                     "used": None if left is None else round(burst - left, 3),
                     "headroom": None if left is None else round(left, 3)})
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
    from .models import StrataAuthProvider

    custom = count_live(db, StrataAuthProvider, StrataAuthProvider.project_id == proj.id,
                        StrataAuthProvider.provider.like("custom:%"))
    if custom or plan.max_custom_auth_providers:
        rows.append(_line("project", proj.id, "custom_auth_providers", custom,
                          override(t, "max_custom_auth_providers", plan.max_custom_auth_providers)))
    from .models import StrataOauthClient

    oauth_clients = count_live(db, StrataOauthClient, StrataOauthClient.project_id == proj.id)
    if oauth_clients or plan.max_oauth_clients:
        rows.append(_line("project", proj.id, "oauth_clients", oauth_clients,
                          override(t, "max_oauth_clients", plan.max_oauth_clients)))
    return rows


def _line(scope_type: str, scope_id: str, name: str, used: int, limit: int) -> dict:
    return {"scope": f"{scope_type}:{scope_id}", "name": name, "limit": limit, "used": used,
            "headroom": max(0, limit - used) if limit else None}
