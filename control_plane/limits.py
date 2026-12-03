"""Fair use: management-API token buckets per tenant and region, and quotas at tenant,
workspace, project and entity scope, each shown with current use and headroom (LIM-01, LIM-02)."""
from __future__ import annotations

import re
import threading

from sqlalchemy import event, func, select
from sqlalchemy.orm import Session

from . import clock, errors, shared
from .config import Settings
from .metering import allowance_row, issue_allowances, period_of, project_plan, tenant_plan
from .models import Operation, Project, Resource, Tenant, Workspace


class RateLimiter:
    """Defaults: burst 250 reads refilled at 25/s, burst 200 changes refilled at 10/s (LIM-01).
    Buckets are per tenant and region; a tenant's override raises its own limits only."""

    def __init__(self, settings: Settings):
        self.s = settings
        self._local = shared.Local()  # this replica's own buckets, on the control plane's clock

    def limits(self, tenant: Tenant | None, cls: str) -> tuple[int, float]:
        o = (tenant.policy.get("limit_overrides", {}) if tenant else {})
        if cls == "read":
            return int(o.get("read_burst", self.s.read_burst)), float(o.get("read_refill", self.s.read_refill))
        return int(o.get("change_burst", self.s.change_burst)), float(o.get("change_refill", self.s.change_refill))

    def take(self, tenant: Tenant, region: str, cls: str) -> None:
        burst, refill = self.limits(tenant, cls)
        ok, left = self._local.take(f"{tenant.id}|{region}|{cls}", burst, refill, now=clock.now().timestamp())
        if not ok:
            raise self._throttled(tenant, region, cls, burst, refill, left)

    @staticmethod
    def _throttled(tenant: Tenant, region: str, cls: str, burst: int, refill: float, left: float):
        wait = (1 - left) / refill
        return errors.Throttled(
            f"{cls} rate limit reached: burst {burst}, refill {refill:g}/s",
            scope=f"tenant:{tenant.id}/region:{region}/{cls}", retry_after=round(wait, 3),
            next_step=f"Retry after {wait:.2f}s with the same idempotency key, or request higher limits.",
            limit={"burst": burst, "refill_per_s": refill})


ANONYMOUS_PATHS = ("/v1/signup", "/v1/oauth/token", "/v1/auth/", "/strata/v1/signup", "/strata/v1/signin",
                   "/strata/v1/verify", "/strata/v1/password/reset")
# (POST /strata/v1/password/forgot has its own, quieter limit: over it, the same 202 and nothing sent.)
# A Strata project's end-user sign-up and token endpoints (TM-DATAPLANE-4): the project ID is in
# the path, so they can't be a prefix above. The data plane limits them itself (dataplane.
# _anon_limit, with the same burst and refill); the request middleware can use this too.
END_USER_AUTH = re.compile(r"^/p/[^/]+/auth/v1/(signup|token|verify|resend)$")


def is_anonymous_post(path: str) -> bool:
    """A POST that carries no credential yet, limited per client address."""
    return path.startswith(ANONYMOUS_PATHS) or bool(END_USER_AUTH.match(path))


class AnonymousLimiter:
    """Requests that carry no credential yet (sign-up, token exchange, sign-in, email verification)
    have no tenant to charge, so they are limited per client address (SR-13): in each API process,
    or across the region's replicas with CP_VALKEY_URL (control_plane/shared.py; addresses are
    hashed there). It slows guessing and sign-up floods; it isn't a substitute for an edge rate limit.
    `name` keeps one endpoint's buckets apart from another's."""

    def __init__(self, burst: int, refill: float, max_keys: int = 50_000, name: str = "anon"):
        self.burst, self.refill, self.max_keys = burst, refill, max_keys
        self._buckets = shared.Bucket(name, hashed=True)
        self._b = self._buckets.local.buckets

    def allow(self, key: str) -> bool:
        """Blocking when Valkey is configured (one round trip): from async code use `allow_async`.
        This process's own bucket is asked first, and an address that has already used it up here
        is refused without asking Valkey, so a flood of refused requests costs no round trips
        (TM-VALKEY-6). When it allows, the shared bucket decides."""
        b = self._buckets
        if shared.remote() is None:  # no Valkey, or it failed lately: this process's own bucket only
            return b.take(key, self.burst, self.refill, max_keys=self.max_keys)[0]
        if not b.local.take(key, self.burst, self.refill, max_keys=self.max_keys)[0]:
            return False
        done, got = shared.on_valkey(b.name, key, lambda v, k: v.take(k, self.burst, self.refill, None, self.max_keys),
                                     hashed=b.hashed)
        return bool(got[0]) if done else True  # Valkey didn't answer: the local take above decided

    async def allow_async(self, key: str) -> bool:
        """`allow` for async code: the Valkey round trip runs in a worker thread, never on the event
        loop, so a slow Valkey slows only the requests it limits (TM-VALKEY-6). Without Valkey it
        is `allow` itself (no thread)."""
        if shared.remote() is None:
            return self.allow(key)
        if self._buckets.local.level(key, self.burst, self.refill) < 1:
            return False  # already empty here: refused on the loop, no thread, no round trip
        from starlette.concurrency import run_in_threadpool

        return await run_in_threadpool(self.allow, key)


class SharedRateLimiter(RateLimiter):
    """The same buckets, shared by every replica of the region so a tenant can't multiply its limit
    by spreading requests across them (LIM-01). With CP_VALKEY_URL they are in Valkey (one atomic
    script per take, refilled from Valkey's clock; control_plane/shared.py). Without it, or while
    Valkey can't be reached, they are in the regional metadata store: taking a token is one
    conditional UPDATE, the refill and the decrement happen in the database, atomically, so
    concurrent requests on any replica can't both spend the last token. If the store can't be
    reached either, the replica falls back to its own bucket rather than failing the request."""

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
        key = f"{tenant.id}|{region}|{cls}"
        done, got = shared.on_valkey("lim01", key, lambda b, k: b.take(k, burst, refill))
        if done:
            if not got[0]:
                raise self._throttled(tenant, region, cls, burst, refill, got[1])
            return
        now = clock.now().timestamp()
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
        raise self._throttled(tenant, region, cls, burst, refill, left)

    def available(self, tenant: Tenant, region: str, cls: str) -> float:
        from .models import RateBucket

        burst, refill = self.limits(tenant, cls)
        done, got = shared.on_valkey("lim01", f"{tenant.id}|{region}|{cls}", lambda b, k: b.level(k, burst, refill))
        if done:
            return got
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


# ---- Free organizations per account -------------------------------------------------------------------

# One creator's Free-organization creations (and moves to a Free plan) take turns: on Postgres, a
# transaction-scoped advisory lock per creator key, held until the new tenant is committed, so two
# creations at once can't both count 3 and make 5. Keys are taken in sorted order (no deadlock).
FREE_ORG_LOCK = 7465
GONE_STATES = ("offboarding", "deleted")
# SQLite (development, tests): one at a time in this process, until the transaction that took it ends.
_local_free_org_lock = threading.Lock()


def free_plan_names() -> tuple[str, ...]:
    from .plans import PLANS

    return tuple(sorted(name for name, plan in PLANS.items() if not plan.paid))


def creator_email(email: str | None) -> str | None:
    """The address a tenant is attributed to: trimmed, lower case (as Strata stores its accounts')."""
    return (email or "").strip().lower() or None


def free_orgs_used(db: Session, *, account_id: str | None = None, email: str | None = None) -> int:
    """Free organizations a creator still holds: tenants on a plan that isn't paid, not offboarded,
    that this Strata account created (`account_id`), or else that were created with this address
    (`email`: POST /v1/signup and Git sign-up, which have no account). Who owns them now doesn't
    matter, so handing one to another account frees no slot."""
    if account_id:
        who = Tenant.created_by_account == account_id
    elif email:
        who = Tenant.created_by_email == email
    else:
        return 0
    return count_live(db, Tenant, who, Tenant.plan.in_(free_plan_names()), Tenant.state.notin_(GONE_STATES))


def _lock_creator(db: Session, account_id: str | None, email: str | None) -> None:
    keys = sorted(k for k in (account_id and f"account:{account_id}", email and f"email:{email}") if k)
    if db.get_bind().dialect.name == "postgresql":
        from sqlalchemy import text

        for k in keys:
            db.execute(text("SELECT pg_advisory_xact_lock(:ns, hashtext(:k))"), {"ns": FREE_ORG_LOCK, "k": k})
        return
    db.connection()  # begins the transaction whose end releases the lock
    root = db.get_transaction()
    if db.info.get("free_org_lock") is root:
        return
    if not _local_free_org_lock.acquire(timeout=30):
        raise errors.Unavailable("another organization is being created", retry_after=1,
                                 next_step="Try again in a moment.")
    db.info["free_org_lock"] = root


@event.listens_for(Session, "after_transaction_end")
def _release_local_free_org_lock(session, transaction) -> None:
    if session.info.get("free_org_lock") is transaction:
        del session.info["free_org_lock"]
        _local_free_org_lock.release()


def check_free_orgs(db: Session, settings: Settings, *, account_id: str | None = None,
                    email: str | None = None) -> None:
    """Before a new Free organization: refused (403, `limit_reached`) when its creator already
    holds CP_MAX_FREE_ORGS_PER_ACCOUNT (4) of them. A Strata account counts by the account, a
    sign-up without one by its address. Holds the creator's lock until the transaction ends, so the
    caller creates the tenant in this same transaction. Accounts already over the cap keep what
    they have; they only can't add to it."""
    cap = settings.max_free_orgs_per_account
    if not cap or not (account_id or email):
        return
    _lock_creator(db, account_id, email)
    used = free_orgs_used(db, account_id=account_id, email=None if account_id else email)
    if used >= cap:
        raise errors.LimitReached(
            f"this account already has {used} Free organizations (the limit is {cap})",
            scope=f"account:{account_id}" if account_id else "signup",
            next_step="Delete an unused Free organization, or upgrade one to a paid plan.",
            limit=cap, used=used, limit_name="free_organizations", upgrade_path="payg")


def check_free_org_downgrade(db: Session, settings: Settings, t: Tenant, plan: str) -> None:
    """A paid organization moved to a Free plan counts again, so the move is refused while the
    account that created it already holds the cap. Tenants a platform administrator onboarded
    (no creator) are never counted."""
    from .plans import PLANS

    if plan not in free_plan_names() or t.plan not in PLANS or not PLANS[t.plan].paid:
        return
    cap = settings.max_free_orgs_per_account
    if not cap or not (t.created_by_account or t.created_by_email):
        return
    _lock_creator(db, t.created_by_account, t.created_by_email)
    used = free_orgs_used(db, account_id=t.created_by_account, email=t.created_by_email)
    if used >= cap:
        raise errors.LimitReached(
            f"the account that created this organization already has {used} Free organizations "
            f"(the limit is {cap})", scope=f"tenant:{t.id}",
            next_step="It stays on its paid plan. The account can first delete an unused Free "
                      "organization, or upgrade one to a paid plan.",
            limit=cap, used=used, limit_name="free_organizations")
