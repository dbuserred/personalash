"""Usage ledger (FIN-01), admission for chargeable work (FIN-02), free-tier caps (FIN-03),
estimates (FIN-05) and budgets (FIN-06).

Raw usage is append-only and recorded once per event ID. The ledger is derived from it, so it
can be rebuilt by replay with identical results. A tenant's compute cap is divided among its
regions in advance; admission in a region reads and writes only that region's allowance.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import and_, delete, func, or_, select
from sqlalchemy.orm import Session

from . import clock, errors
from .config import Settings
from .models import (Allowance, BillingPeriod, Budget, LedgerEntry, Project, Resource, Tenant,
                     UsageEvent)
from .observability import raise_alert
from .plans import Plan, get_plan

UNLIMITED = 1e18
CURRENCY = "USD"


@dataclass(frozen=True)
class PriceVersion:
    version: str
    effective_from: datetime
    prices: dict[str, float]  # unit -> price per unit


PRICE_BOOK = (
    PriceVersion("2026-01", datetime(2026, 1, 1, tzinfo=timezone.utc), {
        "compute.cu_s": 0.10 / 3600, "analytics.cu_s": 0.12 / 3600,
        "storage.byte_hour": 0.125 / (1024 ** 3) / 730, "backup.byte_hour": 0.05 / (1024 ** 3) / 730,
        "data_api.requests": 0.000002, "auth.mau": 0.003, "storage.egress_bytes": 0.09 / (1024 ** 3),
        "ec.allocation": 0.50, "vector.queries": 0.000004,
    }),
)


def price_version(at: datetime) -> PriceVersion:
    eligible = [p for p in PRICE_BOOK if p.effective_from <= at] or [PRICE_BOOK[0]]
    return max(eligible, key=lambda p: p.effective_from)


def period_of(dt: datetime) -> str:
    return dt.strftime("%Y-%m")


def tenant_plan(t: Tenant) -> Plan:
    """A paid plan without explicit opt-in to paid use is held to free-plan caps (FIN-03)."""
    plan = get_plan(t.plan)
    if plan.paid and not t.paid_opt_in:
        return get_plan("free")
    return plan


def project_plan(db: Session, p: Project) -> Plan:
    t = db.get(Tenant, p.tenant_id)
    if p.plan:
        plan = get_plan(p.plan)
        return get_plan("free") if plan.paid and not t.paid_opt_in else plan
    return tenant_plan(t)


# ---- ledger ---------------------------------------------------------------------------------

class Ledger:
    def __init__(self, settings: Settings):
        self.skew = timedelta(seconds=settings.clock_skew_s)
        self.impaired = False  # HA-06: usage then waits in the outbox, never lost

    def record(self, db: Session, *, event_id: str, tenant_id: str, service: str, unit: str,
               quantity: float, region: str, isolation: str, occurred_at: datetime,
               workspace_id: str | None = None, project_id: str | None = None,
               resource_id: str | None = None, operation_id: str | None = None,
               environment_id: str | None = None) -> bool:
        """Record usage once. Returns False for a duplicate delivery (no second billing effect)."""
        if self.impaired:
            from .models import UsageOutbox

            if db.scalars(select(UsageOutbox.id).where(UsageOutbox.event_id == event_id)).first():
                return False
            db.add(UsageOutbox(event_id=event_id, payload={
                "tenant_id": tenant_id, "service": service, "unit": unit, "quantity": quantity, "region": region,
                "isolation": isolation, "occurred_at": occurred_at.isoformat(), "workspace_id": workspace_id,
                "project_id": project_id, "resource_id": resource_id, "operation_id": operation_id,
                "environment_id": environment_id}))
            return True
        if db.scalars(select(UsageEvent.id).where(UsageEvent.event_id == event_id)).first():
            return False
        if environment_id is None and resource_id:
            res = db.get(Resource, resource_id)
            environment_id = res.environment_id if res is not None else None
        raw = UsageEvent(event_id=event_id, tenant_id=tenant_id, workspace_id=workspace_id,
                         project_id=project_id, service=service, resource_id=resource_id,
                         operation_id=operation_id, environment_id=environment_id, unit=unit, quantity=quantity, region=region,
                         isolation=isolation, occurred_at=occurred_at, received_at=clock.now())
        db.add(raw)
        db.flush()
        db.add(self._rate(db, raw))
        if unit.endswith("cu_s"):
            self._consume(db, raw)
        return True

    def _rate(self, db: Session, raw: UsageEvent) -> LedgerEntry:
        from .billing import plan_at

        tenant = db.get(Tenant, raw.tenant_id)
        plan = plan_at(db, tenant, raw.occurred_at)  # FIN-04: the plan in effect when it occurred
        proj = db.get(Project, raw.project_id) if raw.project_id else None
        if proj is not None and proj.plan and proj.plan != plan.name:
            # A project on its own plan (free, inside a paid tenant) is rated as its limits are, by
            # project_plan; a paid project plan is still held to free while the tenant was.
            plan = get_plan("free") if not plan.paid else get_plan(proj.plan)
        pv = price_version(raw.occurred_at)
        unit_price = pv.prices.get(raw.unit, 0.0)
        usage_period = period_of(raw.occurred_at)
        billed_period, adjustment, label = usage_period, False, None
        closed = db.scalars(select(BillingPeriod).where(BillingPeriod.tenant_id == raw.tenant_id,
                                                        BillingPeriod.period == usage_period)).first()
        if closed and closed.finalized_at is not None and closed.finalized_at <= raw.received_at:
            # Late usage after the invoice is final: a labelled adjustment, never a silent change.
            billed_period = period_of(raw.received_at)
            adjustment, label = True, f"late usage from {usage_period}"
        skewed = abs(raw.received_at - raw.occurred_at) > self.skew and raw.occurred_at > raw.received_at
        return LedgerEntry(
            event_id=raw.event_id, tenant_id=raw.tenant_id, workspace_id=raw.workspace_id,
            project_id=raw.project_id, service=raw.service, resource_id=raw.resource_id,
            operation_id=raw.operation_id, environment_id=raw.environment_id, unit=raw.unit,
            quantity=raw.quantity, region=raw.region,
            isolation=raw.isolation, plan=plan.name, price_version=pv.version, unit_price=unit_price,
            amount=round(raw.quantity * unit_price * plan.price_multiplier, 10), period=billed_period,
            usage_period=usage_period, adjustment=adjustment, adjustment_label=label,
            skew_flagged=skewed, occurred_at=raw.occurred_at)

    def _consume(self, db: Session, raw: UsageEvent) -> None:
        al = allowance_row(db, raw.tenant_id, raw.region, period_of(raw.occurred_at))
        al.consumed_cu_s += raw.quantity
        if raw.resource_id:
            res = db.get(Resource, raw.resource_id)
            if res is not None and res.reserved_cu_s > 0:
                used = min(res.reserved_cu_s, raw.quantity)
                res.reserved_cu_s -= used
                al.reserved_cu_s = max(0.0, al.reserved_cu_s - used)

    def drain_outbox(self, db: Session) -> int:
        """Record usage held while metering was impaired: once each, in its own period."""
        from datetime import datetime as _dt

        from .models import UsageOutbox

        if self.impaired:
            return 0
        n = 0
        for row in db.scalars(select(UsageOutbox).order_by(UsageOutbox.id)):
            p = dict(row.payload)
            p["occurred_at"] = _dt.fromisoformat(p["occurred_at"])
            if self.record(db, event_id=row.event_id, **p):
                n += 1
            db.delete(row)
        return n

    def rebuild(self, db: Session, tenant_id: str) -> int:
        """Replay raw usage into a fresh ledger. Same input, same ledger."""
        db.execute(delete(LedgerEntry).where(LedgerEntry.tenant_id == tenant_id))
        n = 0
        for raw in db.scalars(select(UsageEvent).where(UsageEvent.tenant_id == tenant_id).order_by(UsageEvent.id)):
            db.add(self._rate(db, raw))
            n += 1
        db.flush()
        return n

    def finalize(self, db: Session, tenant_id: str, period: str) -> None:
        bp = db.scalars(select(BillingPeriod).where(BillingPeriod.tenant_id == tenant_id,
                                                    BillingPeriod.period == period)).first()
        if bp is None:
            bp = BillingPeriod(tenant_id=tenant_id, period=period)
            db.add(bp)
        bp.finalized_at = bp.finalized_at or clock.now()


def summary(db: Session, tenant_id: str, period: str | None = None, project_id: str | None = None,
            environment_id: str | None = None) -> dict:
    stmt = select(LedgerEntry.service, LedgerEntry.unit, func.sum(LedgerEntry.quantity),
                  func.sum(LedgerEntry.amount), func.count()).where(LedgerEntry.tenant_id == tenant_id)
    if period:
        stmt = stmt.where(LedgerEntry.period == period)
    if project_id:
        stmt = stmt.where(LedgerEntry.project_id == project_id)
    if environment_id:
        stmt = stmt.where(LedgerEntry.environment_id == environment_id)
    lines = [{"service": s, "unit": u, "quantity": q, "amount": round(a, 6), "events": n}
             for s, u, q, a, n in db.execute(stmt.group_by(LedgerEntry.service, LedgerEntry.unit))]
    adj = db.scalars(select(LedgerEntry).where(LedgerEntry.tenant_id == tenant_id,
                                               LedgerEntry.adjustment.is_(True))).all()
    if period:
        adj = [a for a in adj if a.period == period]
    return {"period": period, "currency": CURRENCY, "lines": lines,
            "total": round(sum(line["amount"] for line in lines), 6),
            "adjustments": [{"event_id": a.event_id, "label": a.adjustment_label, "amount": a.amount}
                            for a in adj]}


def operation_actual(db: Session, operation_id: str) -> dict:
    rows = db.execute(select(LedgerEntry.unit, func.sum(LedgerEntry.quantity), func.sum(LedgerEntry.amount))
                      .where(LedgerEntry.operation_id == operation_id).group_by(LedgerEntry.unit)).all()
    return {"units": {u: q for u, q, _ in rows}, "amount": round(sum(a for _, _, a in rows), 6),
            "currency": CURRENCY}


def estimate(units: dict[str, float], plan: Plan) -> dict:
    pv = price_version(clock.now())
    amount = sum(q * pv.prices.get(u, 0.0) for u, q in units.items()) * plan.price_multiplier
    return {"label": "estimate", "basis": "first hour at the requested size", "units": units,
            "amount": round(amount, 6), "currency": CURRENCY, "price_version": pv.version,
            "plan": plan.name}


# ---- allowances and admission -----------------------------------------------------------------------

def tenant_regions(t: Tenant, settings: Settings) -> list[str]:
    allowed = t.policy.get("allowed_regions") or [t.home_region]
    return [r for r in settings.regions if r in allowed] or [t.home_region]


class AllowanceBook:
    """A period's allowances and budgets for every tenant, loaded in two queries, so per-tenant
    loops at scale (rebalancing, cap alerts, the gateway's allowance slices) don't query per tenant."""

    def __init__(self, db: Session, period: str):
        self.period = period
        self.rows: dict[tuple[str, str], Allowance] = {}
        self.by_tenant: dict[str, list[Allowance]] = {}
        for a in db.scalars(select(Allowance).where(Allowance.period == period)):
            self.rows[(a.tenant_id, a.region)] = a
            self.by_tenant.setdefault(a.tenant_id, []).append(a)
        self.budgets: dict[str, list[Budget]] = {}
        for b in db.scalars(select(Budget)):
            self.budgets.setdefault(b.tenant_id, []).append(b)

    def row(self, db: Session, tenant_id: str, region: str) -> Allowance:
        a = self.rows.get((tenant_id, region))
        if a is None:
            a = allowance_row(db, tenant_id, region, self.period)
            self.rows[(tenant_id, region)] = a
            self.by_tenant.setdefault(tenant_id, []).append(a)
        return a


def _cap_cu_s(db: Session, t: Tenant, book: AllowanceBook | None = None) -> float:
    plan = tenant_plan(t)
    if plan.compute_cap_cu_s is not None:
        return plan.compute_cap_cu_s
    if book is not None:
        blocking = next((b for b in book.budgets.get(t.id, []) if b.project_id is None and b.block), None)
    else:
        blocking = db.scalars(select(Budget).where(Budget.tenant_id == t.id, Budget.project_id.is_(None),
                                                   Budget.block.is_(True))).first()
    if blocking:
        price = PRICE_BOOK[-1].prices["compute.cu_s"] * plan.price_multiplier
        return blocking.amount / price if price else UNLIMITED
    return UNLIMITED


def allowance_row(db: Session, tenant_id: str, region: str, period: str) -> Allowance:
    al = db.scalars(select(Allowance).where(Allowance.tenant_id == tenant_id, Allowance.region == region,
                                            Allowance.period == period)).first()
    if al is None:
        from sqlalchemy.exc import IntegrityError

        try:
            with db.begin_nested():  # a savepoint: losing the race below rolls back only this insert
                al = Allowance(tenant_id=tenant_id, region=region, period=period, granted_cu_s=0.0)
                db.add(al)
                db.flush()
        except IntegrityError:
            # Another request made the row at the same moment (a tenant's first connections of the
            # month, arriving together): use theirs.
            al = db.scalars(select(Allowance).where(Allowance.tenant_id == tenant_id, Allowance.region == region,
                                                    Allowance.period == period)).one()
    return al


def issue_allowances(db: Session, t: Tenant, settings: Settings, period: str | None = None,
                     book: AllowanceBook | None = None) -> list[Allowance]:
    """Divide the tenant's cap among its regions in advance (FIN-02). Grants always sum to the cap;
    no region's grant drops below what it has already consumed or reserved."""
    period = period or period_of(clock.now())
    if book is not None and book.period != period:
        book = None
    cap = _cap_cu_s(db, t, book)
    regions = tenant_regions(t, settings)
    if book is not None:
        rows = {r: book.row(db, t.id, r) for r in regions}
        stale = [a for a in book.by_tenant.get(t.id, []) if a.region not in rows]
    else:
        rows = {r: allowance_row(db, t.id, r, period) for r in regions}
        stale = [a for a in db.scalars(select(Allowance).where(Allowance.tenant_id == t.id,
                                                               Allowance.period == period))
                 if a.region not in rows]
    if cap >= UNLIMITED:
        for a in rows.values():
            a.granted_cu_s = UNLIMITED
        return list(rows.values())
    for a in stale:  # a region no longer allowed keeps only what it already used
        a.granted_cu_s = a.consumed_cu_s + a.reserved_cu_s
    budget = cap - sum(a.granted_cu_s for a in stale)
    current = sum(a.granted_cu_s for a in rows.values())
    if abs(current - budget) < 1e-6 and all(a.granted_cu_s < UNLIMITED for a in rows.values()):
        return list(rows.values())  # already issued; rebalance() moves it between regions
    home = t.home_region if t.home_region in rows else None
    share = {}
    for r in rows:
        if len(rows) == 1:
            share[r] = 1.0
        elif home:
            share[r] = 0.7 if r == home else 0.3 / (len(rows) - 1)
        else:
            share[r] = 1.0 / len(rows)
    floors = {r: a.consumed_cu_s + a.reserved_cu_s for r, a in rows.items()}
    if sum(floors.values()) >= budget:
        for r, a in rows.items():
            a.granted_cu_s = floors[r]
        return list(rows.values())
    spare = budget - sum(floors.values())
    want = {r: max(0.0, budget * share[r] - floors[r]) for r in rows}
    total_want = sum(want.values()) or 1.0
    for r, a in rows.items():
        a.granted_cu_s = floors[r] + spare * want[r] / total_want
    return list(rows.values())


def rebalance(db: Session, t: Tenant, settings: Settings, book: AllowanceBook | None = None) -> None:
    """Move unused allowance to the regions using it. Runs outside any request path."""
    rows = issue_allowances(db, t, settings, book=book)
    if len(rows) < 2 or rows[0].granted_cu_s >= UNLIMITED:
        return
    total = sum(r.granted_cu_s for r in rows)
    held = {r.region: r.consumed_cu_s + r.reserved_cu_s for r in rows}
    free = total - sum(held.values())
    demand = {r.region: max(held[r.region], 1.0) for r in rows}
    weight = sum(demand.values())
    for r in rows:
        r.granted_cu_s = held[r.region] + free * demand[r.region] / weight


class Admission:
    def __init__(self, settings: Settings):
        self.settings = settings

    def check(self, db: Session, *, tenant: Tenant, project: Project, region: str, need_cu_s: float,
              what: str, environment_id: str | None = None, resource: Resource | None = None) -> None:
        """Raise unless the chargeable work is covered. Allocates nothing on refusal (FIN-02)."""
        from .keys import require_key

        require_key(db, tenant.id)  # CMP-02: no compute starts while the tenant's key is refused
        from .strata.inactivity import refuse_if_paused

        refuse_if_paused(db, project)  # paused for inactivity: only a restore starts its compute again
        if tenant.state != "ready":
            raise errors.AdmissionDenied(f"tenant is {tenant.state}", scope=tenant.id,
                                         next_step="Resolve the tenant suspension; exports remain available.")
        if project.state in ("suspended",) and project.state_reason and project.state_reason.startswith("cap"):
            pass  # a cap-suspended project may resume only once allowance returns; checked below
        plan = project_plan(db, project)
        if what == "resume":
            # A new wake (resource None) is refused while the tenant is already waking its plan's
            # limit. A wake already accepted (its resource is "resuming") counts only the wakes ahead
            # of it in arrival order, not itself: counting itself, the last one in refused itself,
            # and a refused wake went back to the end of the line and could lose for minutes.
            ahead = [Resource.tenant_id == tenant.id, Resource.state == "resuming", Resource.deleted_at.is_(None)]
            if resource is not None and resource.state == "resuming":
                ahead += [Resource.id != resource.id,
                          or_(Resource.state_changed_at < resource.state_changed_at,
                              and_(Resource.state_changed_at == resource.state_changed_at, Resource.id < resource.id))]
            resuming = db.scalar(select(func.count()).select_from(Resource).where(*ahead))
            from .limits import override

            limit = override(tenant, "max_concurrent_resumes", plan.max_concurrent_resumes)
            if resuming >= limit:
                raise errors.ResumesBusy("too many concurrent resumes", scope=tenant.id,
                                         next_step="Retry shortly.", retry_after=5, limit=limit, used=resuming)
        period = period_of(clock.now())
        issue_allowances(db, tenant, self.settings, period)
        al = allowance_row(db, tenant.id, region, period)
        if al.consumed_cu_s + al.reserved_cu_s + need_cu_s > al.granted_cu_s:
            nxt = ("Opt in to paid use (POST /v1/tenants/{id}:upgrade) or wait for the next period."
                   if not plan.paid else "Raise or remove the blocking budget.")
            raise errors.AdmissionDenied(
                f"{what} refused: compute allowance exhausted for {period} in {region}",
                scope=f"tenant:{tenant.id}/region:{region}", next_step=nxt,
                granted_cu_s=round(al.granted_cu_s, 3), consumed_cu_s=round(al.consumed_cu_s, 3),
                reserved_cu_s=round(al.reserved_cu_s, 3), requested_cu_s=need_cu_s)
        self._check_budgets(db, tenant, project, plan, need_cu_s)
        from .environments import check_cap

        check_cap(db, environment_id, need_cu_s, what)

    def _check_budgets(self, db: Session, tenant: Tenant, project: Project, plan: Plan, need_cu_s: float):
        price = PRICE_BOOK[-1].prices["compute.cu_s"] * plan.price_multiplier
        if not price:
            return
        period = period_of(clock.now())
        for b in db.scalars(select(Budget).where(Budget.tenant_id == tenant.id, Budget.block.is_(True))):
            if b.project_id not in (None, project.id):
                continue
            spent = spend(db, tenant.id, period, b.project_id)
            if spent + need_cu_s * price > b.amount:
                raise errors.AdmissionDenied(
                    "budget set to block has been reached", scope=f"budget:{b.id}",
                    next_step="Raise the budget or turn off blocking.", budget=b.amount, spent=round(spent, 6))

    def reserve(self, db: Session, res: Resource, need_cu_s: float) -> None:
        al = allowance_row(db, res.tenant_id, res.region, period_of(clock.now()))
        al.reserved_cu_s += need_cu_s
        res.reserved_cu_s += need_cu_s

    def release(self, db: Session, res: Resource) -> None:
        if res.reserved_cu_s > 0:
            al = allowance_row(db, res.tenant_id, res.region, period_of(clock.now()))
            al.reserved_cu_s = max(0.0, al.reserved_cu_s - res.reserved_cu_s)
            res.reserved_cu_s = 0.0


def spend(db: Session, tenant_id: str, period: str, project_id: str | None = None) -> float:
    stmt = select(func.coalesce(func.sum(LedgerEntry.amount), 0.0)).where(
        LedgerEntry.tenant_id == tenant_id, LedgerEntry.period == period)
    if project_id:
        stmt = stmt.where(LedgerEntry.project_id == project_id)
    return float(db.scalar(stmt))


def cap_alerts(db: Session, t: Tenant, settings: Settings, book: AllowanceBook | None = None) -> None:
    """Fire an alert at 80% and 100% of a hard cap (CX-09), and at budget thresholds (FIN-06)."""
    period = period_of(clock.now())
    plan = tenant_plan(t)
    if book is not None and book.period != period:
        book = None
    if plan.compute_cap_cu_s:
        allowances = book.by_tenant.get(t.id, []) if book is not None else db.scalars(select(Allowance).where(
            Allowance.tenant_id == t.id, Allowance.period == period))
        used = sum(a.consumed_cu_s for a in allowances)
        for th in (0.8, 1.0):
            if used >= plan.compute_cap_cu_s * th:
                raise_alert(db, tenant_id=t.id, kind="cap", severity="warning" if th < 1 else "critical",
                            reason=f"compute usage at {int(th * 100)}% of the {plan.name} cap for {period}",
                            action_required="Opt in to paid use, or let projects suspend until next period.",
                            dedupe_key=f"cap:{t.id}:{period}:{th}")
    budgets = book.budgets.get(t.id, []) if book is not None else db.scalars(select(Budget).where(
        Budget.tenant_id == t.id))
    for b in budgets:
        spent = spend(db, t.id, period, b.project_id)
        for th in b.thresholds:
            if b.amount and spent >= b.amount * th:
                raise_alert(db, tenant_id=t.id, project_id=b.project_id, kind="budget",
                            severity="critical" if th >= 1 else "warning",
                            reason=f"spend {spent:.4f} {CURRENCY} reached {int(th * 100)}% of budget {b.amount}",
                            action_required="Review usage or raise the budget.",
                            dedupe_key=f"budget:{b.id}:{period}:{th}")
