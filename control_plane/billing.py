"""Self-serve and committed billing (FIN-04).

The control plane integrates with a billing system; it does not become one. Billing identity,
payment methods, tax and fraud screening, and invoice delivery belong to the provider behind
`BillingProvider`. The control plane owns what only it can know: usage, the plan in effect when
that usage occurred, and the moment a plan changed.

Plan changes split usage exactly: running compute is metered up to the change, the change is
recorded with that instant, and usage is rated at the plan in effect when it occurred. Replaying
raw usage after any number of changes gives the same ledger, with no gap and no duplicate.
"""
from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime
from pathlib import Path
from typing import Protocol

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import clock, errors
from .models import BillingAccount, Invoice, LedgerEntry, PlanChange, Resource, Tenant
from .plans import PLANS, Plan, get_plan
from .states import ACTIVE_COMPUTE

PAYMENT_METHOD_REQUIRED = {"payg"}  # committed plans are invoiced against a signed contract


class PaymentDeclined(errors.ControlPlaneError):
    status_code, code = 402, "payment_declined"


class BillingProvider(Protocol):
    name: str

    def create_customer(self, *, tenant_id: str, name: str, email: str | None) -> str: ...

    def attach_payment_method(self, customer_ref: str, token: str, address: dict) -> dict: ...

    def contract(self, contract_ref: str) -> dict | None: ...

    def create_contract(self, customer_ref: str, *, commit_amount: float, term_months: int,
                        discount: float) -> dict: ...

    def tax(self, address: dict, tax_id: str | None, subtotal: float) -> dict: ...

    def issue_invoice(self, customer_ref: str, *, period: str, lines: list[dict], subtotal: float, tax: float,
                      total: float, currency: str, idempotency_key: str) -> dict: ...


# ---- a local provider ----------------------------------------------------------------------------------

# Tax rates by country for the local provider. A real provider computes tax; these stand in so the
# integration is exercised end to end.
_VAT = {"GB": 0.20, "DE": 0.19, "FR": 0.20, "NL": 0.21, "IE": 0.23, "IN": 0.18, "CA": 0.05, "AU": 0.10, "JP": 0.10}
_EU = {"DE", "FR", "NL", "IE"}


class LocalBillingProvider:
    """A billing system that runs in-process, with the behaviour of a card processor's test mode:
    `tok_visa` and `tok_mastercard` attach, `tok_chargeDeclined` is declined, `tok_riskHighest` is
    blocked by fraud screening and `tok_riskElevated` attaches with a review flag. State persists to
    a file so contracts and invoices survive a restart."""

    name = "local"

    def __init__(self, data_dir: str | None = None):
        self._lock = threading.Lock()
        self._path = Path(data_dir) / "billing" / "local-provider.json" if data_dir else None
        self.state = {"customers": {}, "contracts": {}, "invoices": {}}
        if self._path and self._path.exists():
            self.state = json.loads(self._path.read_text())

    def _save(self) -> None:
        if self._path:
            self._path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            self._path.write_text(json.dumps(self.state))

    def create_customer(self, *, tenant_id: str, name: str, email: str | None) -> str:
        with self._lock:
            for ref, c in self.state["customers"].items():
                if c["tenant_id"] == tenant_id:
                    return ref
            ref = f"cus_{uuid.uuid4().hex[:14]}"
            self.state["customers"][ref] = {"tenant_id": tenant_id, "name": name, "email": email}
            self._save()
            return ref

    def attach_payment_method(self, customer_ref: str, token: str, address: dict) -> dict:
        cards = {"tok_visa": ("visa", "4242"), "tok_mastercard": ("mastercard", "4444"),
                 "tok_riskElevated": ("visa", "9235")}
        if token == "tok_chargeDeclined":
            raise PaymentDeclined("the card was declined", next_step="Use another card.")
        if token == "tok_riskHighest":
            raise PaymentDeclined("the payment method was blocked by fraud screening",
                                  next_step="Contact support to verify your account.", risk="highest")
        if token not in cards:
            raise errors.InvalidRequest("unknown payment method token",
                                        next_step="Tokenise the card with the billing provider's client first.")
        brand, last4 = cards[token]
        risk = "elevated" if token == "tok_riskElevated" else "normal"
        return {"ref": f"pm_{uuid.uuid4().hex[:14]}", "brand": brand, "last4": last4, "exp": "12/2030",
                "risk": risk}

    def create_contract(self, customer_ref: str, *, commit_amount: float, term_months: int,
                        discount: float) -> dict:
        with self._lock:
            ref = f"ctr_{uuid.uuid4().hex[:14]}"
            c = {"ref": ref, "customer": customer_ref, "commit_amount": commit_amount,
                 "term_months": term_months, "discount": discount, "signed": True}
            self.state["contracts"][ref] = c
            self._save()
            return c

    def contract(self, contract_ref: str) -> dict | None:
        return self.state["contracts"].get(contract_ref)

    def tax(self, address: dict, tax_id: str | None, subtotal: float) -> dict:
        country = (address.get("country") or "").upper()
        if country in _EU and tax_id:
            return {"rate": 0.0, "amount": 0.0, "note": "reverse charge: the customer accounts for VAT"}
        rate = _VAT.get(country, 0.0)
        return {"rate": rate, "amount": round(subtotal * rate, 2),
                "note": f"{country or 'unknown'} {'VAT/GST' if rate else 'no tax collected'}"}

    def issue_invoice(self, customer_ref: str, *, period: str, lines: list[dict], subtotal: float, tax: float,
                      total: float, currency: str, idempotency_key: str) -> dict:
        with self._lock:
            for ref, inv in self.state["invoices"].items():
                if inv["idempotency_key"] == idempotency_key:
                    return {"ref": ref, **inv}  # the same request: the same invoice
            ref = f"in_{uuid.uuid4().hex[:14]}"
            inv = {"customer": customer_ref, "period": period, "lines": lines, "subtotal": subtotal, "tax": tax,
                   "total": total, "currency": currency, "idempotency_key": idempotency_key, "status": "open"}
            self.state["invoices"][ref] = inv
            self._save()
            return {"ref": ref, **inv}


# ---- plans over time ----------------------------------------------------------------------------------

def effective(plan_name: str, paid_opt_in: bool) -> Plan:
    """A paid plan without explicit opt-in to paid use is held to the free plan (FIN-03)."""
    plan = get_plan(plan_name)
    return get_plan("free") if plan.paid and not paid_opt_in else plan


def plan_at(db: Session, t: Tenant, at: datetime) -> Plan:
    """The plan in effect when usage occurred. Usage at the very instant of a change was metered up
    to that change, so it belongs to the plan before it."""
    row = db.scalars(select(PlanChange).where(PlanChange.tenant_id == t.id, PlanChange.effective_at < at)
                     .order_by(PlanChange.effective_at.desc(), PlanChange.id.desc())).first()
    if row is None:
        first = db.scalars(select(PlanChange).where(PlanChange.tenant_id == t.id)
                           .order_by(PlanChange.effective_at, PlanChange.id)).first()
        if first is None:
            return effective(t.plan, t.paid_opt_in)  # never changed: the current plan
        row = first
    return effective(row.plan, row.paid_opt_in)


def cut_usage(db: Session, platform, tenant_id: str, at: datetime) -> int:
    """Meter every running compute resource of the tenant up to `at`."""
    n = 0
    for res in db.scalars(select(Resource).where(Resource.tenant_id == tenant_id, Resource.deleted_at.is_(None),
                                                 Resource.current_cu > 0)):
        if res.state in ACTIVE_COMPUTE:
            platform.meter(db, res, until=at)
            n += 1
    return n


def change_plan(db: Session, platform, t: Tenant, *, plan: str, paid_opt_in: bool, reason: str,
                contract_ref: str | None = None) -> PlanChange:
    from .metering import issue_allowances

    if plan not in PLANS:
        raise errors.InvalidRequest(f"unknown plan {plan}", next_step=f"One of {sorted(PLANS)}.")
    at = clock.now()
    cut_usage(db, platform, t.id, at)
    if not db.scalar(select(func.count()).select_from(PlanChange).where(PlanChange.tenant_id == t.id)):
        db.add(PlanChange(tenant_id=t.id, plan=t.plan, paid_opt_in=t.paid_opt_in, effective_at=t.created_at,
                          reason="plan at creation"))
    row = PlanChange(tenant_id=t.id, plan=plan, paid_opt_in=paid_opt_in, effective_at=at, reason=reason,
                     contract_ref=contract_ref)
    db.add(row)
    t.plan, t.paid_opt_in = plan, paid_opt_in
    db.flush()
    issue_allowances(db, t, platform.settings)
    return row


def history(db: Session, tenant_id: str) -> list[dict]:
    return [{"plan": r.plan, "paid_opt_in": r.paid_opt_in, "effective_at": r.effective_at.isoformat(),
             "reason": r.reason, "contract_ref": r.contract_ref}
            for r in db.scalars(select(PlanChange).where(PlanChange.tenant_id == tenant_id)
                                .order_by(PlanChange.effective_at, PlanChange.id))]


# ---- accounts and invoices ----------------------------------------------------------------------------

MAX_DECLINES_PER_DAY = 3


def account(db: Session, provider: BillingProvider, t: Tenant, email: str | None = None) -> BillingAccount:
    acct = db.get(BillingAccount, t.id)
    if acct is None:
        acct = BillingAccount(tenant_id=t.id, provider=provider.name,
                              customer_ref=provider.create_customer(tenant_id=t.id, name=t.name, email=email))
        db.add(acct)
        db.flush()
    return acct


def attach_card(db: Session, provider: BillingProvider, t: Tenant, *, token: str, address: dict,
                tax_id: str | None, email: str | None) -> BillingAccount:
    acct = account(db, provider, t, email)
    risk = dict(acct.risk or {})
    today = clock.now().date().isoformat()
    declines = risk.get("declines", {}).get(today, 0)
    if declines >= MAX_DECLINES_PER_DAY:
        raise PaymentDeclined("too many declined payment methods today", scope=t.id,
                              next_step="Try again tomorrow or contact support.", retry_after=86400)
    try:
        pm = provider.attach_payment_method(acct.customer_ref, token, address)
    except PaymentDeclined:
        risk["declines"] = {today: declines + 1}
        acct.risk = risk
        db.commit()  # the decline counts even though the request fails
        raise
    acct.payment_method = {k: pm[k] for k in ("ref", "brand", "last4", "exp")}
    acct.billing_address = address
    acct.tax_id = tax_id
    acct.risk = {**risk, "level": pm.get("risk", "normal"), "screened_at": clock.now().isoformat()}
    return acct


def invoice_lines(db: Session, tenant_id: str, period: str) -> list[dict]:
    rows = db.execute(select(LedgerEntry.service, LedgerEntry.unit, LedgerEntry.plan,
                             func.sum(LedgerEntry.quantity), func.sum(LedgerEntry.amount), func.count())
                      .where(LedgerEntry.tenant_id == tenant_id, LedgerEntry.period == period)
                      .group_by(LedgerEntry.service, LedgerEntry.unit, LedgerEntry.plan)).all()
    return [{"service": s, "unit": u, "plan": pl, "quantity": q, "amount": round(a, 6), "events": n}
            for s, u, pl, q, a, n in sorted(rows, key=lambda r: (r[0], r[1], r[2]))]


def issue(db: Session, provider: BillingProvider, t: Tenant, period: str, ledger) -> Invoice:
    """Close the period and send its invoice to the billing system, once."""
    inv = db.scalars(select(Invoice).where(Invoice.tenant_id == t.id, Invoice.period == period)).first()
    if inv is not None and inv.state != "draft":
        return inv
    ledger.finalize(db, t.id, period)
    lines = invoice_lines(db, t.id, period)
    subtotal = round(sum(line["amount"] for line in lines), 2)
    acct = account(db, provider, t)
    contract = acct.contract or {}
    if contract.get("commit_amount"):
        monthly = round(contract["commit_amount"] / max(1, contract.get("term_months", 12)), 2)
        if subtotal < monthly:
            lines.append({"service": "contract", "unit": "commitment", "plan": t.plan, "quantity": 1,
                          "amount": round(monthly - subtotal, 2), "events": 0,
                          "label": f"minimum commitment under {contract.get('ref')}"})
            subtotal = monthly
    tax = provider.tax(acct.billing_address or {}, acct.tax_id, subtotal)
    total = round(subtotal + tax["amount"], 2)
    out = provider.issue_invoice(acct.customer_ref, period=period, lines=lines, subtotal=subtotal,
                                 tax=tax["amount"], total=total, currency="USD",
                                 idempotency_key=f"invoice:{t.id}:{period}")
    if inv is None:
        inv = Invoice(tenant_id=t.id, period=period)
        db.add(inv)
    inv.provider_ref, inv.lines, inv.subtotal, inv.tax, inv.total = out["ref"], lines, subtotal, tax["amount"], total
    inv.state, inv.issued_at = "issued", clock.now()
    return inv


def invoice_view(inv: Invoice) -> dict:
    return {"id": inv.id, "period": inv.period, "state": inv.state, "lines": inv.lines, "subtotal": inv.subtotal,
            "tax": inv.tax, "total": inv.total, "currency": inv.currency, "provider_ref": inv.provider_ref,
            "issued_at": inv.issued_at.isoformat() if inv.issued_at else None}


def account_view(acct: BillingAccount | None) -> dict:
    if acct is None:
        return {"payment_method": None, "contract": None}
    return {"provider": acct.provider, "customer_ref": acct.customer_ref,
            "payment_method": acct.payment_method or None, "billing_address": acct.billing_address or None,
            "tax_id": acct.tax_id, "contract": acct.contract or None,
            "risk": {"level": (acct.risk or {}).get("level")}}
