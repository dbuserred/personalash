"""Email verification and restricted egress for unverified accounts (FIN-03).

A self-serve tenant signed up by email starts unverified. Until its owner follows the link sent
to their address, the tenant has restricted egress:
  * data the platform serves out (storage downloads, Data API responses) is capped at the plan's
    `unverified_egress_cap_bytes` per period instead of `egress_cap_bytes`;
  * nothing is sent to endpoints the tenant names (alert webhooks, telemetry export), so a fresh
    account can't use the platform to push data at third parties.
Exporting one's own data is never restricted: backup downloads stay available (FIN-03, TEN-05).
Git sign-in and contracted onboarding come with a verified email.
"""
from __future__ import annotations

import secrets
import smtplib
from datetime import timedelta
from email.message import EmailMessage

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import clock, errors
from .crypto import sha256
from .models import EmailVerification, LedgerEntry, Principal, Tenant

TTL_S = 48 * 3600
MAX_PER_DAY = 5


def send(db: Session, settings, principal: Principal, base_url: str = "") -> dict:
    """Create a verification token and mail it. Returns whether a message went out."""
    today = clock.now() - timedelta(days=1)
    recent = db.scalar(select(func.count()).select_from(EmailVerification).where(
        EmailVerification.principal_id == principal.id, EmailVerification.created_at >= today)) or 0
    if recent >= MAX_PER_DAY:
        raise errors.QuotaExceeded("too many verification emails today", retry_after=3600,
                                   next_step="Check your inbox, or try again later.")
    token = secrets.token_urlsafe(32)
    db.add(EmailVerification(token_hash=sha256(token), principal_id=principal.id, tenant_id=principal.tenant_id,
                             email=principal.email, expires_at=clock.now() + timedelta(seconds=TTL_S)))
    db.flush()
    if not settings.smtp_host:
        return {"sent": False, "reason": "email delivery is not configured (CP_SMTP_HOST)"}
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = settings.smtp_from, principal.email, "Verify your email"
    msg.set_content(f"Verify your email to lift the limits on new accounts:\n\n"
                    f"{base_url}/v1/auth/verify-email?token={token}\n\n"
                    f"Or: POST /v1/auth/verify-email {{\"token\": \"{token}\"}}\n\nThe link expires in 48 hours.")
    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as s:
        s.send_message(msg)
    return {"sent": True, "expires_in": TTL_S}


def verify(db: Session, token: str) -> Principal:
    v = db.get(EmailVerification, sha256(token))
    if v is None or v.used_at is not None or v.expires_at < clock.now():
        raise errors.Unauthorized("this verification link is invalid, used or expired",
                                  next_step="Request a new one: POST /v1/me/verification.")
    v.used_at = clock.now()
    p = db.get(Principal, v.principal_id)
    if p is None or p.email != v.email:
        raise errors.Unauthorized("this verification link no longer matches the account")
    if p.tenant_id:
        from .authz import tenant_role

        t = db.get(Tenant, p.tenant_id)
        if t is not None and tenant_role(db, p.id, t.id) == "owner":
            t.verified = True
    return p


def require_verified(t: Tenant, what: str) -> None:
    if not t.verified:
        raise errors.Forbidden(f"{what} needs a verified email: unverified accounts have restricted egress",
                               scope=t.id, next_step="Follow the link in your verification email "
                                                     "(resend: POST /v1/me/verification).")


def egress_used(db: Session, tenant_id: str, period: str) -> float:
    return float(db.scalar(select(func.coalesce(func.sum(LedgerEntry.quantity), 0.0)).where(
        LedgerEntry.tenant_id == tenant_id, LedgerEntry.period == period, LedgerEntry.unit.like("%egress_bytes"))))


def egress_cap(t: Tenant) -> int | None:
    from .metering import tenant_plan

    plan = tenant_plan(t)
    return plan.unverified_egress_cap_bytes if not t.verified and plan.unverified_egress_cap_bytes is not None \
        else plan.egress_cap_bytes
