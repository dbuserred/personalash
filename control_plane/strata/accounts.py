"""Strata accounts: sign up with an email and a password, confirm the address by a link, sign in,
and create organizations.

An organization is a control-plane tenant, created by the control plane's own sign-up flow
(TEN-04) with the account as its owner. The dashboard then manages projects through /v1 with
a short-lived token for that tenant (POST /strata/v1/orgs/{id}/token), like any other client.
"""
from __future__ import annotations

import logging
import re
import secrets
from datetime import timedelta
from email.message import EmailMessage
from typing import Annotated, Literal

from fastapi import APIRouter, Header, Request
from pydantic import BaseModel, Field
from sqlalchemy import case, func, literal, or_, select, update

from .. import clock, errors
from ..crypto import sha256
from ..models import (Credential, Principal, StrataAccount, StrataEmailToken, StrataMembership, StrataSession,
                      Tenant, Workspace)
from ..api.deps import DB
from ..api.tenancy import EmailStr
from .tokens import check_password, hash_password

router = APIRouter(prefix="/strata/v1", tags=["strata"])
log = logging.getLogger("control_plane.strata")

SESSION_TTL = timedelta(days=7)
LINK_TTL = timedelta(minutes=10)
LINKS_PER_HOUR = 5
LOCK_AFTER = 10                 # failed sign-ins in a row
LOCK_FOR = timedelta(minutes=15)
ORG_TOKEN_TTL_S = 3600
PLANS = {"free": "free", "pro": "payg"}  # Strata's plan names -> the control plane's


def _p(request: Request):
    return request.app.state.platform


def _link_base(request: Request, *, mailed: bool) -> str | None:
    """Where confirmation links point. A mailed link goes to whoever owns the address, so it is built
    only from CP_PUBLIC_URL, never from the request's Host header (which the requester chooses):
    None when that isn't set. A link shown only in the reply (CP_STRATA_SHOW_LINKS) goes back to the
    requester, so the request's own origin is fine there."""
    public = _p(request).settings.public_url.rstrip("/")
    if mailed:
        return public or None
    return public or str(request.base_url).rstrip("/")


# ---- sessions ------------------------------------------------------------------------------------

def _new_session(db, account: StrataAccount) -> str:
    token = "sts_" + secrets.token_urlsafe(32)
    db.add(StrataSession(token_hash=sha256(token), account_id=account.id, expires_at=clock.now() + SESSION_TTL))
    return token


def current_account(db, authorization: str | None) -> StrataAccount:
    token = (authorization or "")[7:].strip() if (authorization or "").lower().startswith("bearer ") else ""
    if not token.startswith("sts_"):
        raise errors.Unauthorized("sign in first", next_step="POST /strata/v1/signin.")
    s = db.get(StrataSession, sha256(token))
    if s is None or s.expires_at <= clock.now():
        raise errors.Unauthorized("your session has ended", next_step="Sign in again.")
    acc = db.get(StrataAccount, s.account_id)
    if acc is None or acc.verified_at is None:
        raise errors.Unauthorized("sign in first", next_step="POST /strata/v1/signin.")
    return acc


Auth = Annotated[str | None, Header()]


def _account_view(db, acc: StrataAccount) -> dict:
    rows = db.execute(select(StrataMembership, Tenant).join(Tenant, Tenant.id == StrataMembership.tenant_id)
                      .where(StrataMembership.account_id == acc.id, Tenant.state.notin_(("offboarding", "deleted")))
                      .order_by(StrataMembership.created_at)).all()
    return {"id": acc.id, "email": acc.email,
            "organizations": [_org_view(m, t) for m, t in rows]}


def _org_view(m: StrataMembership, t: Tenant) -> dict:
    plan = next((k for k, v in PLANS.items() if v == t.plan), t.plan)
    return {"id": t.id, "name": t.name, "slug": t.slug, "plan": plan, "region": t.home_region, "role": m.role,
            "state": t.state, "created_at": t.created_at.isoformat()}


# ---- sign-up and the confirmation link ----------------------------------------------------------------

class SignUpIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=200)


def _new_link(db, acc: StrataAccount, base: str) -> str:
    token = secrets.token_urlsafe(32)
    db.add(StrataEmailToken(token_hash=sha256(token), account_id=acc.id, purpose="signup",
                            expires_at=clock.now() + LINK_TTL))
    return f"{base}/dashboard/verify?token={token}"


def _send_link(db, request: Request, acc: StrataAccount) -> dict:
    """Mail a confirmation link. Without a mail relay, the reply carries the link only if
    CP_STRATA_SHOW_LINKS is on (demos). `issued` says whether a link was made.

    Nothing in what this returns may reach the reply except a shown link: whether a link was sent,
    refused (over the hourly quota) or failed says whether the address has an account."""
    p = _p(request)
    hour_ago = clock.now() - timedelta(hours=1)
    recent = db.scalar(select(func.count()).select_from(StrataEmailToken).where(
        StrataEmailToken.account_id == acc.id, StrataEmailToken.created_at >= hour_ago)) or 0
    if recent >= LINKS_PER_HOUR:
        # Same reply as any other sign-up (202), nothing sent: a 429 here would tell an unconfirmed
        # address from a confirmed one (which never gets links).
        log.info("confirmation link not sent: %d already sent to this account in the last hour", recent)
        return {"issued": False, "sent": False}
    if p.settings.smtp_host:
        base = _link_base(request, mailed=True)
        if base is None:
            log.error("confirmation email not sent: CP_SMTP_HOST is set but CP_PUBLIC_URL is not, and an emailed "
                      "link is never built from the request's Host header. Set CP_PUBLIC_URL to the dashboard's "
                      "public address (e.g. https://strata.example.com).")
            return {"issued": False, "sent": False}
        link = _new_link(db, acc, base)
        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = p.settings.smtp_from, acc.email, "Confirm your Strata account"
        msg.set_content(f"Confirm your email to finish signing up for Strata:\n\n{link}\n\n"
                        f"The link expires in 10 minutes. If you didn't sign up, ignore this email.")
        from ..mail import MailError, send

        try:
            send(p.settings, msg)
        except MailError:
            log.exception("confirmation email failed")
            return {"issued": True, "sent": False}
        return {"issued": True, "sent": True}
    if p.settings.strata_show_links:
        link = _new_link(db, acc, _link_base(request, mailed=False))
        return {"issued": True, "sent": False, "link": link, "expires_in_s": int(LINK_TTL.total_seconds()),
                "reason": "email delivery isn't configured on this server, so the link is shown here (demo mode)"}
    log.warning("confirmation link not sent: email delivery isn't configured on this server (CP_SMTP_HOST)")
    return {"issued": False, "sent": False}


def _shown(delivery: dict) -> dict:
    """What of a delivery the reply may carry: only a link shown in show-links mode (a mode that is
    for demos and private networks: its replies differ for addresses that already have accounts)."""
    return {k: v for k, v in delivery.items() if k != "issued"} if "link" in delivery else {}


def _live_link(db, acc: StrataAccount) -> bool:
    return db.scalar(select(func.count()).select_from(StrataEmailToken).where(
        StrataEmailToken.account_id == acc.id, StrataEmailToken.used_at.is_(None),
        StrataEmailToken.expires_at > clock.now())) > 0


@router.post("/signup", status_code=202)
def signup(body: SignUpIn, request: Request, db: DB):
    """Start a new account. The reply is the same whether or not the address already has one, so
    the form can't be used to find out who has an account.

    A repeat sign-up of an address that isn't confirmed yet never changes the password that a
    link already sent will confirm (whoever repeats it may not own the address): with the same
    password it sends another link; with another one nothing changes. Only once every link sent
    has expired or been used does a sign-up start over with its own password, so an abandoned
    sign-up by someone else doesn't decide the password of the address's owner."""
    email = body.email.lower()
    acc = db.scalars(select(StrataAccount).where(StrataAccount.email == email)).first()
    delivery: dict = {}
    if acc is None:
        acc = StrataAccount(email=email, password_hash=hash_password(body.password))
        db.add(acc)
        db.flush()
        delivery = _send_link(db, request, acc)
    elif acc.verified_at is None:
        if _live_link(db, acc):
            if check_password(body.password, acc.password_hash):
                delivery = _send_link(db, request, acc)
        else:
            new_hash = hash_password(body.password)
            delivery = _send_link(db, request, acc)
            if delivery.get("issued"):
                acc.password_hash = new_hash
    else:
        # Already confirmed: nothing is sent or changed; signing in is the way back. The time a
        # password hash takes is spent all the same, so timing doesn't tell this case apart.
        check_password(body.password, None)
    db.commit()
    out = {"status": "check_your_email",
           "message": "We sent you a link to finish signing up. It expires in 10 minutes."}
    if _shown(delivery):
        out["delivery"] = _shown(delivery)
    return out


def _claim_link(db, token: str) -> str | None:
    """Mark an unused, unexpired link used, in one statement: two requests with the same link can't
    both get past it. The link's account ID, or None."""
    now = clock.now()
    h = sha256(token)
    res = db.execute(update(StrataEmailToken)
                     .where(StrataEmailToken.token_hash == h, StrataEmailToken.used_at.is_(None),
                            StrataEmailToken.expires_at > now)
                     .values(used_at=now).execution_options(synchronize_session=False))
    if res.rowcount != 1:
        return None
    return db.scalar(select(StrataEmailToken.account_id).where(StrataEmailToken.token_hash == h))


class VerifyIn(BaseModel):
    token: str = Field(min_length=10, max_length=200)


@router.post("/verify")
def verify(body: VerifyIn, request: Request, db: DB):
    """Follow the emailed link: the address is confirmed and the account is signed in."""
    account_id = _claim_link(db, body.token)
    acc = db.get(StrataAccount, account_id) if account_id else None
    if acc is None:
        db.rollback()
        raise errors.InvalidRequest("this link is invalid or has expired",
                                    next_step="Sign up again with the same email to get a new link.")
    acc.verified_at = acc.verified_at or clock.now()
    token = _new_session(db, acc)
    db.commit()
    return {"session": token, "account": _account_view(db, acc)}


class SignInIn(BaseModel):
    email: EmailStr
    password: str = Field(max_length=200)


def _record_failure(db, account_id: str) -> tuple[int, object] | None:
    """Count one failed sign-in in a single UPDATE (`failed_signins = failed_signins + 1`), setting
    the lock in the same statement when the count reaches LOCK_AFTER: concurrent failures can't
    overwrite each other's counts (the database serializes updates of a row). Failures while the
    account is locked aren't counted. Returns (failed_signins, locked_until) after the update."""
    now = clock.now()
    n = StrataAccount.failed_signins + 1
    res = db.execute(update(StrataAccount)
                     .where(StrataAccount.id == account_id,
                            or_(StrataAccount.locked_until.is_(None), StrataAccount.locked_until <= now))
                     .values(failed_signins=case((n >= LOCK_AFTER, 0), else_=n),
                             locked_until=case((n >= LOCK_AFTER, literal(now + LOCK_FOR, StrataAccount.locked_until.type)),
                                                else_=None))
                     .returning(StrataAccount.failed_signins, StrataAccount.locked_until)
                     .execution_options(synchronize_session=False))
    row = res.first()
    db.commit()
    return tuple(row) if row else None


def _wrong() -> errors.Unauthorized:
    # One reply for an unknown address, a wrong password and a locked account: no reply says
    # whether an address has an account.
    return errors.Unauthorized("wrong email or password",
                               next_step="Check both, or sign up. After ten wrong passwords in a row, "
                                         "signing in to that account pauses for 15 minutes.")


@router.post("/signin")
def signin(body: SignInIn, request: Request, db: DB):
    acc = db.scalars(select(StrataAccount).where(StrataAccount.email == body.email.lower())).first()
    # The hash is checked in every case (unknown address, locked or not), so timing says nothing.
    ok = check_password(body.password, acc.password_hash if acc else None)
    if acc is None or (acc.locked_until and acc.locked_until > clock.now()):
        raise _wrong()
    if not ok:
        _record_failure(db, acc.id)
        raise _wrong()
    if acc.verified_at is None:
        delivery = _send_link(db, request, acc)
        db.commit()
        raise errors.Forbidden("confirm your email first: we sent a new link", next_step="Open the link we emailed you.",
                               **({"delivery": _shown(delivery)} if _shown(delivery) else {}))
    # Clear the count unless parallel failures locked the account while this password was checked.
    now = clock.now()
    res = db.execute(update(StrataAccount)
                     .where(StrataAccount.id == acc.id,
                            or_(StrataAccount.locked_until.is_(None), StrataAccount.locked_until <= now))
                     .values(failed_signins=0, locked_until=None).execution_options(synchronize_session=False))
    if res.rowcount != 1:
        db.rollback()
        raise _wrong()
    token = _new_session(db, acc)
    db.commit()
    return {"session": token, "account": _account_view(db, acc)}


@router.post("/signout", status_code=204)
def signout(db: DB, authorization: Auth = None):
    """End the session, and with it the account's dashboard org tokens (the one-hour `strata`
    control-plane credentials of its memberships): those are owner credentials and must not
    outlive a sign-out. Other signed-in devices get new ones on their next request."""
    token = (authorization or "")[7:].strip()
    s = db.get(StrataSession, sha256(token)) if token else None
    if s is not None:
        principals = select(StrataMembership.principal_id).where(StrataMembership.account_id == s.account_id)
        db.execute(update(Credential)
                   .where(Credential.principal_id.in_(principals), Credential.name == "strata",
                          Credential.revoked_at.is_(None))
                   .values(revoked_at=clock.now()).execution_options(synchronize_session=False))
        db.delete(s)
        db.commit()


@router.get("/me")
def me(db: DB, authorization: Auth = None):
    return _account_view(db, current_account(db, authorization))


# ---- organizations ----------------------------------------------------------------------------------

class OrgIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    plan: Literal["free", "pro"] = "free"
    region: str | None = None
    # Optional questions, kept with the membership; nothing depends on them.
    audience: str | None = Field(default=None, max_length=40)
    building: str | None = Field(default=None, max_length=60)
    coding: str | None = Field(default=None, max_length=40)


def _slug(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:40].strip("-") or "org"
    return f"{base}-{secrets.token_hex(3)}"


@router.post("/orgs", status_code=201)
def create_org(body: OrgIn, request: Request, db: DB, authorization: Auth = None):
    """A new organization: a control-plane tenant on the chosen plan, owned by this account."""
    from ..api.tenancy import _new_tenant
    from ..authz import Ctx

    acc = current_account(db, authorization)
    p = _p(request)
    region = body.region or p.settings.region
    ctx = Ctx(principal_id=None, kind="system", tenant_id=None, client="strata", request_id=request.state.request_id)
    resp = _new_tenant(db, request, ctx, slug=_slug(body.name), name=body.name.strip(), region=region,
                       plan=PLANS[body.plan], admin_email=acc.email, admin_name=acc.email.split("@")[0],
                       billing_ref=None, auth_source="email", key=None)
    import json

    out = json.loads(resp.body)
    t = db.get(Tenant, out["tenant"]["id"])
    user = db.get(Principal, out["user"]["id"])
    # The address was confirmed by the account's link (FIN-03), and a paid plan is chosen knowingly.
    t.verified, user.verified = True, True
    t.paid_opt_in = body.plan == "pro"
    # Onboarding returns an owner token in its reply; Strata issues short-lived ones instead.
    for c in db.scalars(select(Credential).where(Credential.principal_id == user.id)):
        c.revoked_at = clock.now()
    m = StrataMembership(account_id=acc.id, tenant_id=t.id, principal_id=user.id, role="owner",
                         profile={k: v for k, v in {"audience": body.audience, "building": body.building,
                                                    "coding": body.coding}.items() if v})
    db.add(m)
    db.commit()
    return {**_org_view(m, t), "operation": out.get("operation")}


def _membership(db, acc: StrataAccount, tenant_id: str) -> StrataMembership:
    m = db.scalars(select(StrataMembership).where(StrataMembership.account_id == acc.id,
                                                  StrataMembership.tenant_id == tenant_id)).first()
    if m is None:
        raise errors.NotFound("organization not found")
    return m


@router.post("/orgs/{tenant_id}/token")
def org_token(tenant_id: str, db: DB, authorization: Auth = None):
    """A control-plane API token for this organization, valid for an hour: the dashboard's
    credential for /v1 (projects, usage, operations)."""
    from ..api.tenancy import _token_for

    acc = current_account(db, authorization)
    m = _membership(db, acc, tenant_id)
    user = db.get(Principal, m.principal_id)
    t = db.get(Tenant, tenant_id)
    if user is None or t is None or t.state in ("offboarding", "deleted"):
        raise errors.NotFound("organization not found")
    # Expired dashboard tokens are tidied as new ones are issued.
    for c in db.scalars(select(Credential).where(Credential.principal_id == user.id, Credential.name == "strata",
                                                 Credential.expires_at <= clock.now())):
        db.delete(c)
    token = _token_for(db, user, "strata", ttl_s=ORG_TOKEN_TTL_S)
    ws = db.scalars(select(Workspace).where(Workspace.tenant_id == t.id, Workspace.is_default.is_(True))).first()
    db.commit()
    return {"token": token, "expires_in_s": ORG_TOKEN_TTL_S, "tenant_id": t.id, "workspace_id": ws.id if ws else None,
            "organization": _org_view(m, t)}
