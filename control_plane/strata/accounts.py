"""Strata accounts: sign up with an email and a password, confirm the address by a link, sign in
(with a second step when two-factor authentication is on), and create organizations.

An organization is a control-plane tenant, created by the control plane's own sign-up flow
(TEN-04) with the account as its owner. The dashboard then manages projects through /v1 with
a short-lived token for that tenant (POST /strata/v1/orgs/{id}/token), like any other client.

Confirmation links. The emailed link proves the reader owns the mailbox; the confirmation page
also asks for the password the sign-up was made with, which proves it is the same person. So a
stranger who signs up with someone else's address first can't have that person confirm the
stranger's password by clicking the link (the pending sign-up race, now closed).

Two-factor sign-in (strata/mfa.py). An account can add an authenticator app (TOTP). Signing in
then takes two steps: the password gives a five-minute, single-use challenge, and a code from
the app (or one of ten single-use recovery codes) turns it into a session. Wrong codes count in
the same lockout as wrong passwords, and a correct password alone never resets that count.
Turning it off, regenerating recovery codes, and changing the email or the password need a
current code again. An organization's owner can require it of every member: a member without it
can sign in, but gets no token for that organization (so no projects, keys or agent tokens)
until they turn it on.
"""
from __future__ import annotations

import logging
import re
import secrets
from datetime import timedelta
from email.message import EmailMessage
from typing import Annotated, Literal

from fastapi import APIRouter, BackgroundTasks, Header, Request
from pydantic import BaseModel, Field
from sqlalchemy import case, delete, func, literal, or_, select, update

from .. import clock, errors
from ..crypto import sha256
from ..models import (Credential, Principal, StrataAccount, StrataEmailToken, StrataMembership, StrataMfaChallenge,
                      StrataMfaFactor, StrataOrgSettings, StrataRecoveryCode, StrataSession, Tenant, Workspace)
from ..api.deps import DB
from ..api.tenancy import EmailStr
from . import mfa
from .tokens import check_password, hash_password, needs_rehash

router = APIRouter(prefix="/strata/v1", tags=["strata"])
log = logging.getLogger("control_plane.strata")

SESSION_TTL = timedelta(days=7)
LINK_TTL = timedelta(minutes=10)
LINKS_PER_HOUR = 5
LOCK_AFTER = 10                 # failed sign-ins (wrong passwords or codes) in a row
LOCK_FOR = timedelta(minutes=15)
ORG_TOKEN_TTL_S = 3600
MFA_CHALLENGE_TTL = timedelta(minutes=5)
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


# ---- console social sign-in: bound to the browser that started it -------------------------------

def _https(request: Request) -> bool:
    """Whether the browser reaches us over https. Decided from the public URL (CP_PUBLIC_URL), as the
    OAuth server's and SAML's cookies are: behind the ALB / CloudFront the pod itself is reached over
    plain http, so request.url.scheme would say "http" for an https site. Without a public URL
    (local development, tests) the request's own scheme decides."""
    public = _p(request).settings.public_url.strip()
    if public:
        return public.lower().startswith("https://")
    return request.url.scheme == "https"


def _binding_cookie(request: Request, kind: str) -> str:
    # __Host-: only this host sets it, over https, for the whole site (no cookie tossing from a
    # sibling subdomain). Plain http (local development, tests) can't carry the prefix.
    return ("__Host-" if _https(request) else "") + f"strata-signin-{kind}"


def _binding_value(request: Request, kind: str, state: str) -> str:
    import hmac

    key = _p(request).vault.derive("strata-signin-binding")
    return hmac.new(key.encode(), f"{kind}:{state}".encode(), "sha256").hexdigest()


def bind_signin(request: Request, response, kind: str, state: str, max_age: int) -> None:
    """Tie a console sign-in through Google or GitHub to this browser (TM-IDENTITY-2): an HttpOnly
    cookie holding an HMAC of its state under a platform key. A state and code someone got for
    their own account, opened in another browser (login CSRF), find no cookie for that state and
    sign no one in."""
    response.set_cookie(_binding_cookie(request, kind), _binding_value(request, kind, state), max_age=max_age,
                        httponly=True, secure=_https(request), samesite="lax", path="/")


def check_signin_binding(request: Request, response, kind: str, state: str) -> None:
    got = request.cookies.get(_binding_cookie(request, kind)) or ""
    if not got or not secrets.compare_digest(got, _binding_value(request, kind, state)):
        raise errors.Unauthorized("this sign-in was started in another browser",
                                  next_step="Start signing in again from this browser.")
    response.delete_cookie(_binding_cookie(request, kind), path="/", secure=_https(request),
                           httponly=True, samesite="lax")


# ---- sessions ------------------------------------------------------------------------------------

def _new_session(db, account: StrataAccount) -> str:
    token = "sts_" + secrets.token_urlsafe(32)
    db.add(StrataSession(token_hash=sha256(token), account_id=account.id, expires_at=clock.now() + SESSION_TTL))
    return token


def _bearer(authorization: str | None) -> str:
    return (authorization or "")[7:].strip() if (authorization or "").lower().startswith("bearer ") else ""


def _revoke_org_tokens(db, account_id: str, tenant_id: str | None = None) -> None:
    """Revoke the dashboard's one-hour org tokens (`strata` credentials) of the account's
    memberships (of one organization's, with `tenant_id`)."""
    principals = select(StrataMembership.principal_id).where(StrataMembership.account_id == account_id)
    if tenant_id:
        principals = principals.where(StrataMembership.tenant_id == tenant_id)
    db.execute(update(Credential)
               .where(Credential.principal_id.in_(principals), Credential.name == "strata",
                      Credential.revoked_at.is_(None))
               .values(revoked_at=clock.now()).execution_options(synchronize_session=False))


def _revoke_member_credentials(db, account_id: str) -> None:
    """Revoke every control-plane credential of the account's member principals (the person in
    each organization): org tokens and any other token the person holds, such as one made with
    POST /v1/me/tokens. Agents' credentials (their own principals, through a delegation) and
    service identities aren't the person's and stay."""
    principals = select(StrataMembership.principal_id).join(
        Principal, Principal.id == StrataMembership.principal_id).where(
        StrataMembership.account_id == account_id, Principal.kind == "user")
    db.execute(update(Credential)
               .where(Credential.principal_id.in_(principals), Credential.revoked_at.is_(None))
               .values(revoked_at=clock.now()).execution_options(synchronize_session=False))


def _end_other_sessions(db, account_id: str, keep: str | None) -> None:
    """End every session of the account but `keep` (a session token), and every token of the
    person in the account's organizations (the org tokens sessions hand out, and any token made
    from one): after two-factor sign-in is turned on, or the password or email changes, a session
    that predates it (perhaps a stolen one) doesn't carry on, nor does anything it minted."""
    q = delete(StrataSession).where(StrataSession.account_id == account_id)
    if keep:
        q = q.where(StrataSession.token_hash != sha256(keep))
    db.execute(q.execution_options(synchronize_session=False))
    _revoke_member_credentials(db, account_id)


def current_account(db, authorization: str | None) -> StrataAccount:
    token = _bearer(authorization)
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
                      .join(Principal, Principal.id == StrataMembership.principal_id)
                      .where(StrataMembership.account_id == acc.id, Tenant.state.notin_(("offboarding", "deleted")),
                             Principal.status == "active")
                      .order_by(StrataMembership.created_at)).all()
    on = mfa_enabled(db, acc.id)
    return {"id": acc.id, "email": acc.email, "mfa": {"enabled": on}, "has_password": has_password(acc),
            "signin_provider": signin_provider(acc),
            "organizations": [_org_view(m, t, db=db, mfa_on=on) for m, t in rows]}


def _org_view(m: StrataMembership, t: Tenant, *, db=None, mfa_on: bool | None = None) -> dict:
    plan = next((k for k, v in PLANS.items() if v == t.plan), t.plan)
    out = {"id": t.id, "name": t.name, "slug": t.slug, "plan": plan, "region": t.home_region, "role": m.role,
           "state": t.state, "created_at": t.created_at.isoformat()}
    if db is not None:
        req = org_requires_mfa(db, t.id)
        on = mfa_enabled(db, m.account_id) if mfa_on is None else mfa_on
        out.update(require_mfa=req, mfa_blocked=req and not on)
    return out


# ---- two-factor state ---------------------------------------------------------------------------------

def _factor(db, account_id: str, *, confirmed: bool = True) -> StrataMfaFactor | None:
    f = db.get(StrataMfaFactor, account_id)
    if f is None or (confirmed and f.confirmed_at is None):
        return None
    return f


def totp_enabled(db, account_id: str) -> bool:
    """An authenticator app (TOTP) is on: what recovery codes and turning TOTP off are about."""
    return _factor(db, account_id) is not None


def mfa_enabled(db, account_id: str) -> bool:
    """Two-factor sign-in is on: an authenticator app, or a passkey (strata/account_passkeys.py;
    always with user verification). Password and GitHub sign-ins then take a second step, sensitive
    changes need a second factor, and "Require MFA" organizations let the account in."""
    from .account_passkeys import has_passkey

    return totp_enabled(db, account_id) or has_passkey(db, account_id)


def org_requires_mfa(db, tenant_id: str) -> bool:
    st = db.get(StrataOrgSettings, tenant_id)
    return bool(st and st.require_mfa)


def require_member_mfa(db, tenant_id: str, principal_id: str | None) -> None:
    """Refuse a credential (an org token, an agent token, an MCP call) for a person who hasn't
    turned on two-factor sign-in, in an organization that requires it. A principal that isn't a
    Strata member (a /v1 identity) counts as one without it."""
    if not org_requires_mfa(db, tenant_id):
        return
    m = db.scalars(select(StrataMembership).where(StrataMembership.tenant_id == tenant_id,
                                                  StrataMembership.principal_id == principal_id)).first() \
        if principal_id else None
    if m is None or not mfa_enabled(db, m.account_id):
        raise errors.Forbidden("this organization requires two-factor authentication",
                               next_step="Turn it on in Settings, Security, then try again.",
                               mfa_enrollment_required=True)


def member_ctx(request: Request | None, m: StrataMembership):
    """A dashboard session acting as its member: the same identity an org token of the member's
    principal authenticates as on /v1 (authz.authenticate), so the routes that take the session
    itself (the Team page, the organization's settings) are decided as /v1 decides."""
    from ..api.deps import _where
    from ..authz import Ctx

    state = getattr(request, "state", None)
    where = _where(request) if request is not None and state is not None else {}
    return Ctx(principal_id=m.principal_id, kind="user", tenant_id=m.tenant_id, person_id=m.principal_id,
               client="console", request_id=getattr(state, "request_id", None) or secrets.token_hex(8),
               network=getattr(state, "network", None) or "public", **where)


def iam_check_member(db, request: Request | None, authorization: str | None, m: StrataMembership, check: str) -> None:
    """IAM (control_plane/iam) for a manager's change made with a dashboard session: the member's
    identity policies, permissions boundary and the organization's guardrails bind it exactly as
    they bind the same change through /v1 (an explicit Deny or a guardrail: 403, audited). The
    caller has already decided by role (an owner or administrator), as require_tenant_admin does
    before asking IAM. The session's two-factor state is the token context, as for its org tokens
    (aws:MultiFactorAuthPresent, strata:MfaAge)."""
    from ..authz import OWNER
    from ..iam import enforce as E

    sess = None
    try:
        sess = db.get(StrataSession, sha256(_bearer(authorization)))
    except errors.ControlPlaneError:
        pass
    tc = {"source": "member", "mfa_at": sess.created_at if sess is not None and mfa_enabled(db, m.account_id) else None}
    E.check(db, member_ctx(request, m), check, tenant_id=m.tenant_id, level=OWNER, token_ctx=tc)


def _recovery_key(request: Request) -> str:
    return _p(request).vault.derive("strata-recovery-codes")


def _audit(db, request: Request | None, account_id: str, action: str, *, result: str = "ok",
           tenant_id: str | None = None, **details) -> None:
    from ..authz import Ctx, audit

    rid = getattr(getattr(request, "state", None), "request_id", None) or secrets.token_hex(8)
    ctx = Ctx(principal_id=account_id, kind="system", tenant_id=None, client="strata", request_id=rid)
    audit(db, ctx, action, tenant_id=tenant_id, resource_id=account_id, result=result, **details)


def _notice(request: Request, to: str, subject: str, text: str) -> dict | None:
    """A notice by email (two-factor sign-in turned off, a recovery code used, an email change).
    Without a mail relay, show-links mode returns it for the reply instead, as it does links."""
    p = _p(request)
    if p.settings.smtp_host:
        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = p.settings.smtp_from, to, subject
        msg.set_content(text)
        from ..mail import MailError, also_show_links, send

        try:
            send(p.settings, msg)
        except MailError:
            log.exception("notice email failed")
        return {"to": to, "subject": subject, "text": text} if also_show_links(p.settings) else None
    if p.settings.strata_show_links:
        return {"to": to, "subject": subject, "text": text}
    log.warning("notice not sent: email delivery isn't configured on this server (CP_SMTP_HOST)")
    return None


def _use_code(db, request: Request, acc: StrataAccount, code: str, *, recovery: bool) -> str | None:
    """Check a second-factor code: a TOTP code for a step later than the last one accepted
    (claimed in one conditional UPDATE, so a code works once even when sent twice at once), or,
    when `recovery`, an unused recovery code (marked used the same way). "totp", "recovery" or None."""
    if code.startswith("pkr_"):  # a passkey re-authentication (POST /account/passkeys/reauth)
        from .account_passkeys import use_reauth_code

        return "webauthn" if use_reauth_code(db, acc.id, code) else None
    f = _factor(db, acc.id)
    if f is None:
        return None
    if mfa.is_totp_shaped(code):
        secret = _p(request).vault.decrypt_str(f.secret_enc)
        step = mfa.match(secret, code, clock.now().timestamp(), f.last_step)
        if step is None:
            return None
        res = db.execute(update(StrataMfaFactor)
                         .where(StrataMfaFactor.account_id == acc.id, StrataMfaFactor.confirmed_at.is_not(None),
                                or_(StrataMfaFactor.last_step.is_(None), StrataMfaFactor.last_step < step))
                         .values(last_step=step).execution_options(synchronize_session=False))
        return "totp" if res.rowcount == 1 else None
    if recovery and mfa.normalize_recovery(code):
        res = db.execute(update(StrataRecoveryCode)
                         .where(StrataRecoveryCode.account_id == acc.id,
                                StrataRecoveryCode.code_hash == mfa.recovery_hash(_recovery_key(request), acc.id, code),
                                StrataRecoveryCode.used_at.is_(None))
                         .values(used_at=clock.now()).execution_options(synchronize_session=False))
        return "recovery" if res.rowcount == 1 else None
    return None


def _codes_left(db, account_id: str) -> int:
    return db.scalar(select(func.count()).select_from(StrataRecoveryCode).where(
        StrataRecoveryCode.account_id == account_id, StrataRecoveryCode.used_at.is_(None))) or 0


def _recovery_used(db, request: Request, acc: StrataAccount) -> dict | None:
    left = _codes_left(db, acc.id)
    _audit(db, request, acc.id, "account.mfa_recovery_code_used", remaining=left)
    return _notice(request, acc.email, "A Strata recovery code was used",
                   f"A recovery code was just used for your Strata account ({acc.email}). {left} recovery "
                   f"code{'s' if left != 1 else ''} left.\n\nIf this wasn't you, change your password and "
                   "create new recovery codes in Settings, Security.")


def _locked(acc: StrataAccount) -> bool:
    return bool(acc.locked_until and acc.locked_until > clock.now())


def _paused() -> errors.Forbidden:
    return errors.Forbidden("too many wrong attempts: this account is paused for 15 minutes",
                            next_step="Wait, then try again.")


# Accounts made by signing in with Google or GitHub have no password (an unusable hash that
# check_password always refuses). The provider each marker stands for, as the console names it.
_NO_PASSWORD = {"google$": "Google", "github$": "GitHub"}
FRESH_SESSION = timedelta(minutes=5)


def has_password(acc: StrataAccount) -> bool:
    return (acc.password_hash or "").startswith("scrypt$")


def signin_provider(acc: StrataAccount) -> str | None:
    """For an account without a password: the provider it signs in with ("Google", "GitHub"), or
    None when it has a password (or the marker is unknown)."""
    return None if has_password(acc) else _NO_PASSWORD.get(acc.password_hash or "")


def _fresh_session(db, authorization: str | None, acc: StrataAccount) -> bool:
    """The request's session belongs to `acc` and began within FRESH_SESSION: a sign-in just now
    (through the provider, and its second step when one is on) stands in for the password."""
    token = _bearer(authorization)
    s = db.get(StrataSession, sha256(token)) if token else None
    return bool(s is not None and s.account_id == acc.id and s.created_at is not None
                and s.created_at > clock.now() - FRESH_SESSION)


def _reauth(db, request: Request, acc: StrataAccount, password: str | None, code: str | None, *,
            recovery: bool = True, authorization: str | None = None) -> dict:
    """Re-authentication for a sensitive change: the password, and a current second-factor code
    when two-factor sign-in is on. Failures count in the sign-in lockout. Refusals are 403, never
    401: the session is fine, and a 401 would sign the dashboard out. Returns what the reply may
    carry (a notice shown in show-links mode when a recovery code was used).

    An account without a password (made by signing in with Google or GitHub) proves it with a
    fresh session instead: one that began in the last five minutes (`authorization`, the request's
    session). An older one is refused with a request to sign in again; that never counts in the
    lockout, since no secret was guessed."""
    if _locked(acc):
        raise _paused()
    if not has_password(acc):
        if not _fresh_session(db, authorization, acc):
            who = signin_provider(acc) or "the service you signed up with"
            raise errors.Forbidden(f"sign in again with {who} to confirm it is you",
                                   next_step=f"Sign in again with {who} if this was a while ago, then try "
                                             "again.", reauth_required=True, signin_provider=who)
    elif not check_password(password or "", acc.password_hash):
        _record_failure(db, acc.id)
        raise errors.Forbidden("wrong password", next_step="Enter your current password.")
    if not mfa_enabled(db, acc.id):
        return {}
    how = _use_code(db, request, acc, code or "", recovery=recovery)
    if how is None:
        db.rollback()
        _audit(db, request, acc.id, "account.mfa_failed", result="denied", during="reauth")
        _record_failure(db, acc.id)
        raise errors.Forbidden("wrong or already used code" if code else "enter a code from your authenticator app",
                               next_step="Use the current 6-digit code from your authenticator app"
                                         + (", or a recovery code." if recovery else "."),
                               mfa_required=True)
    if how == "recovery":
        n = _recovery_used(db, request, acc)
        return {"notice": n} if n else {}
    return {}


# ---- sign-up and the confirmation link ----------------------------------------------------------------

class SignUpIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=200)


def _new_link(db, acc: StrataAccount, base: str, new_email: str | None = None) -> str:
    token = secrets.token_urlsafe(32)
    db.add(StrataEmailToken(token_hash=sha256(token), account_id=acc.id,
                            purpose="email_change" if new_email else "signup", new_email=new_email,
                            expires_at=clock.now() + LINK_TTL))
    return f"{base}/dashboard/verify?token={token}"


def _send_link(db, request: Request, acc: StrataAccount, new_email: str | None = None) -> dict:
    """Mail a confirmation link: for the account's own address, or (`new_email`) for an address it
    is changing to, which is where that link goes. Without a mail relay, the reply carries the link
    only if CP_STRATA_SHOW_LINKS is on (demos). `issued` says whether a link was made.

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
        link = _new_link(db, acc, base, new_email)
        msg = EmailMessage()
        if new_email:
            msg["From"], msg["To"], msg["Subject"] = p.settings.smtp_from, new_email, "Confirm your new Strata email"
            msg.set_content(f"Confirm this address for your Strata account:\n\n{link}\n\nYou'll be asked for your "
                            f"password. The link expires in 10 minutes. If you didn't ask for this, ignore this email.")
        else:
            msg["From"], msg["To"], msg["Subject"] = p.settings.smtp_from, acc.email, "Confirm your Strata account"
            msg.set_content(f"Confirm your email to finish signing up for Strata:\n\n{link}\n\n"
                            f"You'll be asked for the password you signed up with. The link expires in 10 minutes. "
                            f"If you didn't sign up, ignore this email.")
        from ..mail import MailError, also_show_links, send

        try:
            send(p.settings, msg)
        except MailError:
            log.exception("confirmation email failed")
            return {"issued": True, "sent": False}
        if also_show_links(p.settings):
            return {"issued": True, "sent": True, "link": link, "expires_in_s": int(LINK_TTL.total_seconds()),
                    "reason": "email is only captured on this server (not delivered), so the link is also shown here (testing)"}
        return {"issued": True, "sent": True}
    if p.settings.strata_show_links:
        link = _new_link(db, acc, _link_base(request, mailed=False), new_email)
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
        StrataEmailToken.account_id == acc.id, StrataEmailToken.purpose == "signup",
        StrataEmailToken.used_at.is_(None), StrataEmailToken.expires_at > clock.now())) > 0


def void_links(db, account_id: str) -> None:
    """Mark every unused link of the account used: a pending sign-up claimed or set aside (by an
    invitation's sign-up, by an email change to its address) can't be confirmed afterwards."""
    db.execute(update(StrataEmailToken).where(StrataEmailToken.account_id == account_id,
                                              StrataEmailToken.used_at.is_(None))
               .values(used_at=clock.now()).execution_options(synchronize_session=False))


def _abandoned_signup(db, acc: StrataAccount | None) -> bool:
    """An unconfirmed sign-up whose every link has expired or been used: nobody can confirm it any
    more, so it doesn't hold its address against an email change (and signing up again with that
    address would start over anyway)."""
    return acc is not None and acc.verified_at is None and not _live_link(db, acc)


def _address_free(db, email: str) -> bool:
    """No account holds the address, or only an abandoned sign-up does."""
    holder = db.scalars(select(StrataAccount).where(StrataAccount.email == email)).first()
    return holder is None or _abandoned_signup(db, holder)


def _set_aside_abandoned_signup(db, email: str) -> bool:
    """Before an account takes the address: delete an abandoned sign-up that holds it (its links
    voided first, as an invitation's sign-up does when it claims one). False when an account that
    isn't an abandoned sign-up holds the address."""
    holder = db.scalars(select(StrataAccount).where(StrataAccount.email == email)).first()
    if holder is None:
        return True
    if not _abandoned_signup(db, holder):
        return False
    void_links(db, holder.id)
    db.execute(delete(StrataSession).where(StrataSession.account_id == holder.id)
               .execution_options(synchronize_session=False))
    res = db.execute(delete(StrataAccount).where(StrataAccount.id == holder.id, StrataAccount.verified_at.is_(None))
                     .execution_options(synchronize_session=False))
    db.expunge(holder)
    db.flush()
    return res.rowcount == 1


_CHECK_EMAIL = {"status": "check_your_email",
                "message": "We sent you a link to finish signing up. It expires in 10 minutes."}


@router.post("/signup", status_code=202)
def signup(body: SignUpIn, request: Request, db: DB):
    """Start a new account. The reply is the same whether or not the address already has one, so
    the form can't be used to find out who has an account.

    A repeat sign-up of an address that isn't confirmed yet never changes the password that a
    link already sent will confirm (whoever repeats it may not own the address): with the same
    password it sends another link; with another one nothing changes. Only once every link sent
    has expired or been used does a sign-up start over with its own password, so an abandoned
    sign-up by someone else doesn't decide the password of the address's owner. The link itself
    only confirms with the sign-up's password (verify), so even a pending sign-up by a stranger
    can't be confirmed by the address's owner clicking it."""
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
    out = dict(_CHECK_EMAIL)
    if _shown(delivery):
        out["delivery"] = _shown(delivery)
    return out


class ResendIn(BaseModel):
    email: EmailStr
    password: str | None = Field(default=None, max_length=200)


@router.post("/signup/resend", status_code=202)
def resend(body: ResendIn, request: Request, db: DB):
    """Send another confirmation link to an address whose sign-up isn't confirmed yet, within the
    same hourly quota. The reply is the same for every address (confirmed, pending, unknown, or
    over the quota)."""
    acc = db.scalars(select(StrataAccount).where(StrataAccount.email == body.email.lower())).first()
    delivery: dict = {}
    if acc is not None and acc.verified_at is None:
        delivery = _send_link(db, request, acc)
    db.commit()
    out = dict(_CHECK_EMAIL)
    if _shown(delivery):
        out["delivery"] = _shown(delivery)
    return out


CONFIRM_PURPOSES = ("signup", "email_change")  # what /verify takes; a reset link goes to /password/reset


def _claim_link(db, token: str) -> str | None:
    """Mark an unused, unexpired confirmation link used, in one statement: two requests with the
    same link can't both get past it. The link's account ID, or None."""
    now = clock.now()
    h = sha256(token)
    res = db.execute(update(StrataEmailToken)
                     .where(StrataEmailToken.token_hash == h, StrataEmailToken.used_at.is_(None),
                            StrataEmailToken.purpose.in_(CONFIRM_PURPOSES), StrataEmailToken.expires_at > now)
                     .values(used_at=now).execution_options(synchronize_session=False))
    if res.rowcount != 1:
        return None
    return db.scalar(select(StrataEmailToken.account_id).where(StrataEmailToken.token_hash == h))


class VerifyIn(BaseModel):
    token: str = Field(min_length=10, max_length=200)
    password: str = Field(default="", max_length=200)


def _bad_link() -> errors.InvalidRequest:
    return errors.InvalidRequest("this link is invalid or has expired",
                                 next_step="Sign up again with the same email to get a new link.")


@router.post("/verify")
def verify(body: VerifyIn, request: Request, db: DB):
    """Follow an emailed link, with the account's password: the address is confirmed (a new
    account's, or the new address of an email change) and the account is signed in.

    The link proves the mailbox; the password proves it is the person who signed up (or asked for
    the change). A wrong password leaves the link unused and counts in the sign-in lockout. An
    account with two-factor sign-in on is confirmed but not signed in: that takes the code."""
    row = db.get(StrataEmailToken, sha256(body.token))
    if row is None or row.purpose not in CONFIRM_PURPOSES or row.used_at is not None or row.expires_at <= clock.now():
        raise _bad_link()
    acc = db.get(StrataAccount, row.account_id)
    if acc is None:
        raise _bad_link()
    if _locked(acc):
        raise _paused()
    if not check_password(body.password, acc.password_hash):
        _record_failure(db, acc.id)
        raise errors.Forbidden(
            "that isn't the password this account was signed up with" if row.purpose == "signup"
            else "wrong password",
            next_step="Enter the password you chose when you signed up. If you didn't start this sign-up, "
                      "wait 10 minutes for the link to expire, then sign up again." if row.purpose == "signup"
            else "Enter your current password.", password_required=True)
    if _claim_link(db, body.token) is None:
        db.rollback()
        raise _bad_link()
    extra: dict = {}
    if row.purpose == "email_change":
        new = (row.new_email or "").lower()
        if not new or not _set_aside_abandoned_signup(db, new):
            db.rollback()
            raise errors.InvalidRequest("this address can't be used for your account",
                                        next_step="Choose another address in Settings, Security.")
        old, acc.email = acc.email, new
        _end_other_sessions(db, acc.id, keep=None)
        _audit(db, request, acc.id, "account.email_change", result="ok")
        n = _notice(request, old, "Your Strata email was changed",
                    f"The email of your Strata account was changed from {old} to {new}.\n\nIf this wasn't "
                    "you, contact support right away.")
        if n:
            extra["notice"] = n
    acc.verified_at = acc.verified_at or clock.now()
    if mfa_enabled(db, acc.id):
        # A link and a password are one factor short: sign in as usual, with the code.
        db.commit()
        return {"session": None, "confirmed": True, "mfa_required": True, "purpose": row.purpose, **extra}
    token = _new_session(db, acc)
    db.commit()
    return {"session": token, "confirmed": True, "account": _account_view(db, acc), "purpose": row.purpose, **extra}


class SignInIn(BaseModel):
    email: EmailStr
    password: str = Field(max_length=200)


def _record_failure(db, account_id: str) -> tuple[int, object] | None:
    """Count one failed sign-in (a wrong password or a wrong second-factor code) in a single
    UPDATE (`failed_signins = failed_signins + 1`), setting the lock in the same statement when
    the count reaches LOCK_AFTER: concurrent failures can't overwrite each other's counts (the
    database serializes updates of a row). Failures while the account is locked aren't counted.
    Returns (failed_signins, locked_until) after the update."""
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


def _signed_in(db, acc: StrataAccount) -> dict | None:
    """Clear the failure count and open a session, unless parallel failures locked the account
    while this sign-in was checked (then None)."""
    now = clock.now()
    res = db.execute(update(StrataAccount)
                     .where(StrataAccount.id == acc.id,
                            or_(StrataAccount.locked_until.is_(None), StrataAccount.locked_until <= now))
                     .values(failed_signins=0, locked_until=None).execution_options(synchronize_session=False))
    if res.rowcount != 1:
        return None
    return {"session": _new_session(db, acc)}


@router.post("/signin")
def signin(body: SignInIn, request: Request, db: DB):
    """Sign in with the password. With two-factor sign-in on, the reply is a challenge for the
    second step (POST /signin/mfa), not a session; the failure count isn't cleared by a password
    alone, so a correct password can't be used to reset the count of wrong codes."""
    acc = db.scalars(select(StrataAccount).where(StrataAccount.email == body.email.lower())).first()
    # The hash is checked in every case (unknown address, locked or not), so timing says nothing.
    ok = check_password(body.password, acc.password_hash if acc else None)
    if acc is None or _locked(acc):
        raise _wrong()
    if not ok:
        _record_failure(db, acc.id)
        raise _wrong()
    if needs_rehash(acc.password_hash):
        # Made with an older scrypt cost: the password just matched, so store it at today's
        # (tokens.py). Saved with this sign-in's commit.
        acc.password_hash = hash_password(body.password)
    if acc.verified_at is None:
        delivery = _send_link(db, request, acc)
        db.commit()
        raise errors.Forbidden("confirm your email first: we sent a new link", next_step="Open the link we emailed you.",
                               **({"delivery": _shown(delivery)} if _shown(delivery) else {}))
    pending = mfa_challenge(db, acc)
    if pending is not None:
        db.commit()
        return pending
    out = _signed_in(db, acc)
    if out is None:
        db.rollback()
        raise _wrong()
    db.commit()
    return {**out, "account": _account_view(db, acc)}


def mfa_challenge(db, acc: StrataAccount) -> dict | None:
    """When the account has two-factor sign-in on: a new single-use challenge for the second step
    (POST /signin/mfa), as the reply to send instead of a session. None when it's off.

    Every first factor ends here, the password and GitHub alike (strata/github/routes.py), so no
    way in skips the second step. The caller commits."""
    if not mfa_enabled(db, acc.id):
        return None
    from .account_passkeys import has_passkey

    challenge = "smc_" + secrets.token_urlsafe(32)
    db.execute(delete(StrataMfaChallenge).where(StrataMfaChallenge.expires_at <= clock.now())
               .execution_options(synchronize_session=False))
    db.add(StrataMfaChallenge(token_hash=sha256(challenge), account_id=acc.id,
                              expires_at=clock.now() + MFA_CHALLENGE_TTL))
    return {"mfa_required": True, "challenge": challenge,
            "expires_in_s": int(MFA_CHALLENGE_TTL.total_seconds()),
            "methods": (["totp", "recovery_code"] if totp_enabled(db, acc.id) else [])
                       + (["webauthn"] if has_passkey(db, acc.id) else [])}


class SignInMfaIn(BaseModel):
    challenge: str = Field(min_length=10, max_length=200)
    code: str = Field(min_length=1, max_length=40)


def _expired_challenge() -> errors.Unauthorized:
    return errors.Unauthorized("this sign-in has expired", next_step="Sign in again with your email and password.")


@router.post("/signin/mfa")
def signin_mfa(body: SignInMfaIn, request: Request, db: DB):
    """The second step: a code from the authenticator app, or a recovery code, for a challenge
    from POST /signin. Only now is a session issued. The challenge is used once, and is good for
    five minutes; a wrong code counts in the account's lockout."""
    ch = db.get(StrataMfaChallenge, sha256(body.challenge))
    if ch is None or ch.used_at is not None or ch.expires_at <= clock.now():
        raise _expired_challenge()
    acc = db.get(StrataAccount, ch.account_id)
    if acc is None or acc.verified_at is None:
        raise _expired_challenge()
    if _locked(acc):
        raise errors.Unauthorized("too many wrong attempts: signing in to this account is paused for 15 minutes",
                                  next_step="Wait, then sign in again.")
    how = _use_code(db, request, acc, body.code, recovery=True)
    if how is None:
        db.rollback()
        _audit(db, request, acc.id, "account.mfa_failed", result="denied", during="signin")
        _record_failure(db, acc.id)
        raise errors.Unauthorized("wrong or already used code",
                                  next_step="Enter the current 6-digit code from your authenticator app, or a "
                                            "recovery code. After ten wrong attempts, signing in pauses for 15 minutes.")
    now = clock.now()
    res = db.execute(update(StrataMfaChallenge)
                     .where(StrataMfaChallenge.token_hash == ch.token_hash, StrataMfaChallenge.used_at.is_(None),
                            StrataMfaChallenge.expires_at > now)
                     .values(used_at=now).execution_options(synchronize_session=False))
    out = _signed_in(db, acc) if res.rowcount == 1 else None
    if out is None:
        db.rollback()
        raise _expired_challenge()
    if how == "recovery":
        n = _recovery_used(db, request, acc)
        if n:
            out["notice"] = n
        out["recovery_codes_left"] = _codes_left(db, acc.id)
    db.commit()
    return {**out, "account": _account_view(db, acc)}


@router.post("/signout", status_code=204)
def signout(db: DB, authorization: Auth = None):
    """End the session, and with it the account's dashboard org tokens (the one-hour `strata`
    control-plane credentials of its memberships): those are owner credentials and must not
    outlive a sign-out. Other signed-in devices get new ones on their next request."""
    token = (authorization or "")[7:].strip()
    s = db.get(StrataSession, sha256(token)) if token else None
    if s is not None:
        _revoke_org_tokens(db, s.account_id)
        db.delete(s)
        db.commit()


@router.get("/me")
def me(request: Request, db: DB, authorization: Auth = None):
    """The account and its organizations, with how many Free organizations it may still create
    (`free_organizations`: used and limit; limit 0 = no cap), for the new-organization form."""
    from ..limits import free_orgs_used

    acc = current_account(db, authorization)
    return {**_account_view(db, acc),
            "free_organizations": {"used": free_orgs_used(db, account_id=acc.id),
                                   "limit": _p(request).settings.max_free_orgs_per_account}}


# ---- Settings, Security: two-factor sign-in, password and email ---------------------------------------

@router.get("/mfa")
def mfa_status(db: DB, authorization: Auth = None):
    acc = current_account(db, authorization)
    f = _factor(db, acc.id)
    from .account_passkeys import has_passkey

    pk = has_passkey(db, acc.id)
    return {"enabled": f is not None, "enabled_at": f.confirmed_at.isoformat() if f else None,
            "recovery_codes_left": _codes_left(db, acc.id) if f else 0,
            "methods": (["totp"] if f else []) + (["webauthn"] if pk else []), "two_factor": f is not None or pk}


class EnrollIn(BaseModel):
    password: str = Field(max_length=200)
    code: str = Field(default="", max_length=40)


@router.post("/mfa/totp")
def mfa_enroll(body: EnrollIn, request: Request, db: DB, authorization: Auth = None):
    """Start adding an authenticator app (with the password: a stolen session alone can't add a
    factor and lock the owner out; and, when a passkey already protects the account, a passkey
    re-authentication `pkr_` code too, as for adding a passkey: TM-IDENTITY-1). The secret is shown
    here, once, as an otpauth:// URI, a QR code (SVG) and text for manual entry; it is stored
    encrypted, and turns on only when a code from the app is confirmed (POST /mfa/totp/confirm)."""
    from . import qr

    acc = current_account(db, authorization)
    if totp_enabled(db, acc.id):
        raise errors.Conflict("two-factor authentication is already on",
                              next_step="Turn it off first to move to a new authenticator app.")
    _reauth(db, request, acc, body.password, body.code, recovery=False, authorization=authorization)
    secret = mfa.new_secret()
    f = db.get(StrataMfaFactor, acc.id)
    enc = _p(request).vault.encrypt_str(secret)
    if f is None:
        db.add(StrataMfaFactor(account_id=acc.id, secret_enc=enc))
    else:
        f.secret_enc, f.confirmed_at, f.last_step = enc, None, None
    db.commit()
    uri = mfa.otpauth_uri(secret, acc.email)
    return {"secret": secret, "uri": uri, "qr_svg": qr.svg(uri), "digits": mfa.DIGITS, "period": mfa.PERIOD}


class CodeIn(BaseModel):
    code: str = Field(min_length=1, max_length=40)


def _new_recovery_codes(db, request: Request, acc: StrataAccount) -> list[str]:
    db.execute(delete(StrataRecoveryCode).where(StrataRecoveryCode.account_id == acc.id)
               .execution_options(synchronize_session=False))
    codes = mfa.new_recovery_codes()
    key = _recovery_key(request)
    for c in codes:
        db.add(StrataRecoveryCode(account_id=acc.id, code_hash=mfa.recovery_hash(key, acc.id, c)))
    return codes


@router.post("/mfa/totp/confirm")
def mfa_confirm(body: CodeIn, request: Request, db: DB, authorization: Auth = None):
    """Turn two-factor sign-in on with a code from the app just added. The reply carries the ten
    recovery codes, shown this once. Every other session of the account ends."""
    acc = current_account(db, authorization)
    f = _factor(db, acc.id, confirmed=False)
    if f is None or f.confirmed_at is not None:
        raise errors.Conflict("there's no authenticator app waiting to be confirmed",
                              next_step="Start again from Settings, Security.")
    if _locked(acc):
        raise _paused()
    step = mfa.match(_p(request).vault.decrypt_str(f.secret_enc), body.code, clock.now().timestamp())
    if step is None:
        _record_failure(db, acc.id)
        raise errors.Forbidden("that code doesn't match",
                               next_step="Check the app shows Strata and your email, and enter its current code.")
    f.confirmed_at, f.last_step = clock.now(), step
    codes = _new_recovery_codes(db, request, acc)
    _end_other_sessions(db, acc.id, keep=_bearer(authorization))
    _audit(db, request, acc.id, "account.mfa_enroll", method="totp")
    db.commit()
    return {"enabled": True, "recovery_codes": codes}


class ReauthIn(BaseModel):
    password: str = Field(default="", max_length=200)
    code: str = Field(default="", max_length=40)


@router.post("/mfa/disable")
def mfa_disable(body: ReauthIn, request: Request, db: DB, authorization: Auth = None):
    """Turn two-factor sign-in off: needs the password and a current code (or a recovery code, for
    a lost phone). Org tokens end, and the account's email gets a notice. In an organization that
    requires MFA, the person's other credentials stop working too (authz.member_mfa)."""
    acc = current_account(db, authorization)
    if not totp_enabled(db, acc.id):
        raise errors.Conflict("two-factor authentication is already off")
    out = _reauth(db, request, acc, body.password, body.code, recovery=True, authorization=authorization)
    db.execute(delete(StrataMfaFactor).where(StrataMfaFactor.account_id == acc.id)
               .execution_options(synchronize_session=False))
    db.execute(delete(StrataRecoveryCode).where(StrataRecoveryCode.account_id == acc.id)
               .execution_options(synchronize_session=False))
    _revoke_org_tokens(db, acc.id)
    _audit(db, request, acc.id, "account.mfa_disable")
    n = _notice(request, acc.email, "Two-factor authentication was turned off",
                f"Two-factor authentication was just turned off for your Strata account ({acc.email}).\n\n"
                "If this wasn't you, change your password right away and turn it back on in Settings, Security.")
    db.commit()
    return {"enabled": False, **({"notice": n} if n else out)}


@router.post("/mfa/recovery-codes")
def mfa_regenerate(body: CodeIn, request: Request, db: DB, authorization: Auth = None):
    """Ten new recovery codes (the old ones stop working), for a fresh code from the app."""
    acc = current_account(db, authorization)
    if not totp_enabled(db, acc.id):
        raise errors.Conflict("two-factor authentication is off", next_step="Turn it on first.")
    if _locked(acc):
        raise _paused()
    if _use_code(db, request, acc, body.code, recovery=False) is None:
        db.rollback()
        _audit(db, request, acc.id, "account.mfa_failed", result="denied", during="regenerate")
        _record_failure(db, acc.id)
        raise errors.Forbidden("wrong or already used code",
                               next_step="Enter the current 6-digit code from your authenticator app.",
                               mfa_required=True)
    codes = _new_recovery_codes(db, request, acc)
    _audit(db, request, acc.id, "account.mfa_recovery_codes_regenerate")
    db.commit()
    return {"recovery_codes": codes}


class PasswordChangeIn(BaseModel):
    current_password: str = Field(max_length=200)
    new_password: str = Field(min_length=8, max_length=200)
    code: str = Field(default="", max_length=40)


@router.post("/account/password")
def change_password(body: PasswordChangeIn, request: Request, db: DB, authorization: Auth = None):
    acc = current_account(db, authorization)
    out = _reauth(db, request, acc, body.current_password, body.code, authorization=authorization)
    acc.password_hash = hash_password(body.new_password)
    _end_other_sessions(db, acc.id, keep=_bearer(authorization))
    _audit(db, request, acc.id, "account.password_change")
    db.commit()
    return {"changed": True, **out}


class EmailChangeIn(BaseModel):
    email: EmailStr
    password: str = Field(max_length=200)
    code: str = Field(default="", max_length=40)


@router.post("/account/email", status_code=202)
def change_email(body: EmailChangeIn, request: Request, db: DB, authorization: Auth = None):
    """Ask to move the account to another address: a link goes to the NEW address (confirmed with
    the password, like a sign-up), and the current address gets a notice. The reply is the same
    whether or not the new address already has an account (nothing is sent to it then). An
    abandoned sign-up (unconfirmed, every link expired or used) doesn't hold the address: the link
    is sent, and following it deletes that sign-up (verify)."""
    acc = current_account(db, authorization)
    out = _reauth(db, request, acc, body.password, body.code, authorization=authorization)
    new = body.email.lower()
    delivery: dict = {}
    if new != acc.email and _address_free(db, new):
        delivery = _send_link(db, request, acc, new_email=new)
        if delivery.get("issued"):
            _audit(db, request, acc.id, "account.email_change_requested")
            n = _notice(request, acc.email, "A change of your Strata email was requested",
                        f"Someone signed in to your Strata account asked to change its email from {acc.email} to "
                        f"another address. Nothing changes unless the link sent there is opened.\n\nIf this wasn't "
                        "you, change your password right away.")
            if n:
                out = {**out, "notice": n}
    db.commit()
    reply = {"status": "check_your_email",
             "message": "We sent a link to the new address. Open it to finish the change; it expires in 10 minutes.",
             **out}
    if _shown(delivery):
        reply["delivery"] = _shown(delivery)
    return reply


# ---- a forgotten password -----------------------------------------------------------------------------
#
# POST /password/forgot mails a reset link to a confirmed account with a password (an account made
# with Google or GitHub gets a notice saying so instead; anything else gets nothing), always with
# the same 202. POST /password/reset sets a new password with the link, and with the second factor
# when two-factor sign-in is on: a mailbox alone never gets past it.

RESET_TTL = timedelta(minutes=30)
FORGOT_PER_IP_HOUR = 20         # requests per client address and hour; beyond it the same 202, nothing sent
RESET = "password_reset"
RESET_NOTICE = "reset_notice"   # a record (already used) of a notice sent instead of a link, for the quota

_FORGOT = {"status": "check_your_email",
           "message": "If an account exists for that address, we've emailed a link. It expires in 30 minutes."}


def _reset_binding(acc: StrataAccount) -> str:
    """What a reset link is bound to: the account, its email and its password hash. A new password
    (a new salt, even for the same password) or a new email changes it, and the link stops working."""
    return sha256(f"{acc.id}\0{acc.email}\0{acc.password_hash}")


def _forgot_ip_ok(request: Request) -> bool:
    """A bucket per client address (the region's with CP_VALKEY_URL, else this process's). Blocking
    with Valkey: the endpoint is sync, so it runs in a worker thread."""
    from ..limits import AnonymousLimiter

    st = request.app.state
    lim = getattr(st, "strata_forgot_ip", None)
    if lim is None:
        lim = st.strata_forgot_ip = AnonymousLimiter(FORGOT_PER_IP_HOUR, FORGOT_PER_IP_HOUR / 3600,
                                                     name="strata.forgot.ip")
    from ..clientip import request_address_key

    return lim.allow(request_address_key(request))  # an IPv6 client by its /64


def _recent_links(db, account_id: str) -> int:
    """Emails with links (or notices instead of links) sent to the account in the last hour: one
    quota, LINKS_PER_HOUR, for confirmation and reset emails alike (_send_link counts the same rows)."""
    return db.scalar(select(func.count()).select_from(StrataEmailToken).where(
        StrataEmailToken.account_id == account_id,
        StrataEmailToken.created_at >= clock.now() - timedelta(hours=1))) or 0


def _mail_later(request: Request, background: BackgroundTasks, to: str, subject: str, text: str) -> None:
    """Queue an email to go after the reply, so the relay's latency never shows in the reply's
    timing (which would say the address has an account). Nothing without a relay."""
    p = _p(request)
    if not p.settings.smtp_host:
        return
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = p.settings.smtp_from, to, subject
    msg.set_content(text)

    def deliver():
        from ..mail import send

        try:
            send(p.settings, msg)
        except Exception:  # after the reply: nobody to tell but the log
            log.exception("password reset email failed")

    background.add_task(deliver)


def _shown_mail(request: Request) -> bool:
    """Show-links mode (no relay, or mail only captured): the reply may carry what was sent."""
    from ..mail import also_show_links

    s = _p(request).settings
    return bool(s.strata_show_links and (not s.smtp_host or also_show_links(s)))


def _send_reset(db, request: Request, background: BackgroundTasks, acc: StrataAccount, token: str) -> dict | None:
    """Mail a reset link, built from CP_PUBLIC_URL only, as confirmation links are (TM-ACCOUNTS-1).
    The new link voids the account's older unused reset links. Returns what the reply may carry
    (show-links mode only)."""
    s = _p(request).settings
    if not s.smtp_host and not s.strata_show_links:
        log.warning("password reset link not sent: email delivery isn't configured on this server (CP_SMTP_HOST)")
        return None
    base = _link_base(request, mailed=bool(s.smtp_host))
    if base is None:
        log.error("password reset email not sent: CP_SMTP_HOST is set but CP_PUBLIC_URL is not, and an emailed "
                  "link is never built from the request's Host header.")
        return None
    now = clock.now()
    db.execute(update(StrataEmailToken)
               .where(StrataEmailToken.account_id == acc.id, StrataEmailToken.purpose == RESET,
                      StrataEmailToken.used_at.is_(None))
               .values(used_at=now).execution_options(synchronize_session=False))
    db.add(StrataEmailToken(token_hash=sha256(token), account_id=acc.id, purpose=RESET,
                            bound_to=_reset_binding(acc), created_at=now, expires_at=now + RESET_TTL))
    link = f"{base}/dashboard/reset-password?token={token}"
    _audit(db, request, acc.id, "account.password_reset_requested")
    _mail_later(request, background, acc.email, "Reset your Strata password",
                f"Someone (hopefully you) asked to reset the password of your Strata account ({acc.email}).\n\n"
                f"Choose a new password here:\n\n{link}\n\nThe link works once and expires in 30 minutes. If "
                "two-factor authentication is on, you'll also need a code from your authenticator app or a "
                "recovery code. Resetting signs you out everywhere.\n\nIf you didn't ask for this, ignore this "
                "email: your password stays as it is.")
    if not _shown_mail(request):
        return None
    return {"delivery": {"link": link, "expires_in_s": int(RESET_TTL.total_seconds()),
                         "reason": "email isn't delivered from this server, so the link is shown here (testing)"}}


def _send_provider_notice(db, request: Request, background: BackgroundTasks, acc: StrataAccount) -> dict | None:
    """An account made with Google or GitHub has no password to reset: tell its owner how they sign
    in, with no link. Kept as a used row so that it counts in the hourly quota."""
    who = signin_provider(acc) or "the service you signed up with"
    now = clock.now()
    db.add(StrataEmailToken(token_hash=sha256(secrets.token_urlsafe(32)), account_id=acc.id, purpose=RESET_NOTICE,
                            created_at=now, expires_at=now, used_at=now))
    subject = "Signing in to Strata"
    text = (f"Someone (hopefully you) asked to reset the password of your Strata account ({acc.email}).\n\n"
            f"This account has no password: you sign in with {who}. On the sign-in page, choose "
            f"\"Continue with {who}\".\n\nIf you didn't ask for this, you can ignore this email.")
    _mail_later(request, background, acc.email, subject, text)
    return {"notice": {"to": acc.email, "subject": subject, "text": text}} if _shown_mail(request) else None


class ForgotIn(BaseModel):
    email: EmailStr


@router.post("/password/forgot", status_code=202)
def forgot_password(body: ForgotIn, request: Request, background: BackgroundTasks, db: DB):
    """Ask for a password reset link. The reply is the same 202 for every address (unknown, an
    unconfirmed sign-up, an account without a password, a locked account, a real one) and over the
    quotas (LINKS_PER_HOUR emails per account, shared with confirmation links; FORGOT_PER_IP_HOUR
    requests per client address): nothing in it, or in how long it takes (the email goes after the
    reply), says whether the address has an account. Show-links mode (demos) is the exception, as
    for sign-up."""
    token = secrets.token_urlsafe(32)  # made in every case: the same work whatever the address
    shown: dict | None = None
    if _forgot_ip_ok(request):
        acc = db.scalars(select(StrataAccount).where(StrataAccount.email == body.email.lower())).first()
        recent = _recent_links(db, acc.id if acc is not None else "-")
        if acc is None or acc.verified_at is None:
            pass  # unknown, or a sign-up nobody confirmed: nothing to reset, nothing sent
        elif recent >= LINKS_PER_HOUR:
            log.info("password reset not sent: %d emails already sent to this account in the last hour", recent)
        elif has_password(acc):
            shown = _send_reset(db, request, background, acc, token)
        else:
            shown = _send_provider_notice(db, request, background, acc)
        db.commit()
    else:
        log.info("password reset not sent: too many requests from this client address")
    return {**_FORGOT, **(shown or {})}


class ResetIn(BaseModel):
    token: str = Field(min_length=10, max_length=200)
    password: str = Field(min_length=8, max_length=200)  # the sign-up policy (SignUpIn)
    code: str = Field(default="", max_length=40)


def _bad_reset() -> errors.InvalidRequest:
    return errors.InvalidRequest("this password reset link is invalid, used or expired",
                                 next_step="Request a new link: Forgot password? on the sign-in page.",
                                 link_invalid=True)


@router.post("/password/reset")
def reset_password(body: ResetIn, request: Request, db: DB):
    """Set a new password with a reset link. With two-factor sign-in on it also takes `code`, a
    current code from the authenticator app or a recovery code: without one the reply is 403
    `mfa_required` and the link stays usable; a wrong one counts in the sign-in lockout. A locked
    account is refused, and the link stays usable. On success, in one transaction: the new
    password, the link used and every other link voided, every session ended (with the dashboard's
    one-hour org tokens), the failure count and lock cleared, an audit event and a notice email.
    Nobody is signed in: the dashboard sends the person to sign in."""
    row = db.get(StrataEmailToken, sha256(body.token))
    if row is None or row.purpose != RESET or row.used_at is not None or row.expires_at <= clock.now():
        raise _bad_reset()
    acc = db.get(StrataAccount, row.account_id)
    if acc is None or acc.verified_at is None or not has_password(acc) \
            or not secrets.compare_digest(row.bound_to or "", _reset_binding(acc)):
        raise _bad_reset()  # the email or the password changed since the link was sent
    if _locked(acc):
        raise _paused()
    how = None
    if mfa_enabled(db, acc.id):
        from .account_passkeys import has_passkey

        methods = (["totp", "recovery_code"] if totp_enabled(db, acc.id) else []) \
            + (["webauthn"] if has_passkey(db, acc.id) else [])
        code = body.code.strip()
        how = _use_code(db, request, acc, code, recovery=True) if code else None
        if how is None:
            db.rollback()
            if code:  # asking without a code first isn't a guess
                _audit(db, request, acc.id, "account.mfa_failed", result="denied", during="password_reset")
                _record_failure(db, acc.id)
            raise errors.Forbidden("wrong or already used code" if code else
                                   "two-factor authentication is on: a code is needed to reset the password",
                                   next_step="Enter the current 6-digit code from your authenticator app, or a "
                                             "recovery code. After ten wrong attempts the account pauses for 15 "
                                             "minutes.", mfa_required=True, methods=methods)
    now = clock.now()
    res = db.execute(update(StrataEmailToken)
                     .where(StrataEmailToken.token_hash == row.token_hash, StrataEmailToken.purpose == RESET,
                            StrataEmailToken.used_at.is_(None), StrataEmailToken.expires_at > now,
                            StrataEmailToken.bound_to == _reset_binding(acc))
                     .values(used_at=now).execution_options(synchronize_session=False))
    if res.rowcount != 1:  # used by a parallel request
        db.rollback()
        raise _bad_reset()
    acc.password_hash = hash_password(body.password)
    void_links(db, acc.id)  # the other reset links, and any confirmation link still out
    _end_other_sessions(db, acc.id, keep=None)  # signed out everywhere, the dashboard's org tokens too
    db.execute(delete(StrataMfaChallenge).where(StrataMfaChallenge.account_id == acc.id)
               .execution_options(synchronize_session=False))
    acc.failed_signins, acc.locked_until = 0, None
    _audit(db, request, acc.id, "account.password_reset", **({"second_factor": how} if how else {}))
    out: dict = {"reset": True}
    if how == "recovery":
        n = _recovery_used(db, request, acc)
        if n:
            out["recovery_notice"] = n
    n = _notice(request, acc.email, "Your Strata password was changed",
                f"The password of your Strata account ({acc.email}) was just reset with a link sent to this "
                "address, and every device was signed out.\n\nIf this wasn't you, reset it again right away "
                "(Forgot password? on the sign-in page) and contact support.")
    if n:
        out["notice"] = n
    db.commit()
    return out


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
    """A new organization: a control-plane tenant on the chosen plan, owned by this account. A
    Free one is refused (403, `limit_reached`) while the account already holds
    CP_MAX_FREE_ORGS_PER_ACCOUNT (4) Free organizations it created (limits.check_free_orgs)."""
    from ..api.tenancy import _new_tenant
    from ..authz import Ctx

    acc = current_account(db, authorization)
    p = _p(request)
    region = body.region or p.settings.region
    ctx = Ctx(principal_id=None, kind="system", tenant_id=None, client="strata", request_id=request.state.request_id)
    resp = _new_tenant(db, request, ctx, slug=_slug(body.name), name=body.name.strip(), region=region,
                       plan=PLANS[body.plan], admin_email=acc.email, admin_name=acc.email.split("@")[0],
                       billing_ref=None, auth_source="email", key=None,
                       created_by_account=acc.id, created_by_email=acc.email)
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
    return {**_org_view(m, t, db=db), "operation": out.get("operation")}


def _membership(db, acc: StrataAccount, tenant_id: str) -> StrataMembership:
    """The account's membership of the organization, while its principal is active: a member
    removed through the control plane's API (DELETE /v1/tenants/{id}/members/{principal}) has no
    say here either, whatever role the membership row still names."""
    m = db.scalars(select(StrataMembership).where(StrataMembership.account_id == acc.id,
                                                  StrataMembership.tenant_id == tenant_id)).first()
    p = db.get(Principal, m.principal_id) if m is not None else None
    if m is None or p is None or p.status != "active":
        raise errors.NotFound("organization not found")
    return m


@router.post("/orgs/{tenant_id}/token")
def org_token(tenant_id: str, db: DB, authorization: Auth = None):
    """A control-plane API token for this organization, valid for an hour: the dashboard's
    credential for /v1 (projects, usage, operations). Refused (403, `mfa_enrollment_required`)
    to a member without two-factor sign-in when the organization requires it."""
    from ..api.tenancy import _token_for

    acc = current_account(db, authorization)
    m = _membership(db, acc, tenant_id)
    user = db.get(Principal, m.principal_id)
    t = db.get(Tenant, tenant_id)
    if user is None or user.status != "active" or t is None or t.state in ("offboarding", "deleted"):
        raise errors.NotFound("organization not found")
    require_member_mfa(db, t.id, m.principal_id)
    # Expired dashboard tokens are tidied as new ones are issued.
    for c in db.scalars(select(Credential).where(Credential.principal_id == user.id, Credential.name == "strata",
                                                 Credential.expires_at <= clock.now())):
        db.delete(c)
    token = _token_for(db, user, "strata", ttl_s=ORG_TOKEN_TTL_S)
    # For IAM conditions (aws:MultiFactorAuthPresent, strata:MfaAge): every session of an account with
    # two-factor sign-in on passed it (mfa_challenge), when the session began.
    from ..iam.federation import note_member_token

    sess = db.get(StrataSession, sha256(_bearer(authorization)))
    note_member_token(db, token, t.id, mfa_at=sess.created_at if sess is not None and mfa_enabled(db, acc.id) else None,
                      ttl_s=ORG_TOKEN_TTL_S)
    ws = db.scalars(select(Workspace).where(Workspace.tenant_id == t.id, Workspace.is_default.is_(True))
                    .order_by(Workspace.created_at, Workspace.id)).first()  # the org's own (strata/team.py)
    db.commit()
    return {"token": token, "expires_in_s": ORG_TOKEN_TTL_S, "tenant_id": t.id, "workspace_id": ws.id if ws else None,
            "organization": _org_view(m, t, db=db)}


@router.get("/orgs/{tenant_id}/settings")
def org_settings(tenant_id: str, db: DB, authorization: Auth = None):
    acc = current_account(db, authorization)
    m = _membership(db, acc, tenant_id)
    return {"require_mfa": org_requires_mfa(db, tenant_id), "role": m.role}


class OrgSettingsIn(BaseModel):
    require_mfa: bool


@router.patch("/orgs/{tenant_id}/settings")
def update_org_settings(tenant_id: str, body: OrgSettingsIn, request: Request, db: DB, authorization: Auth = None):
    """The organization's settings (owners only, with an active principal, under the organization's
    own "Require MFA" and its IAM policies: strata:UpdateOrganization). Requiring two-factor
    sign-in needs it on the owner's own account first; turning it on ends the org tokens of members
    without it, and every other credential of theirs stops working while they're without it
    (authz.member_mfa, checked on every request)."""
    acc = current_account(db, authorization)
    m = _membership(db, acc, tenant_id)
    if m.role != "owner":
        raise errors.Forbidden("only an owner can change the organization's settings")
    # "Require MFA for members" binds the route that controls it: an owner without two-factor sign-in
    # (or whoever holds only their password) is refused here as for an org token (403,
    # mfa_enrollment_required), so the policy can't be switched off to get round it.
    require_member_mfa(db, tenant_id, m.principal_id)
    # And IAM, as PATCH /v1/tenants/{id} (tenant.update: strata:UpdateOrganization): an explicit Deny
    # or a guardrail refuses it here too.
    iam_check_member(db, request, authorization, m, "tenant.update")
    if body.require_mfa and not mfa_enabled(db, acc.id):
        raise errors.Conflict("turn on two-factor authentication for your own account first",
                              next_step="Settings, Security: add an authenticator app.")
    st = db.get(StrataOrgSettings, tenant_id)
    if st is None:
        st = StrataOrgSettings(tenant_id=tenant_id)
        db.add(st)
    st.require_mfa, st.updated_by = body.require_mfa, acc.id
    if body.require_mfa:
        for other in db.scalars(select(StrataMembership).where(StrataMembership.tenant_id == tenant_id)):
            if not mfa_enabled(db, other.account_id):
                _revoke_org_tokens(db, other.account_id, tenant_id)
    _audit(db, request, acc.id, "org.require_mfa", tenant_id=tenant_id, enabled=body.require_mfa)
    db.commit()
    return {"require_mfa": st.require_mfa, "role": m.role}
