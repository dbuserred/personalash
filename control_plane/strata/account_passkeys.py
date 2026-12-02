"""Passkeys for Strata console accounts.

  * Settings, Security: GET /strata/v1/account/passkeys; adding one (POST /account/passkeys/options
    with the password, and a current second factor when one is on, then POST /account/passkeys);
    renaming (PATCH) and removing (DELETE, re-authenticated the same way).
  * Signing in: POST /strata/v1/signin/passkey/options and /signin/passkey. Without `challenge`, a
    usernameless sign-in (the browser offers the account's passkeys); a passkey with user
    verification is both factors, so it gives a session at once. With the `challenge` of a password
    (or GitHub) sign-in, it is the second step instead of a TOTP code.
  * Re-authentication for sensitive changes: POST /account/passkeys/reauth/options and
    /account/passkeys/reauth answer a five-minute, single-use `pkr_` code that goes in the `code`
    field of the request it is for (turning off TOTP, changing the password or the email, removing
    a passkey).

A console passkey always requires user verification (PIN or biometrics), so it counts as two-factor
authentication, including for organizations that require it of members. The RP ID is CP_PUBLIC_URL's
host and the origin CP_PUBLIC_URL's (without it, in local development, the request's own).
"""
from __future__ import annotations

from datetime import timedelta
from urllib.parse import urlsplit

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select, update

from .. import clock, errors
from ..api.deps import DB
from ..crypto import sha256
from ..models import StrataAccount, StrataAccountPasskey, StrataMfaChallenge, StrataWebauthnChallenge
from . import webauthn_core as wa
from .accounts import (Auth, _account_view, _audit, _bearer, _end_other_sessions, _locked, _paused, _reauth,
                       _record_failure, _revoke_org_tokens, _signed_in, _wrong, current_account, mfa_enabled)

router = APIRouter(prefix="/strata/v1", tags=["strata"])

TTL = timedelta(seconds=wa.CHALLENGE_TTL_S)
MAX_PASSKEYS = 10


def rp(request: Request) -> tuple[str, list[str]]:
    public = request.app.state.platform.settings.public_url.rstrip("/")
    base = public or str(request.base_url).rstrip("/")
    u = urlsplit(base)
    return (u.hostname or "localhost").lower(), [f"{u.scheme}://{u.netloc}".lower()]


def has_passkey(db, account_id: str) -> bool:
    return db.scalar(select(func.count()).select_from(StrataAccountPasskey)
                     .where(StrataAccountPasskey.account_id == account_id)) > 0


def _view(p: StrataAccountPasskey) -> dict:
    return {"id": p.id, "name": p.name, "aaguid": p.aaguid, "backed_up": p.backed_up, "transports": p.transports or [],
            "created_at": p.created_at.isoformat(), "last_used_at": p.last_used_at.isoformat() if p.last_used_at else None}


def _new_challenge(db, purpose: str, account_id: str | None, ref: str | None = None) -> bytes:
    c = wa.new_challenge()
    db.execute(StrataWebauthnChallenge.__table__.delete().where(StrataWebauthnChallenge.expires_at <= clock.now()))
    db.add(StrataWebauthnChallenge(token_hash=wa.challenge_hash(c), purpose=purpose, account_id=account_id,
                                   ref=ref, expires_at=clock.now() + TTL))
    return c


def _use_challenge(db, cred: dict, purpose: str) -> tuple[bytes, StrataWebauthnChallenge] | None:
    """Claim the challenge the credential signed (one conditional UPDATE: used once even when sent
    twice at once). Committed before the signature is checked."""
    c = wa.client_challenge(cred)
    if not c:
        return None
    h = wa.challenge_hash(c)
    res = db.execute(update(StrataWebauthnChallenge)
                     .where(StrataWebauthnChallenge.token_hash == h, StrataWebauthnChallenge.purpose == purpose,
                            StrataWebauthnChallenge.used_at.is_(None), StrataWebauthnChallenge.expires_at > clock.now())
                     .values(used_at=clock.now()).execution_options(synchronize_session=False))
    if res.rowcount != 1:
        db.rollback()
        return None
    row = db.get(StrataWebauthnChallenge, h)
    db.commit()
    return c, row


def _assert(db, request: Request, cred: dict, purpose: str, account_id: str | None = None) -> StrataAccountPasskey:
    """Check an assertion for a challenge of `purpose` (for `account_id`'s passkeys when given)."""
    rp_id, origins = rp(request)
    claimed = _use_challenge(db, cred, purpose)
    if claimed is None:
        raise wa.rejected()
    challenge, row = claimed
    rid = wa.raw_id(cred)
    pk = db.scalars(select(StrataAccountPasskey).where(StrataAccountPasskey.credential_id == wa.b64u(rid))).first() \
        if rid else None
    want = account_id or row.account_id
    if pk is None or (want and pk.account_id != want):
        if want:
            _record_failure(db, want)
        raise wa.rejected()
    uh = wa.user_handle(cred)
    if uh is not None and wa.b64u(uh) != pk.user_handle:
        raise wa.rejected()
    try:
        v = wa.verify_authentication(cred, challenge=challenge, rp_id=rp_id, origins=origins,
                                     public_key=wa.unb64u(pk.public_key), sign_count=pk.sign_count, require_uv=True)
    except errors.ControlPlaneError:
        _audit(db, request, pk.account_id, "account.passkey_failed", result="denied", during=purpose)
        _record_failure(db, pk.account_id)
        raise
    pk.sign_count, pk.last_used_at, pk.backed_up = v["sign_count"], clock.now(), v["backed_up"]
    return pk


class ReauthIn(BaseModel):
    password: str = Field(default="", max_length=200)
    code: str = Field(default="", max_length=200)


class CredentialIn(BaseModel):
    credential: dict
    name: str | None = Field(default=None, max_length=100)


# ---- Settings, Security --------------------------------------------------------------------------------

@router.get("/account/passkeys")
def list_passkeys(db: DB, authorization: Auth = None):
    acc = current_account(db, authorization)
    rows = db.scalars(select(StrataAccountPasskey).where(StrataAccountPasskey.account_id == acc.id)
                      .order_by(StrataAccountPasskey.created_at)).all()
    return {"passkeys": [_view(p) for p in rows], "rp_id": None}


@router.post("/account/passkeys/options")
def register_options(body: ReauthIn, request: Request, db: DB, authorization: Auth = None):
    """Start adding a passkey: needs the password, and a current second factor when one is on (a
    stolen session alone can't add the thief's passkey)."""
    acc = current_account(db, authorization)
    out = _reauth(db, request, acc, body.password, body.code, authorization=authorization)
    mine = db.scalars(select(StrataAccountPasskey).where(StrataAccountPasskey.account_id == acc.id)).all()
    if len(mine) >= MAX_PASSKEYS:
        raise errors.Conflict(f"an account can have at most {MAX_PASSKEYS} passkeys",
                              next_step="Remove one you no longer use.")
    handle = mine[0].user_handle if mine else wa.b64u(wa.new_user_handle())
    rp_id, _ = rp(request)
    opts = wa.registration_options(rp_id=rp_id, rp_name="Strata", user_handle=wa.unb64u(handle),
                                   user_name=acc.email, display_name=acc.email,
                                   exclude=[wa.unb64u(p.credential_id) for p in mine], require_uv=True,
                                   challenge=_new_challenge(db, "register", acc.id, ref=handle))
    db.commit()
    return {**opts, **({"notice": out["notice"]} if out.get("notice") else {})}


@router.post("/account/passkeys", status_code=201)
def register(body: CredentialIn, request: Request, db: DB, authorization: Auth = None):
    acc = current_account(db, authorization)
    cred = wa.parse_credential(body.credential)
    claimed = _use_challenge(db, cred, "register")
    if claimed is None or claimed[1].account_id != acc.id:
        raise wa.rejected()
    challenge, row = claimed
    rp_id, origins = rp(request)
    v = wa.verify_registration(cred, challenge=challenge, rp_id=rp_id, origins=origins, require_uv=True)
    cid = wa.b64u(v["credential_id"])
    if db.scalars(select(StrataAccountPasskey).where(StrataAccountPasskey.credential_id == cid)).first():
        raise errors.Conflict("this passkey is already registered")
    first = not mfa_enabled(db, acc.id)
    p = StrataAccountPasskey(account_id=acc.id, credential_id=cid, public_key=wa.b64u(v["public_key"]),
                             sign_count=v["sign_count"], aaguid=v["aaguid"], transports=wa.transports(cred),
                             backed_up=v["backed_up"], user_handle=row.ref,
                             name=(body.name or "").strip()[:100] or "Passkey")
    db.add(p)
    if first:
        # Two-factor sign-in is on from now: sessions from before it don't carry on.
        _end_other_sessions(db, acc.id, keep=_bearer(authorization))
    _audit(db, request, acc.id, "account.passkey_add", passkey_id=p.id, aaguid=v["aaguid"])
    db.commit()
    return _view(p)


class RenameIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)


@router.patch("/account/passkeys/{passkey_id}")
def rename(passkey_id: str, body: RenameIn, db: DB, authorization: Auth = None):
    acc = current_account(db, authorization)
    p = db.get(StrataAccountPasskey, passkey_id)
    if p is None or p.account_id != acc.id:
        raise errors.NotFound("passkey not found")
    p.name = body.name.strip()[:100] or p.name
    db.commit()
    return _view(p)


@router.delete("/account/passkeys/{passkey_id}")
def remove(passkey_id: str, body: ReauthIn, request: Request, db: DB, authorization: Auth = None):
    """Remove a passkey: the password and a second factor (a code, or a `pkr_` code from another
    passkey or this one). Org tokens end; an organization that requires two-factor authentication
    stops letting the account in if this was its last factor."""
    acc = current_account(db, authorization)
    p = db.get(StrataAccountPasskey, passkey_id)
    if p is None or p.account_id != acc.id:
        raise errors.NotFound("passkey not found")
    out = _reauth(db, request, acc, body.password, body.code, authorization=authorization)
    db.delete(p)
    _revoke_org_tokens(db, acc.id)
    _audit(db, request, acc.id, "account.passkey_remove", passkey_id=passkey_id)
    db.commit()
    return {"id": passkey_id, "deleted": True, **out}


@router.post("/account/passkeys/reauth/options")
def reauth_options(request: Request, db: DB, authorization: Auth = None):
    acc = current_account(db, authorization)
    mine = db.scalars(select(StrataAccountPasskey).where(StrataAccountPasskey.account_id == acc.id)).all()
    if not mine:
        raise errors.Conflict("this account has no passkey")
    rp_id, _ = rp(request)
    opts = wa.authentication_options(rp_id=rp_id, allow=[(wa.unb64u(p.credential_id), p.transports) for p in mine],
                                     require_uv=True, challenge=_new_challenge(db, "reauth", acc.id))
    db.commit()
    return opts


@router.post("/account/passkeys/reauth")
def reauth(body: CredentialIn, request: Request, db: DB, authorization: Auth = None):
    acc = current_account(db, authorization)
    if _locked(acc):
        raise _paused()
    _assert(db, request, wa.parse_credential(body.credential), "reauth", acc.id)
    import secrets

    code = "pkr_" + secrets.token_urlsafe(24)  # fits the 40-character `code` fields
    db.add(StrataWebauthnChallenge(token_hash=sha256(code), purpose="reauth_ok", account_id=acc.id,
                                   expires_at=clock.now() + TTL))
    db.commit()
    return {"code": code, "expires_in_s": int(TTL.total_seconds())}


def use_reauth_code(db, account_id: str, code: str) -> bool:
    """Spend a `pkr_` code (accounts._use_code calls this): once, for its account, within five minutes."""
    res = db.execute(update(StrataWebauthnChallenge)
                     .where(StrataWebauthnChallenge.token_hash == sha256(code),
                            StrataWebauthnChallenge.purpose == "reauth_ok",
                            StrataWebauthnChallenge.account_id == account_id,
                            StrataWebauthnChallenge.used_at.is_(None), StrataWebauthnChallenge.expires_at > clock.now())
                     .values(used_at=clock.now()).execution_options(synchronize_session=False))
    return res.rowcount == 1


# ---- signing in ----------------------------------------------------------------------------------------

class SignInOptionsIn(BaseModel):
    challenge: str | None = Field(default=None, max_length=200)


def _mfa_challenge(db, token: str | None) -> StrataMfaChallenge | None:
    if not token:
        return None
    ch = db.get(StrataMfaChallenge, sha256(token))
    if ch is None or ch.used_at is not None or ch.expires_at <= clock.now():
        raise errors.Unauthorized("this sign-in has expired", next_step="Sign in again with your email and password.")
    return ch


@router.post("/signin/passkey/options")
def signin_options(body: SignInOptionsIn, request: Request, db: DB):
    from .dataplane import _anon_limit

    _anon_limit(request)
    rp_id, _ = rp(request)
    ch = _mfa_challenge(db, body.challenge)
    allow = []
    if ch is not None:
        allow = [(wa.unb64u(p.credential_id), p.transports) for p in db.scalars(
            select(StrataAccountPasskey).where(StrataAccountPasskey.account_id == ch.account_id))]
    opts = wa.authentication_options(rp_id=rp_id, allow=allow, require_uv=True,
                                     challenge=_new_challenge(db, "second" if ch else "signin",
                                                              ch.account_id if ch else None,
                                                              ref=ch.token_hash if ch else None))
    db.commit()
    return opts


class SignInIn(BaseModel):
    credential: dict
    challenge: str | None = Field(default=None, max_length=200)


@router.post("/signin/passkey")
def signin(body: SignInIn, request: Request, db: DB):
    """A session for a passkey: usernameless, or as the second step of a password sign-in."""
    from .dataplane import _anon_limit

    _anon_limit(request)
    cred = wa.parse_credential(body.credential)
    ch = _mfa_challenge(db, body.challenge)
    if ch is not None:
        acc = db.get(StrataAccount, ch.account_id)
        if acc is None or acc.verified_at is None:
            raise wa.rejected()
        if _locked(acc):
            raise errors.Unauthorized("too many wrong attempts: signing in to this account is paused for 15 minutes",
                                      next_step="Wait, then sign in again.")
        c = wa.client_challenge(cred)
        row = db.get(StrataWebauthnChallenge, wa.challenge_hash(c)) if c else None
        if row is None or row.ref != ch.token_hash:
            raise wa.rejected()
        pk = _assert(db, request, cred, "second", acc.id)
        res = db.execute(update(StrataMfaChallenge)
                         .where(StrataMfaChallenge.token_hash == ch.token_hash, StrataMfaChallenge.used_at.is_(None),
                                StrataMfaChallenge.expires_at > clock.now())
                         .values(used_at=clock.now()).execution_options(synchronize_session=False))
        if res.rowcount != 1:
            db.rollback()
            raise errors.Unauthorized("this sign-in has expired", next_step="Sign in again.")
    else:
        pk = _assert(db, request, cred, "signin")
        acc = db.get(StrataAccount, pk.account_id)
        if acc is None or acc.verified_at is None or _locked(acc):
            db.rollback()
            raise _wrong() if acc is None else errors.Unauthorized(
                "signing in to this account is paused for a while after too many failed attempts",
                next_step="Wait, then try again.")
    out = _signed_in(db, acc)
    if out is None:
        db.rollback()
        raise wa.rejected()
    _audit(db, request, acc.id, "account.signin_passkey", passkey_id=pk.id, second_step=ch is not None)
    db.commit()
    return {**out, "account": _account_view(db, acc)}
