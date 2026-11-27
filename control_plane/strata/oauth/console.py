"""/strata/v1/google: "Continue with Google" for Strata console accounts.

  GET  /strata/v1/google/config     {"signin": bool}: the button shows only when the operator set
                                    CP_GOOGLE_CLIENT_ID and CP_GOOGLE_CLIENT_SECRET
  POST /strata/v1/google/signin     Google's authorize URL (state, nonce and PKCE; ten minutes, single use)
  POST /strata/v1/google/callback   {"state", "code"} from /dashboard/google/callback: a session, or
                                    the second-step challenge when the account has MFA on

The same rules as GitHub sign-in (strata/github/routes.py): the ID token is validated (RS256,
issuer, audience, expiry, nonce: strata/oauth/jose.py); Google's `email_verified` must be true to
reach an account by email; an account linked to one Google user can't be taken by another; an
unconfirmed sign-up with that address is claimed (confirmed, its password and links voided:
TM-GITHUB-8); a locked account stays locked, and an account with two-factor sign-in gets the same
second step as after a password (accounts.mfa_challenge).
"""
from __future__ import annotations

from fastapi import APIRouter, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import select, update

from ... import clock, errors
from ...api.deps import DB
from ...models import StrataAccount, StrataEmailToken, StrataGoogleIdentity
from . import jose
from . import providers as P

router = APIRouter(prefix="/strata/v1", tags=["strata"])
KIND = "strata-google"          # LoginState.kind (sso.py's states)
UNUSABLE_PASSWORD = "google$"   # never matches: tokens.check_password refuses unknown formats


def configured(settings) -> bool:
    return bool(settings.google_client_id and settings.google_client_secret)


def _settings(request: Request):
    return request.app.state.platform.settings


def _callback_url(request: Request) -> str:
    base = _settings(request).public_url.rstrip("/") or str(request.base_url).rstrip("/")
    return f"{base}/dashboard/google/callback"


@router.get("/google/config")
def google_config(request: Request):
    return {"signin": configured(_settings(request))}


@router.post("/google/signin")
def google_signin(request: Request, response: Response, db: DB):
    from urllib.parse import urlencode

    from ...sso import STATE_TTL_S, _new_state
    from ..accounts import bind_signin

    s = _settings(request)
    if not configured(s):
        raise errors.Unsupported("signing in with Google isn't set up on this server",
                                 next_step="Sign in with your email and password.")
    st, challenge = _new_state(db, kind=KIND, tenant_id=None, redirect_uri=_callback_url(request))
    db.commit()
    bind_signin(request, response, "google", st.state, STATE_TTL_S)
    q = {"response_type": "code", "client_id": s.google_client_id, "redirect_uri": st.redirect_uri,
         "scope": "openid email profile", "state": st.state, "nonce": st.nonce, "code_challenge": challenge,
         "code_challenge_method": "S256", "prompt": "select_account"}
    return {"authorization_url": P.GOOGLE.authorize_url + "?" + urlencode(q), "expires_in": STATE_TTL_S}


class CallbackIn(BaseModel):
    state: str = Field(min_length=10, max_length=200)
    code: str | None = Field(default=None, max_length=2000)


def _identity(request: Request, st, code: str) -> dict:
    from .flow import token_request

    s = _settings(request)
    r = P.resolve("google", {}, allow_private=False)
    try:
        tok = token_request(r, client_id=s.google_client_id, secret=s.google_client_secret, code=code,
                            redirect_uri=st.redirect_uri, verifier=st.code_verifier, allow_private=False)
    except Exception as exc:  # noqa: BLE001 - SignInRefused
        raise errors.Unauthorized(getattr(exc, "message", "Google refused the sign-in"),
                                  next_step="Start again.") from None
    try:
        return jose.verify_id_token(str(tok.get("id_token") or ""), jwks_uri=r.jwks_uri, audience=s.google_client_id,
                                    nonce=st.nonce, issuer_ok=r.issuer_ok, allow_private=False)
    except jose.TokenInvalid as exc:
        raise errors.Unauthorized(str(exc), next_step="Start again.") from None
    except jose.ProviderUnavailable:
        raise errors.Unavailable("Google's keys couldn't be read", retry_after=5) from None


def _account(db, claims: dict) -> StrataAccount:
    sub = str(claims.get("sub") or "")[:255]
    email = str(claims.get("email") or "").strip().lower()
    ident = db.get(StrataGoogleIdentity, sub)
    acc = db.get(StrataAccount, ident.account_id) if ident is not None else None
    if acc is not None:
        ident.email = email or ident.email
        return acc
    if claims.get("email_verified") is not True or not email or len(email) > 320 or "@" not in email:
        raise errors.Forbidden("your Google account has no verified email",
                               next_step="Sign in with your email and password.")
    acc = db.scalars(select(StrataAccount).where(StrataAccount.email == email)).first()
    if acc is None:
        acc = StrataAccount(email=email, password_hash=UNUSABLE_PASSWORD, verified_at=clock.now())
        db.add(acc)
        db.flush()
    else:
        other = db.scalars(select(StrataGoogleIdentity).where(StrataGoogleIdentity.account_id == acc.id)).first()
        if other is not None:
            raise errors.Forbidden("this Strata account is linked to a different Google account",
                                   next_step="Sign in with that Google account, or with your email and password.")
        if acc.verified_at is None:
            # TM-GITHUB-8, as for GitHub: the pending sign-up's password may be a squatter's.
            acc.password_hash, acc.verified_at = UNUSABLE_PASSWORD, clock.now()
            acc.failed_signins, acc.locked_until = 0, None
            db.execute(update(StrataEmailToken).where(StrataEmailToken.account_id == acc.id,
                                                      StrataEmailToken.used_at.is_(None))
                       .values(used_at=clock.now()).execution_options(synchronize_session=False))
    if ident is not None:
        db.delete(ident)
        db.flush()
    db.add(StrataGoogleIdentity(google_sub=sub, account_id=acc.id, email=email))
    return acc


@router.post("/google/callback")
def google_callback(body: CallbackIn, request: Request, response: Response, db: DB):
    from ...sso import consume_state
    from ..accounts import _account_view, _new_session, check_signin_binding
    from ..github.routes import mfa_gate

    if not configured(_settings(request)):
        raise errors.Unsupported("signing in with Google isn't set up on this server")
    check_signin_binding(request, response, "google", body.state)  # TM-IDENTITY-2: no login CSRF
    st = consume_state(db, body.state, KIND)
    db.commit()  # the state is used up whatever happens next
    if not body.code:
        raise errors.Unauthorized("Google didn't send an authorization code", next_step="Start again.")
    claims = _identity(request, st, body.code)
    acc = _account(db, claims)
    challenge = mfa_gate(db, acc)
    if challenge is not None:
        db.commit()
        return challenge
    session = _new_session(db, acc)
    db.commit()
    return {"session": session, "account": _account_view(db, acc), "via": "google"}
