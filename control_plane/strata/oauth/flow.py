"""End users signing in through a provider: /p/{ref}/auth/v1/authorize, /callback, grant_type=pkce.

  GET      /auth/v1/authorize?provider=google&redirect_to=…&scopes=…&code_challenge=…&code_challenge_method=S256
           → 302 to the provider. `redirect_to` must be the site URL's origin or on the allow-list
           (exact origin match); it defaults to the site URL. With `code_challenge` (S256 only) the app
           gets a code back; without one, tokens in the URL fragment, only if the project turned the
           implicit flow on.
  GET|POST /auth/v1/callback   the provider comes back here (Apple posts: response_mode=form_post)
           → 303 to redirect_to?code=… (or #access_token=… in the implicit flow), or to redirect_to with
           ?error=…&error_code=…&error_description=… when the sign-in is refused.
  POST     /auth/v1/token?grant_type=pkce  {"auth_code", "code_verifier"} → a session (dataplane.py)

The state (TM-OAUTH-1) is 256 random bits, kept as SHA-256, single use (claimed by one conditional
UPDATE), ten minutes, and bound to this project, the provider (TM-OAUTH-9: the callback uses the
state's provider, never one the request names, and an RFC 9207 `iss` that names another issuer is
refused) and redirect_to, which is checked again against the current allow-list (TM-OAUTH-3). Strata
sends the provider its own PKCE challenge where the provider supports it, and an OIDC nonce checked
in the ID token (TM-OAUTH-2, TM-OAUTH-5). The code given to the app is single use, five minutes, kept
hashed, bound to the app's challenge, and spent by a wrong verifier too.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import secrets
import time
from datetime import timedelta
from urllib.parse import parse_qs, quote, urlencode, urlsplit, urlunsplit

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import update

from ... import clock, errors, outbound
from ...api.deps import DB
from ...crypto import sha256
from ...models import StrataAuthProvider, StrataOauthState
from . import jose
from . import providers as P

router = APIRouter(prefix="/p/{ref}", tags=["strata data plane"])
log = logging.getLogger("control_plane.strata.oauth")

STATE_TTL = timedelta(minutes=10)
CODE_TTL_S = 300
UNUSABLE_PASSWORD = "oauth$"  # never matches: tokens.check_password refuses unknown formats
USER_AGENT = "strata-auth/1"
NO_STORE = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}
PLACEHOLDER_DOMAIN = "identity.invalid"  # .invalid never resolves: no one can receive mail there

# The project database's tables for identities, the app's codes and email one-time codes. Run by
# dataplane.bootstrap after its own SQL (idempotent). None of them is readable by anon or
# authenticated (the auth schema grants them nothing), and the read-only tools' role sees only the
# identities' non-secret columns.
SCHEMA_SQL = r"""
SET ROLE "{owner}";
CREATE TABLE IF NOT EXISTS auth.identities (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES auth.users ON DELETE CASCADE,
  provider text NOT NULL,
  provider_id text NOT NULL,
  email text,
  email_verified boolean NOT NULL DEFAULT false,
  identity_data jsonb NOT NULL DEFAULT '{{}}',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  last_sign_in_at timestamptz,
  UNIQUE (provider, provider_id)
);
CREATE INDEX IF NOT EXISTS identities_user_id ON auth.identities (user_id);
CREATE TABLE IF NOT EXISTS auth.flow_codes (
  code_hash text PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES auth.users ON DELETE CASCADE,
  code_challenge text NOT NULL,
  amr jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  used_at timestamptz
);
CREATE TABLE IF NOT EXISTS auth.otp_tokens (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  email text NOT NULL,
  link_hash text UNIQUE NOT NULL,
  code_hash text NOT NULL,
  create_user boolean NOT NULL DEFAULT true,
  user_data jsonb NOT NULL DEFAULT '{{}}',
  redirect_to text,
  code_challenge text,
  attempts int NOT NULL DEFAULT 0,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  used_at timestamptz
);
CREATE INDEX IF NOT EXISTS otp_tokens_email ON auth.otp_tokens (email, created_at);
REVOKE ALL ON auth.identities, auth.flow_codes, auth.otp_tokens FROM "{ro}";
GRANT SELECT (id, user_id, provider, email, email_verified, created_at, updated_at, last_sign_in_at)
  ON auth.identities TO "{ro}";
RESET ROLE;
"""


def bootstrap(backend, database: str, owner: str) -> None:
    backend._run(SCHEMA_SQL.format(owner=owner, ro=f"{owner}_readonly"), dbname=database)


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def s256(verifier: str) -> str:
    return _b64(hashlib.sha256(verifier.encode()).digest())


def _allow_private(request: Request) -> bool:
    return bool(request.app.state.platform.settings.allow_private_webhooks)


class SignInRefused(Exception):
    """Back to the app as ?error=…: `code` is a stable error_code, the message is safe to show."""

    def __init__(self, code: str, message: str, error: str = "access_denied"):
        super().__init__(message)
        self.code, self.message, self.error = code, message, error


# ---- redirect helpers ----------------------------------------------------------------------------

def with_query(url: str, params: dict) -> str:
    u = urlsplit(url)
    q = (u.query + "&" if u.query else "") + urlencode(params)
    return urlunsplit((u.scheme, u.netloc, u.path, q, u.fragment))


def with_fragment(url: str, params: dict) -> str:
    u = urlsplit(url)
    return urlunsplit((u.scheme, u.netloc, u.path, u.query, urlencode(params)))


def _go(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303, headers=NO_STORE)


# ---- authorize ----------------------------------------------------------------------------------

def provider_row(db, project_id: str, slug: str) -> StrataAuthProvider | None:
    from sqlalchemy import select

    return db.scalars(select(StrataAuthProvider).where(StrataAuthProvider.project_id == project_id,
                                                       StrataAuthProvider.provider == slug)).first()


@router.get("/auth/v1/authorize")
def authorize(ref: str, request: Request, db: DB, provider: str = "", redirect_to: str | None = None,
              scopes: str | None = None, code_challenge: str | None = None, code_challenge_method: str | None = None):
    from ..dataplane import _anon_limit, live_project
    from ..endusers import check_redirect, settings_for
    from .config import callback_url

    _anon_limit(request)
    proj = live_project(db, ref)
    slug = (provider or "").strip().lower()
    row = provider_row(db, proj.id, slug) if P.known(slug) else None
    if row is None or not row.enabled or not (row.client_id and row.secret_id):
        raise errors.InvalidRequest(f"{(slug or 'that provider')[:40]} isn't enabled for this project",
                                    next_step="Turn it on under Authentication → Sign-in providers.",
                                    error_code="provider_disabled")
    st = settings_for(db, proj)
    target = check_redirect(st, redirect_to, request) or (st.site_url or None)
    if not target:
        raise errors.InvalidRequest("there is nowhere to send the user back to",
                                    next_step="Pass redirect_to, or set the project's site URL.")
    if code_challenge:
        if (code_challenge_method or "s256").lower() != "s256":
            raise errors.InvalidRequest("only code_challenge_method=S256 is supported")
        if not (43 <= len(code_challenge) <= 128) or not all(c.isalnum() or c in "-_" for c in code_challenge):
            raise errors.InvalidRequest("code_challenge must be a base64url SHA-256 of the code verifier")
        flow = "pkce"
    elif getattr(st, "allow_implicit_flow", False):
        flow = "implicit"
    else:
        raise errors.InvalidRequest("send code_challenge and code_challenge_method=S256 (the PKCE flow)",
                                    next_step="supabase-js does this with flowType: 'pkce'. Tokens in the URL "
                                              "fragment (the implicit flow) are off for this project.")
    try:
        r = P.resolve(slug, row.config or {}, allow_private=_allow_private(request))
    except jose.ProviderUnavailable as exc:
        raise errors.Unavailable(f"the provider's configuration couldn't be read: {exc}", retry_after=5) from None
    extra = P.clean_scopes(scopes) if scopes else []
    scope = " ".join(dict.fromkeys(P.clean_scopes(r.scopes) + extra))
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(24)
    verifier = _b64(secrets.token_bytes(48))
    cb = callback_url(request, proj.id)
    db.add(StrataOauthState(state_hash=sha256(state), project_id=proj.id, provider=slug, nonce=nonce,
                            code_verifier=verifier, redirect_uri=cb, redirect_to=target, flow=flow,
                            code_challenge=code_challenge, expires_at=clock.now() + STATE_TTL))
    from sqlalchemy import delete

    db.execute(delete(StrataOauthState).where(StrataOauthState.expires_at < clock.now() - STATE_TTL)
               .execution_options(synchronize_session=False))
    db.commit()
    q = {"response_type": "code", "client_id": row.client_id, "redirect_uri": cb, "state": state}
    if scope:
        q["scope"] = scope
    if r.pkce:
        q.update(code_challenge=s256(verifier), code_challenge_method="S256")
    if r.nonce:
        q["nonce"] = nonce
    if r.response_mode:
        q["response_mode"] = r.response_mode
    q.update(r.extra_params)
    for k in r.passthrough:
        v = request.query_params.get(k)
        if v and P.PASSTHROUGH.match(v):
            q[k] = v
    sep = "&" if "?" in r.authorize_url else "?"
    # Wake the project's database now, so it is ready when the user comes back.
    try:
        from ..dataplane import _main_endpoint, _wake

        _wake(request, db, _main_endpoint(db, proj))
    except errors.ControlPlaneError:
        pass
    return RedirectResponse(r.authorize_url + sep + urlencode(q), status_code=302, headers=NO_STORE)


# ---- callback -----------------------------------------------------------------------------------

def _claim_state(db, ref: str, state: str) -> StrataOauthState | None:
    if not state or len(state) > 200:
        return None
    h = sha256(state)
    res = db.execute(update(StrataOauthState).where(StrataOauthState.state_hash == h,
                                                    StrataOauthState.project_id == ref,
                                                    StrataOauthState.consumed_at.is_(None),
                                                    StrataOauthState.expires_at > clock.now())
                     .values(consumed_at=clock.now()).execution_options(synchronize_session=False))
    db.commit()
    if res.rowcount != 1:
        return None
    return db.get(StrataOauthState, h)


@router.get("/auth/v1/callback")
async def callback_get(ref: str, request: Request, db: DB):
    return await _callback(ref, request, db, dict(request.query_params))


@router.post("/auth/v1/callback")
async def callback_post(ref: str, request: Request, db: DB):
    if "application/x-www-form-urlencoded" not in (request.headers.get("content-type") or ""):
        raise errors.InvalidRequest("the provider must post a form")
    raw = await request.body()
    if len(raw) > 64 * 1024:
        raise errors.PayloadTooLarge("the callback is too large")
    form = {k: v[0] for k, v in parse_qs(raw.decode(errors="replace")).items()}
    return await _callback(ref, request, db, form)


async def _callback(ref: str, request: Request, db, params: dict):
    from ..dataplane import _anon_limit_async
    from ..endusers import _page, redirect_allowed, settings_for

    await _anon_limit_async(request)
    st = _claim_state(db, ref, str(params.get("state") or ""))
    if st is None:
        return _page("This sign-in has expired", "<p>It may have been used already, or it took longer than ten minutes. "
                                                 "Go back to the app and sign in again.</p>", 400)
    from ..dataplane import live_project

    try:
        proj = live_project(db, ref)
    except errors.ControlPlaneError:
        return _page("This app isn't available", "<p>Try again later.</p>", 503)
    settings = settings_for(db, proj)
    # The allow-list as it is now: an origin removed since the sign-in started isn't a target.
    target = st.redirect_to if redirect_allowed(settings, st.redirect_to, request) else None
    if target is None:
        return _page("This sign-in can't finish", "<p>The app's address is no longer allowed for this project.</p>", 400)
    implicit = st.flow == "implicit"

    def fail(code: str, message: str, error: str = "access_denied"):
        p = {"error": error, "error_code": code, "error_description": message}
        return _go(with_fragment(target, p) if implicit else with_query(target, p))

    if params.get("error"):
        code = "access_denied" if params.get("error") == "access_denied" else "provider_error"
        return fail(code, str(params.get("error_description") or "the provider didn't sign the user in")[:300],
                    "access_denied" if code == "access_denied" else "server_error")
    try:
        out = finish(request, db, proj, settings, st, params)
    except SignInRefused as exc:
        return fail(exc.code, exc.message, exc.error)
    except errors.ControlPlaneError as exc:
        log.info("provider sign-in failed for project %s: %s", proj.id, exc.message)
        return fail("server_error", exc.message, "server_error")
    if implicit:
        return _go(with_fragment(target, {**{k: out[k] for k in ("access_token", "refresh_token", "expires_in",
                                                               "expires_at", "token_type")},
                                          "type": "oauth"}))
    return _go(with_query(target, {"code": out["code"]}))


def _secret(db, request: Request, proj, row: StrataAuthProvider) -> str:
    from ...crypto import read_secret

    try:
        return read_secret(db, request.app.state.platform.vault, row.secret_id, tenant_id=proj.tenant_id)
    except errors.NotFound:
        raise SignInRefused("provider_disabled", "this provider isn't configured", "server_error") from None


def client_secret(slug: str, row: StrataAuthProvider, secret: str) -> str:
    if slug != "apple":
        return secret
    cfg = row.config or {}
    try:
        return jose.apple_client_secret(p8=secret, team_id=cfg.get("team_id", ""), key_id=cfg.get("key_id", ""),
                                        client_id=row.client_id or "")
    except ValueError:
        raise SignInRefused("provider_disabled", "the Apple key isn't usable", "server_error") from None


def token_request(r: P.Resolved, *, client_id: str, secret: str, code: str, redirect_uri: str,
                  verifier: str | None, allow_private: bool) -> dict:
    form = {"grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri}
    if verifier:
        form["code_verifier"] = verifier
    headers = {"Accept": "application/json", "User-Agent": USER_AGENT}
    content = None
    if r.token_auth in ("basic", "json"):
        pair = f"{quote(client_id, safe='')}:{quote(secret, safe='')}"
        headers["Authorization"] = "Basic " + base64.b64encode(pair.encode()).decode()
        form["client_id"] = client_id
    else:
        form.update(client_id=client_id, client_secret=secret)
    data = form
    if r.token_auth == "json":
        content, data = json.dumps(form).encode(), None
        headers["Content-Type"] = "application/json"
    refused = SignInRefused("bad_code_exchange", "the provider refused the sign-in", "server_error")
    try:
        resp = outbound.request("POST", r.token_url, allow_private=allow_private, headers=headers, data=data,
                                content=content, timeout=10.0)
    except (outbound.OutboundRefused, outbound.OutboundFailed) as exc:
        log.info("token request to %s failed: %s", r.slug, exc)
        raise SignInRefused("provider_unreachable", "the provider couldn't be reached", "server_error") from None
    if resp.status_code != 200:
        raise refused
    try:
        tok = resp.json()
    except ValueError:
        tok = {k: v[0] for k, v in parse_qs(resp.content.decode(errors="replace")).items()}
    if not isinstance(tok, dict) or not (tok.get("access_token") or tok.get("id_token")):
        raise refused
    return tok


def getter(token: dict, allow_private: bool):
    access = str(token.get("access_token") or "")

    def get(url: str, headers: dict):
        try:
            return jose.get_json(url, allow_private=allow_private, headers={
                "Authorization": f"Bearer {access}", "User-Agent": USER_AGENT, **headers}, what="the provider's user API")
        except jose.ProviderUnavailable as exc:
            log.info("user API call failed: %s", exc)
            raise SignInRefused("provider_unreachable", "the provider didn't say who the user is",
                                "server_error") from None

    return get


def identify(request: Request, db, proj, st: StrataOauthState, row: StrataAuthProvider, params: dict) -> P.Profile:
    private = _allow_private(request)
    try:
        r = P.resolve(st.provider, row.config or {}, allow_private=private)
    except jose.ProviderUnavailable:
        raise SignInRefused("provider_unreachable", "the provider couldn't be reached", "server_error") from None
    iss = params.get("iss")
    if iss and r.issuer and str(iss).rstrip("/") != r.issuer.rstrip("/"):
        # RFC 9207: a response naming another issuer is a mix-up (TM-OAUTH-9).
        raise SignInRefused("issuer_mismatch", "the response came from a different provider")
    code = str(params.get("code") or "")
    if not code or len(code) > 2000:
        raise SignInRefused("no_code", "the provider sent no authorization code")
    secret = client_secret(st.provider, row, _secret(db, request, proj, row))
    tok = token_request(r, client_id=row.client_id or "", secret=secret, code=code, redirect_uri=st.redirect_uri,
                        verifier=st.code_verifier if r.pkce else None, allow_private=private)
    claims = None
    if r.protocol == "oidc":
        idt = tok.get("id_token")
        if not isinstance(idt, str):
            raise SignInRefused("bad_id_token", "the provider sent no ID token")
        try:
            claims = jose.verify_id_token(idt, jwks_uri=r.jwks_uri, audience=row.client_id or "",
                                          nonce=st.nonce if r.nonce else None, issuer_ok=r.issuer_ok,
                                          allow_private=private)
        except jose.TokenInvalid as exc:
            raise SignInRefused("bad_id_token", str(exc)) from None
        except jose.ProviderUnavailable:
            raise SignInRefused("provider_unreachable", "the provider's keys couldn't be read", "server_error") from None
    rd = P.Reader(r, tok, claims, params, getter(tok, private), row.client_id or "")
    try:
        return P.PROFILES[r.profile](rd)
    except ValueError as exc:
        raise SignInRefused("no_subject", str(exc)) from None


def finish(request: Request, db, proj, settings, st: StrataOauthState, params: dict) -> dict:
    row = provider_row(db, proj.id, st.provider)
    if row is None or not row.enabled or not (row.client_id and row.secret_id):
        raise SignInRefused("provider_disabled", "this provider was turned off")
    prof = identify(request, db, proj, st, row, params)
    from ..dataplane import _owner, _run, _session, project_db_waiting

    pdb = project_db_waiting(request, db, proj.id)
    now = int(time.time())
    amr = [{"method": "oauth", "provider": st.provider, "timestamp": now}]

    def go(conn):
        user = link_user(conn, settings, st.provider, prof)
        if st.flow == "implicit":
            return _session(pdb, conn, user, aal="aal1", amr=amr)
        return {"code": issue_code(conn, user["id"], st.code_challenge, amr)}

    out = _run(pdb, _owner(pdb), go)
    if isinstance(out, SignInRefused):
        raise out
    return out


# ---- users and identities -----------------------------------------------------------------------

def issue_code(conn, user_id, challenge: str, amr: list) -> str:
    code = secrets.token_urlsafe(32)
    conn.execute("DELETE FROM auth.flow_codes WHERE expires_at < now() - interval '1 day'")
    conn.execute("INSERT INTO auth.flow_codes (code_hash, user_id, code_challenge, amr, expires_at) VALUES "
                 "(%s, %s, %s, %s, now() + make_interval(secs => %s))",
                 (sha256(code), user_id, challenge, json.dumps(amr), CODE_TTL_S))
    return code


def claim_unconfirmed(conn, user_id) -> None:
    """The mailbox's owner has just proven it (a provider-verified email, a magic link) for a user
    still waiting for confirmation. That pending sign-up's password was chosen by whoever typed the
    address, who may not own it: the user is confirmed without it, its outstanding confirmation
    links stop working, identities that arrived on an email no provider vouched for are unlinked,
    and any session ends (TM-OAUTH-4)."""
    conn.execute("UPDATE auth.users SET email_confirmed_at = now(), encrypted_password = %s, signed_out_at = now() "
                 "WHERE id = %s AND email_confirmed_at IS NULL", (UNUSABLE_PASSWORD, user_id))
    conn.execute("UPDATE auth.email_tokens SET used_at = now() WHERE user_id = %s AND used_at IS NULL", (user_id,))
    conn.execute("DELETE FROM auth.identities WHERE user_id = %s AND NOT email_verified", (user_id,))
    conn.execute("UPDATE auth.refresh_tokens SET revoked = true WHERE user_id = %s AND NOT revoked", (user_id,))


def signs_in_with_sso(conn, user_id) -> bool:
    """The user has a SAML identity (strata/saml/routes.py)."""
    if conn.execute("SELECT to_regclass('auth.saml_identities')").fetchone()[0] is None:
        return False
    return conn.execute("SELECT 1 FROM auth.saml_identities WHERE user_id = %s LIMIT 1", (user_id,)).fetchone() is not None


def _identity_data(prof: P.Profile) -> dict:
    d = {"sub": prof.subject, "email": prof.email, "email_verified": prof.email_verified, "name": prof.name,
         "full_name": prof.name, "avatar_url": prof.avatar, "picture": prof.avatar, "provider_id": prof.subject,
         **{k: v for k, v in (prof.extra or {}).items() if v is not None}}
    return {k: v for k, v in d.items() if v is not None}


def link_user(conn, settings, provider: str, prof: P.Profile) -> dict:
    """Find or create the user for this provider identity (the rules in strata/oauth/__init__.py)."""
    from ..dataplane import _fetch_user

    data = _identity_data(prof)
    row = conn.execute("SELECT user_id FROM auth.identities WHERE provider = %s AND provider_id = %s FOR UPDATE",
                       (provider, prof.subject)).fetchone()
    if row is not None:
        conn.execute("UPDATE auth.identities SET email = %s, email_verified = email_verified OR %s, identity_data = %s, "
                     "updated_at = now(), last_sign_in_at = now() WHERE provider = %s AND provider_id = %s",
                     (prof.email, prof.email_verified, json.dumps(data), provider, prof.subject))
        conn.execute("UPDATE auth.users SET last_sign_in_at = now() WHERE id = %s", (row[0],))
        user = _fetch_user(conn, "id = %s", row[0])
        if user is None:
            raise SignInRefused("user_not_found", "this user no longer exists")
        return user
    email = prof.email if prof.email_verified else None
    if email:
        user = _fetch_user(conn, "email = %s", email)
        if user is not None and signs_in_with_sso(conn, user["id"]):
            # TM-IDENTITY-3: a user of the company's identity provider (SAML) keeps signing in there; a
            # provider's verified email (perhaps kept after offboarding) would skip the IdP's MFA and
            # offboarding. The same rule as magic links (strata/oauth/otp.py).
            raise SignInRefused("sso_required", "this account signs in with single sign-on: sign in through "
                                                "your organization's identity provider")
        if user is not None:
            conn.execute("SELECT 1 FROM auth.users WHERE id = %s FOR UPDATE", (user["id"],))
            if user.get("email_confirmed_at") is None:
                claim_unconfirmed(conn, user["id"])
        else:
            conn.execute("INSERT INTO auth.users (email, encrypted_password, raw_user_meta_data, email_confirmed_at) "
                         "VALUES (%s, %s, %s, now())", (email, UNUSABLE_PASSWORD, json.dumps(_meta(data))))
            user = _fetch_user(conn, "email = %s", email)
        verified = True
    else:
        # An email the provider doesn't vouch for (or none at all) never reaches an existing user,
        # and a project that requires confirmed emails doesn't get a user from it.
        if getattr(settings, "confirm_email", True):
            raise SignInRefused("provider_email_not_verified",
                                "the provider didn't share a verified email address, and this app requires one")
        email = prof.email or f"{_label(provider)}.{hashlib.sha256(prof.subject.encode()).hexdigest()[:24]}@" \
                              f"{PLACEHOLDER_DOMAIN}"
        if _fetch_user(conn, "email = %s", email) is not None:
            raise SignInRefused("email_exists", "an account with this email already exists: sign in the way you did "
                                                "before (the provider didn't confirm the email, so it can't be linked)")
        conn.execute("INSERT INTO auth.users (email, encrypted_password, raw_user_meta_data) VALUES (%s, %s, %s)",
                     (email, UNUSABLE_PASSWORD, json.dumps(_meta(data))))
        user = _fetch_user(conn, "email = %s", email)
        verified = False
    conn.execute("INSERT INTO auth.identities (user_id, provider, provider_id, email, email_verified, identity_data, "
                 "last_sign_in_at) VALUES (%s, %s, %s, %s, %s, %s, now())",
                 (user["id"], provider, prof.subject, prof.email, verified, json.dumps(data)))
    conn.execute("UPDATE auth.users SET last_sign_in_at = now() WHERE id = %s", (user["id"],))
    return _fetch_user(conn, "id = %s", user["id"])


def _label(provider: str) -> str:
    return "".join(c if c.isalnum() else "-" for c in provider)[:40]


def _meta(data: dict) -> dict:
    return {k: data[k] for k in ("name", "full_name", "avatar_url", "picture") if data.get(k)}


def identities_of(conn, user_id) -> list[dict]:
    rows = conn.execute("SELECT id, provider, provider_id, email, email_verified, identity_data, created_at, "
                        "last_sign_in_at, updated_at FROM auth.identities WHERE user_id = %s ORDER BY created_at",
                        (user_id,)).fetchall()
    return [{"id": str(r[0]), "identity_id": str(r[0]), "user_id": str(user_id), "provider": r[1],
             "identity_data": {**(r[5] or {}), "email": r[3]}, "email": r[3], "email_verified": r[4],
             "created_at": r[6].isoformat(), "last_sign_in_at": r[7].isoformat() if r[7] else None,
             "updated_at": r[8].isoformat()} for r in rows]


# ---- the app's code exchange ----------------------------------------------------------------------

def pkce_grant(pdb, conn, body: dict):
    """POST /auth/v1/token?grant_type=pkce: the code from the redirect and the verifier the app kept.
    A wrong verifier spends the code too, so it can't be tried again (TM-OAUTH-2)."""
    from ..dataplane import _fetch_user, _session

    code, verifier = str(body.get("auth_code") or body.get("code") or ""), str(body.get("code_verifier") or "")
    bad = errors.InvalidRequest("invalid or expired code, or the code_verifier doesn't match",
                                next_step="Start the sign-in again.", error_code="bad_code_verifier")
    if not code or len(code) > 200 or not (43 <= len(verifier) <= 128):
        return bad
    row = conn.execute("UPDATE auth.flow_codes SET used_at = now() WHERE code_hash = %s AND used_at IS NULL "
                       "AND expires_at > now() RETURNING user_id, code_challenge, amr", (sha256(code),)).fetchone()
    if row is None or not hmac.compare_digest(s256(verifier), row[1] or ""):
        return bad  # committed (the code is spent), then raised
    user = _fetch_user(conn, "id = %s", row[0])
    if user is None:
        return bad
    amr = row[2] if isinstance(row[2], list) else None
    return _session(pdb, conn, user, aal="aal1", amr=amr)
