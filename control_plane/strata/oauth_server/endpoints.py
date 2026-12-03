"""The OAuth server's back-channel endpoints, under /p/{ref}/auth/v1/oauth:

  POST /token       authorization_code (+ code_verifier), refresh_token (rotation; a replay revokes
                    the grant), client_credentials (confidential clients, the project's own scopes,
                    no user). Client authentication: client_secret_basic, client_secret_post, or none
                    (public clients, which must use PKCE). No implicit or password grant.
  POST /revoke      RFC 7009: an access or refresh token of the calling client ends its grant
  POST /introspect  RFC 7662, for confidential clients, about tokens issued to them
  GET|POST /userinfo  OIDC: the user behind an access token with `openid`
  POST /register    RFC 7591 dynamic registration: off by default; public clients with PKCE only,
                    the built-in scopes only, rate-limited, marked "dynamic" for review
  GET|DELETE /grants  the signed-in user's own consents (their session, not an app's token)

Errors are RFC 6749's {"error", "error_description"}, never cached.
"""
from __future__ import annotations

import base64
import hmac
import json
import logging
import re
import secrets
import time
from urllib.parse import parse_qs, unquote, urlsplit

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy import select

from ... import errors
from ...api.deps import DB
from ...crypto import sha256
from ...models import StrataOauthClient
from . import issue, keys
from .common import (NO_STORE, OAuthError, app_scopes, base_url, issuer, require_enabled, resources, split_scope,
                     supported_scopes)

router = APIRouter(prefix="/p/{ref}/auth/v1/oauth", tags=["strata oauth server"])
log = logging.getLogger("control_plane.strata.oauth_server")

VERIFIER = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")
DYNAMIC_SCOPES = ("openid", "email", "profile", "offline_access", "mcp")
MAX_DYNAMIC_CLIENTS = 100       # per project, whatever the plan (TM-OAUTHSRV-11)
DCR_BURST, DCR_REFILL = 5, 1 / 120.0   # registrations per address: 5, then one every two minutes


# ---- helpers ------------------------------------------------------------------------------------------

async def read_form(request: Request) -> dict:
    raw = await request.body()
    if len(raw) > 64 * 1024:
        raise OAuthError("invalid_request", "the request is too large")
    ctype = request.headers.get("content-type") or ""
    if "application/json" in ctype:
        try:
            body = json.loads(raw or b"{}")
        except json.JSONDecodeError:
            raise OAuthError("invalid_request", "the body isn't valid JSON") from None
        if not isinstance(body, dict):
            raise OAuthError("invalid_request", "send a form")
        return {k: v for k, v in body.items() if isinstance(v, str)}
    out = {}
    for k, v in parse_qs(raw.decode(errors="replace"), keep_blank_values=True).items():
        if len(v) > 1:
            raise OAuthError("invalid_request", f"{k[:40]} is repeated")  # RFC 6749 §3.2
        out[k] = v[0]
    return out


def _project_sync(request: Request, db, ref: str):
    """For sync endpoints (they run in a worker thread, so the limiter may block)."""
    from ..dataplane import _anon_limit

    _anon_limit(request)
    return _live(db, ref)


async def _project(request: Request, db, ref: str):
    """The project and its OAuth server, after the per-address limit (off the event loop,
    TM-VALKEY-6)."""
    from ..dataplane import _anon_limit_async

    await _anon_limit_async(request)
    return _live(db, ref)


def _live(db, ref: str):
    from ..dataplane import live_project

    try:
        proj = live_project(db, ref)
        srv = require_enabled(db, proj)
    except errors.NotFound:
        raise OAuthError("invalid_request", "this project has no OAuth server", 404) from None
    except errors.Unavailable as exc:
        raise OAuthError("temporarily_unavailable", exc.message, 503) from None
    return proj, srv


def client_of(db, proj, client_id: str | None) -> StrataOauthClient | None:
    if not client_id or len(client_id) > 40:
        return None
    c = db.get(StrataOauthClient, client_id)
    return c if c is not None and c.project_id == proj.id else None


def authenticate_client(request: Request, db, proj, form: dict) -> StrataOauthClient:
    """client_secret_basic, client_secret_post, or none (a public client: client_id only)."""
    basic_id = basic_secret = None
    auth = request.headers.get("authorization") or ""
    if auth.lower().startswith("basic "):
        try:
            pair = base64.b64decode(auth[6:].strip(), validate=True).decode()
            basic_id, _, basic_secret = pair.partition(":")
            basic_id, basic_secret = unquote(basic_id), unquote(basic_secret)
        except (ValueError, UnicodeDecodeError):
            raise OAuthError("invalid_client", "malformed Basic credentials", 401,
                             {"WWW-Authenticate": 'Basic realm="oauth"'}) from None
        if form.get("client_secret") or (form.get("client_id") and form["client_id"] != basic_id):
            raise OAuthError("invalid_request", "use one client authentication method")
    cid = basic_id or form.get("client_id")
    secret = basic_secret if basic_id else form.get("client_secret")
    hdr = {"WWW-Authenticate": 'Basic realm="oauth"'} if basic_id else {}
    client = client_of(db, proj, cid)
    if client is None:
        raise OAuthError("invalid_client", "unknown client", 401, hdr)
    if client.client_type == "confidential":
        # Constant time, against the SHA-256 of a 256-bit secret (TM-OAUTHSRV-12).
        if not secret or not client.secret_hash or not hmac.compare_digest(sha256(secret), client.secret_hash):
            raise OAuthError("invalid_client", "client authentication failed", 401, hdr)
    elif secret:
        raise OAuthError("invalid_client", "this is a public client: it has no secret", 401, hdr)
    return client


def _pg(request, db, ref):
    from ..dataplane import project_db_waiting

    try:
        return project_db_waiting(request, db, ref)
    except errors.Unavailable as exc:
        raise OAuthError("temporarily_unavailable", exc.message, 503) from None


def _run(pdb, fn):
    from ..dataplane import _owner, _run as run

    out = run(pdb, _owner(pdb), fn)
    if isinstance(out, OAuthError):
        raise out  # committed (a spent code or refresh token stays spent), then raised
    return out


def _ok(body: dict) -> JSONResponse:
    return JSONResponse(body, headers=NO_STORE)


def _resource(base: str, ref: str, raw: str | None) -> str | None:
    if raw is None or raw == "":
        return None
    if raw not in resources(base, ref):
        raise OAuthError("invalid_target", "resource must be this project's API or its MCP server")
    return raw


def _cp_error(exc: errors.ControlPlaneError) -> JSONResponse:
    if isinstance(exc, errors.Unavailable):
        return OAuthError("temporarily_unavailable", exc.message, 503).response()
    if exc.status_code == 429:
        return OAuthError("slow_down", exc.message, 429, {"Retry-After": "10"}).response()
    if exc.status_code == 401:
        return OAuthError("invalid_grant", exc.message).response()
    return OAuthError("invalid_request", exc.message).response()


# ---- /token ----------------------------------------------------------------------------------------

@router.post("/token")
async def token(ref: str, request: Request, db: DB):
    try:
        proj, srv = await _project(request, db, ref)
        form = await read_form(request)
        client = authenticate_client(request, db, proj, form)
        grant = form.get("grant_type")
        if grant == "authorization_code":
            return _ok(code_grant(request, db, proj, client, form))
        if grant == "refresh_token":
            return _ok(refresh_grant(request, db, proj, srv, client, form))
        if grant == "client_credentials":
            return _ok(client_credentials(request, db, proj, srv, client, form))
        raise OAuthError("unsupported_grant_type",
                         "grant_type must be authorization_code, refresh_token or client_credentials")
    except OAuthError as exc:
        return exc.response()
    except errors.ControlPlaneError as exc:
        return _cp_error(exc)


def _tokens(request, db, proj, client, *, user: dict, sid: str, scopes: list[str], resource: str | None,
            aal: str, amr, refresh: str | None, nonce: str | None = None, auth_time=None, generation: int) -> dict:
    platform = request.app.state.platform
    base = base_url(request)
    at, _ = issue.access_token(db, platform, proj, base, client=client, scopes=scopes,
                               aud=issue.default_aud(base, proj.id, resource), ttl_s=client.access_ttl_s,
                               generation=generation, user=user, sid=sid, aal=aal, amr=amr)
    out = {"access_token": at, "token_type": "Bearer", "expires_in": client.access_ttl_s, "scope": " ".join(scopes)}
    if refresh:
        out["refresh_token"] = refresh
    if "openid" in scopes:
        out["id_token"] = issue.id_token(db, platform, proj, base, client=client, user=user, scopes=scopes,
                                         nonce=nonce, auth_time=auth_time, aal=aal, amr=amr)
    return out


def code_grant(request, db, proj, client, form: dict) -> dict:
    from ..dataplane import _fetch_user
    from ..oauth.flow import s256

    code, verifier = form.get("code") or "", form.get("code_verifier") or ""
    if not code or len(code) > 200:
        raise OAuthError("invalid_request", "code is required")
    if not VERIFIER.match(verifier):
        raise OAuthError("invalid_request", "code_verifier is required (PKCE: 43 to 128 characters)")
    base = base_url(request)
    want_resource = form.get("resource")
    pdb = _pg(request, db, proj.id)
    bad = OAuthError("invalid_grant", "invalid, expired or already used code, or it doesn't match this request")

    def go(conn):
        row = conn.execute(
            "UPDATE auth.oauth_authorizations SET code_used_at = now() WHERE code_hash = %s AND code_used_at IS NULL "
            "RETURNING client_id, redirect_uri, redirect_given, scopes, code_challenge, resource, nonce, user_id, aal, "
            "amr, auth_time, code_expires_at > now(), id_hash", (sha256(code),)).fetchone()
        if row is None:
            # A code used twice: whatever it was exchanged for is revoked (RFC 6749 §4.1.2).
            spent = conn.execute("SELECT session_id FROM auth.oauth_authorizations WHERE code_hash = %s",
                                 (sha256(code),)).fetchone()
            if spent and spent[0]:
                issue.revoke_session(conn, spent[0], "code_reuse")
            return bad
        (cid, redirect_uri, given, scopes, challenge, resource, nonce, user_id, aal, amr, auth_time, fresh, idh) = row
        # Bound to the client, its redirect URI and the PKCE challenge (TM-OAUTHSRV-1, -2).
        if cid != client.id or not fresh:
            return bad
        sent = form.get("redirect_uri")
        if (given and sent != redirect_uri) or (sent is not None and sent != redirect_uri):
            return bad
        if not hmac.compare_digest(s256(verifier), challenge or ""):
            return bad
        if want_resource and want_resource != resource:
            return OAuthError("invalid_target", "resource must be the one authorized")
        user = _fetch_user(conn, "id = %s", user_id)
        if user is None:
            return bad
        consent = conn.execute("SELECT scopes FROM auth.oauth_consents WHERE user_id = %s AND client_id = %s",
                               (user_id, client.id)).fetchone()
        if consent is None or not set(scopes) <= set(consent[0] or []):
            return bad  # revoked in the minute since
        sid = issue.new_session(conn, user_id=user_id, client_id=client.id, scopes=list(scopes), resource=resource,
                                aal=aal or "aal1", amr=amr, auth_time=auth_time, nonce=nonce, generation=pdb.generation)
        conn.execute("UPDATE auth.oauth_authorizations SET session_id = %s, status = 'done' WHERE id_hash = %s",
                     (sid, idh))
        # A refresh token only with offline_access (what the consent screen says it is for).
        refresh = issue.new_refresh(conn, sid, client.refresh_ttl_s) if "offline_access" in scopes else None
        return {"user": user, "sid": sid, "scopes": list(scopes), "resource": resource, "aal": aal or "aal1",
                "amr": amr if isinstance(amr, list) else [], "refresh": refresh, "nonce": nonce, "auth_time": auth_time}

    r = _run(pdb, go)
    _resource(base, proj.id, r["resource"])  # still one of this project's
    return _tokens(request, db, proj, client, user=r["user"], sid=r["sid"], scopes=r["scopes"], resource=r["resource"],
                   aal=r["aal"], amr=r["amr"], refresh=r["refresh"], nonce=r["nonce"], auth_time=r["auth_time"],
                   generation=pdb.generation)


def refresh_grant(request, db, proj, srv, client, form: dict) -> dict:
    from ..dataplane import _fetch_user
    from ..endusers import has_verified_factor

    raw = form.get("refresh_token") or ""
    if not raw or len(raw) > 200:
        raise OAuthError("invalid_request", "refresh_token is required")
    try:
        asked = split_scope(form.get("scope"))
    except ValueError as exc:
        raise OAuthError("invalid_scope", str(exc)) from None
    pdb = _pg(request, db, proj.id)
    bad = OAuthError("invalid_grant", "invalid, expired or revoked refresh token")

    def go(conn):
        h = sha256(raw)
        row = conn.execute("UPDATE auth.oauth_refresh_tokens SET used_at = now() WHERE token_hash = %s AND used_at IS NULL "
                           "RETURNING session_id, expires_at > now()", (h,)).fetchone()
        if row is None:
            spent = conn.execute("SELECT session_id FROM auth.oauth_refresh_tokens WHERE token_hash = %s", (h,)).fetchone()
            if spent:
                # A rotated-out refresh token presented again was copied: the whole grant ends,
                # its access tokens included (TM-OAUTHSRV-10).
                issue.revoke_session(conn, spent[0], "refresh_token_reuse")
                log.warning("OAuth refresh token reused for project %s, client %s: grant revoked", proj.id, client.id)
            return bad
        sid, fresh = row
        s = conn.execute("SELECT user_id, client_id, scopes, resource, aal, amr, auth_time, nonce, generation, "
                         "revoked_at IS NULL, created_at, floor(extract(epoch FROM created_at)) FROM auth.oauth_sessions "
                         "WHERE id = %s", (sid,)).fetchone()
        if s is None or not s[9]:
            return bad
        if s[1] != client.id:
            issue.revoke_session(conn, sid, "refresh_token_other_client")
            return bad
        if not fresh or (s[8] or 1) != pdb.generation:
            return bad
        user = _fetch_user(conn, "id = %s", s[0])
        ended = conn.execute("SELECT floor(extract(epoch FROM signed_out_at)) FROM auth.users WHERE id = %s",
                             (s[0],)).fetchone()
        if user is None or (ended and ended[0] is not None and int(ended[0]) >= int(s[11])):
            issue.revoke_session(conn, sid, "signed_out")
            return bad
        consent = conn.execute("SELECT scopes FROM auth.oauth_consents WHERE user_id = %s AND client_id = %s",
                               (s[0], client.id)).fetchone()
        if consent is None or not set(s[2] or []) <= set(consent[0] or []):
            issue.revoke_session(conn, sid, "consent_revoked")
            return bad
        # Only what the app may still have: a scope the owner removed from it (or from the project)
        # doesn't come back on a refresh (TM-OAUTHAI-4).
        allowed = set(client.scopes or []) & set(supported_scopes(srv))
        scopes = [x for x in s[2] or [] if x in allowed]
        if not scopes:
            return bad
        if asked:
            if not set(asked) <= set(scopes):
                return OAuthError("invalid_scope", "a refresh can't add scopes")
            scopes = [x for x in scopes if x in asked]
        aal = s[4] if s[4] in ("aal1", "aal2") else "aal1"
        if aal == "aal2" and not has_verified_factor(conn, s[0]):
            aal = "aal1"
        return {"user": user, "sid": str(sid), "scopes": scopes, "resource": s[3], "aal": aal,
                "amr": s[5] if isinstance(s[5], list) else [], "nonce": s[7], "auth_time": s[6],
                "refresh": issue.new_refresh(conn, sid, client.refresh_ttl_s)}

    r = _run(pdb, go)
    return _tokens(request, db, proj, client, user=r["user"], sid=r["sid"], scopes=r["scopes"], resource=r["resource"],
                   aal=r["aal"], amr=r["amr"], refresh=r["refresh"], auth_time=r["auth_time"], generation=pdb.generation)


def client_credentials(request, db, proj, srv, client, form: dict) -> dict:
    """A confidential client acting for itself: only the project's own (custom) scopes, no user,
    no refresh token. Its token runs as anon with the client's claims (TM-OAUTHSRV-13)."""
    from ..dataplane import project_secret

    if client.client_type != "confidential":
        raise OAuthError("unauthorized_client", "client_credentials is for confidential clients")
    allowed = [s for s in (client.scopes or []) if s in app_scopes(srv)]
    try:
        asked = split_scope(form.get("scope"))
    except ValueError as exc:
        raise OAuthError("invalid_scope", str(exc)) from None
    if asked and not set(asked) <= set(allowed):
        raise OAuthError("invalid_scope", "client_credentials can only have this app's own scopes, not "
                                          "user scopes (openid, email, profile, offline_access, mcp)")
    scopes = asked or allowed
    if not scopes:
        raise OAuthError("invalid_scope", "this client has none of the project's own scopes")
    base = base_url(request)
    resource = _resource(base, proj.id, form.get("resource"))
    row, _ = project_secret(db, request.app.state.platform, proj)
    at, _ = issue.access_token(db, request.app.state.platform, proj, base, client=client, scopes=scopes,
                               aud=issue.default_aud(base, proj.id, resource), ttl_s=client.access_ttl_s,
                               generation=row.generation)
    return {"access_token": at, "token_type": "Bearer", "expires_in": client.access_ttl_s, "scope": " ".join(scopes)}


# ---- /revoke and /introspect ---------------------------------------------------------------------------

def _signed_claims(request, proj, raw: str) -> dict | None:
    """The claims of a token this project's server signed, if the signature is good (expiry aside)."""
    if not keys.looks_issued(raw):
        return None
    sessions = request.app.state.platform.sessions
    c = keys.verify(raw, lambda refresh: keys.public_keys(sessions, proj.id, refresh=refresh))
    if not c or c.get("ref") != proj.id:
        return None
    return c


@router.post("/revoke")
async def revoke(ref: str, request: Request, db: DB):
    """RFC 7009. Revoking either token of a grant ends the grant (its refresh tokens and its access
    tokens). A token of another client, or an unknown one, is answered 200 all the same."""
    try:
        proj, _ = await _project(request, db, ref)
        form = await read_form(request)
        client = authenticate_client(request, db, proj, form)
        raw = form.get("token") or ""
        if not raw:
            raise OAuthError("invalid_request", "token is required")
        claims = _signed_claims(request, proj, raw)
        pdb = _pg(request, db, proj.id)

        def go(conn):
            if claims is not None:
                if claims.get("client_id") == client.id and claims.get("sid"):
                    conn.execute("UPDATE auth.oauth_sessions SET revoked_at = now(), revoked_reason = 'revoked' "
                                 "WHERE id = %s AND client_id = %s AND revoked_at IS NULL", (claims["sid"], client.id))
                return None
            conn.execute("UPDATE auth.oauth_sessions SET revoked_at = now(), revoked_reason = 'revoked' WHERE id = "
                         "(SELECT session_id FROM auth.oauth_refresh_tokens WHERE token_hash = %s) AND client_id = %s "
                         "AND revoked_at IS NULL", (sha256(raw), client.id))
            return None

        if claims is None or claims.get("sid"):
            _run(pdb, go)
        return Response(status_code=200, headers=NO_STORE)
    except OAuthError as exc:
        return exc.response()
    except errors.ControlPlaneError as exc:
        return _cp_error(exc)


@router.post("/introspect")
async def introspect(ref: str, request: Request, db: DB):
    """RFC 7662, for confidential clients only, about tokens issued to them (or naming them as
    audience): {"active": false} for anything else."""
    from ..dataplane import project_secret
    from .verify import live_clients

    try:
        proj, _ = await _project(request, db, ref)
        form = await read_form(request)
        client = authenticate_client(request, db, proj, form)
        if client.client_type != "confidential":
            raise OAuthError("invalid_client", "introspection is for confidential clients", 401)
        raw = form.get("token") or ""
        inactive = _ok({"active": False})
        base = base_url(request)
        pdb = _pg(request, db, proj.id)
        claims = _signed_claims(request, proj, raw)
        if claims is not None:
            aud = claims.get("aud")
            auds = aud if isinstance(aud, list) else [aud]
            row, _ = project_secret(db, request.app.state.platform, proj)
            if claims.pop("_typ", None) != "at+jwt" or float(claims.get("exp") or 0) < time.time() \
                    or claims.get("iss") != issuer(base, proj.id) or claims.get("gen") != row.generation \
                    or not set(auds) & set(resources(base, proj.id)) \
                    or claims.get("client_id") not in live_clients(request.app.state.platform.sessions, proj.id) \
                    or (claims.get("client_id") != client.id and client.id not in auds):
                return inactive
            if claims.get("sid"):
                live = _run(pdb, lambda conn: conn.execute(
                    "SELECT 1 FROM auth.oauth_sessions WHERE id = %s AND revoked_at IS NULL", (claims["sid"],)).fetchone())
                if not live:
                    return inactive
            out = {k: claims[k] for k in ("scope", "client_id", "sub", "aud", "iss", "exp", "iat", "jti") if k in claims}
            if claims.get("email"):
                out["username"] = claims["email"]
            return _ok({"active": True, "token_type": "Bearer", **out})
        if not raw or len(raw) > 200:
            return inactive
        row = _run(pdb, lambda conn: conn.execute(
            "SELECT s.client_id, s.user_id, s.scopes, floor(extract(epoch FROM r.expires_at)), "
            "floor(extract(epoch FROM r.created_at)) FROM auth.oauth_refresh_tokens r "
            "JOIN auth.oauth_sessions s ON s.id = r.session_id WHERE r.token_hash = %s AND r.used_at IS NULL "
            "AND r.expires_at > now() AND s.revoked_at IS NULL", (sha256(raw),)).fetchone())
        if row is None or row[0] != client.id:
            return inactive
        return _ok({"active": True, "token_type": "refresh_token", "client_id": row[0], "sub": str(row[1]),
                    "scope": " ".join(row[2] or []), "exp": int(row[3]), "iat": int(row[4]),
                    "iss": issuer(base, proj.id)})
    except OAuthError as exc:
        return exc.response()
    except errors.ControlPlaneError as exc:
        return _cp_error(exc)


# ---- /userinfo --------------------------------------------------------------------------------------

def _bearer_error(error: str, desc: str, status: int, scope: str | None = None) -> JSONResponse:
    www = f'Bearer error="{error}", error_description="{desc}"' + (f', scope="{scope}"' if scope else "")
    return JSONResponse({"error": error, "error_description": desc}, status_code=status,
                        headers={**NO_STORE, "WWW-Authenticate": www})


@router.post("/userinfo")  # registered separately so each method has its own OpenAPI operationId
@router.get("/userinfo")
def userinfo(ref: str, request: Request, db: DB):
    from ..dataplane import _fetch_user
    from .verify import check, check_session

    try:
        proj, _ = _project_sync(request, db, ref)
    except OAuthError as exc:
        return exc.response()
    auth = request.headers.get("authorization") or ""
    raw = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
    if not raw:
        return _bearer_error("invalid_request", "send the access token as Authorization: Bearer", 401)
    try:
        pdb = _pg(request, db, proj.id)
        platform = request.app.state.platform
        try:
            claims = check(platform, proj, pdb.generation, raw, resource="api")
        except errors.Unauthorized:
            claims = check(platform, proj, pdb.generation, raw, resource="mcp")
    except errors.Unauthorized as exc:
        return _bearer_error("invalid_token", exc.message, 401)
    except OAuthError as exc:
        return exc.response()
    scopes = split_scope(claims.get("scope"))
    if claims.get("role") != "authenticated" or "openid" not in scopes:
        return _bearer_error("insufficient_scope", "userinfo needs a user's token with the openid scope", 403, "openid")

    def go(conn):
        check_session(conn, claims)
        return _fetch_user(conn, "id = %s", claims["sub"])

    try:
        user = _run(pdb, go)
    except errors.Unauthorized as exc:
        return _bearer_error("invalid_token", exc.message, 401)
    if user is None:
        return _bearer_error("invalid_token", "this user no longer exists", 401)
    return _ok({"sub": str(user["id"]), **issue.profile_claims(user, scopes)})


# ---- /register (RFC 7591) -------------------------------------------------------------------------

LOOPBACK = {"localhost", "127.0.0.1", "[::1]", "::1"}
BAD_SCHEMES = {"javascript", "data", "file", "vbscript", "about", "blob", "ftp", "ws", "wss", "chrome", "view-source"}


def check_redirect_uri(u, *, dynamic: bool) -> str:
    """https anywhere; http only to a loopback address (RFC 8252 §7.3); a private-use scheme
    (reverse-domain, RFC 8252 §7.1) only for apps the project registers itself. No fragments.
    Matched exactly, character for character (TM-OAUTHSRV-3)."""
    if not isinstance(u, str) or not u or len(u) > 500 or u != u.strip() or any(ord(c) < 33 for c in u):
        raise ValueError("a redirect URI must be an absolute URL of at most 500 characters")
    try:
        p = urlsplit(u)
    except ValueError:
        raise ValueError(f"{u[:80]!r} isn't a URL") from None
    if p.fragment or "#" in u:
        raise ValueError("a redirect URI can't have a fragment")
    scheme = p.scheme.lower()
    if scheme == "https":
        if not p.hostname or p.username or p.password:
            raise ValueError(f"{u[:80]!r} needs a host and no user name or password")
        return u
    if scheme == "http":
        if (p.hostname or "").lower() not in LOOPBACK or p.username or p.password:
            raise ValueError("http is only allowed for localhost / 127.0.0.1 (use https)")
        return u
    if dynamic:
        raise ValueError("apps that register themselves must use https or a localhost redirect URI")
    if not re.match(r"^[a-z][a-z0-9+.-]*$", scheme) or "." not in scheme or scheme in BAD_SCHEMES:
        raise ValueError("a custom scheme must be reverse-domain, like com.example.app:/callback")
    return u


@router.post("/register", status_code=201)
async def register(ref: str, request: Request, db: DB):
    from ...limits import AnonymousLimiter
    from .console import client_limit

    try:
        proj, srv = await _project(request, db, ref)
        if not srv.dynamic_registration:
            raise OAuthError("invalid_request", "dynamic client registration is off for this project", 404)
        st = request.app.state
        lim = getattr(st, "strata_oauth_dcr", None)
        if lim is None:
            lim = st.strata_oauth_dcr = AnonymousLimiter(DCR_BURST, DCR_REFILL, name="oauth.dcr")
        from ...clientip import request_address_key

        if not await lim.allow_async(f"{proj.id}:{request_address_key(request)}"):
            raise OAuthError("slow_down", "too many registrations from this address", 429, {"Retry-After": "120"})
        raw = await request.body()
        if len(raw) > 16 * 1024:
            raise OAuthError("invalid_client_metadata", "the registration is too large")
        try:
            body = json.loads(raw or b"{}")
        except json.JSONDecodeError:
            raise OAuthError("invalid_client_metadata", "send JSON") from None
        if not isinstance(body, dict):
            raise OAuthError("invalid_client_metadata", "send a JSON object")
        method = body.get("token_endpoint_auth_method", "none")
        if method != "none":
            raise OAuthError("invalid_client_metadata", "only public clients (token_endpoint_auth_method none, with "
                                                        "PKCE) can register themselves")
        grants = body.get("grant_types") or ["authorization_code"]
        if not isinstance(grants, list) or not set(grants) <= {"authorization_code", "refresh_token"}:
            raise OAuthError("invalid_client_metadata", "grant_types: authorization_code and refresh_token only")
        rtypes = body.get("response_types") or ["code"]
        if rtypes != ["code"]:
            raise OAuthError("invalid_client_metadata", "response_types: code only")
        uris = body.get("redirect_uris")
        if not isinstance(uris, list) or not 1 <= len(uris) <= 10:
            raise OAuthError("invalid_redirect_uri", "send 1 to 10 redirect_uris")
        try:
            uris = list(dict.fromkeys(check_redirect_uri(u, dynamic=True) for u in uris))
        except ValueError as exc:
            raise OAuthError("invalid_redirect_uri", str(exc)) from None
        name = str(body.get("client_name") or "").strip()[:100] or "Unnamed app"
        try:
            asked = split_scope(body.get("scope")) if body.get("scope") is not None else list(DYNAMIC_SCOPES)
        except ValueError as exc:
            raise OAuthError("invalid_client_metadata", str(exc)) from None
        if not set(asked) <= set(DYNAMIC_SCOPES):
            raise OAuthError("invalid_client_metadata",
                             f"apps that register themselves can only ask for {' '.join(DYNAMIC_SCOPES)}")
        from ...limits import check

        dyn = len(list(db.scalars(select(StrataOauthClient.id).where(StrataOauthClient.project_id == proj.id,
                                                                    StrataOauthClient.dynamic.is_(True)))))
        if dyn >= MAX_DYNAMIC_CLIENTS:
            raise OAuthError("invalid_client_metadata", "this project has too many self-registered apps; ask its "
                                                        "owner to review them", 429)
        used, limit, plan = client_limit(db, proj)
        try:
            check(used, limit, name="OAuth apps", scope=f"project:{proj.id}", plan=plan)
        except errors.QuotaExceeded as exc:
            raise OAuthError("invalid_client_metadata", exc.message, 429) from None
        c = StrataOauthClient(id="oc_" + secrets.token_hex(12), tenant_id=proj.tenant_id, project_id=proj.id, name=name,
                              logo_url=None, client_type="public", secret_hash=None, secret_hint=None,
                              redirect_uris=uris, scopes=asked, access_ttl_s=3600, refresh_ttl_s=30 * 86400,
                              dynamic=True, verified=False)
        db.add(c)
        db.commit()
        from .verify import forget

        forget(proj.id)
        log.info("OAuth client %s registered dynamically for project %s", c.id, proj.id)
        return JSONResponse({"client_id": c.id, "client_id_issued_at": int(time.time()), "client_name": name,
                             "redirect_uris": uris, "grant_types": ["authorization_code", "refresh_token"],
                             "response_types": ["code"], "token_endpoint_auth_method": "none",
                             "scope": " ".join(asked)}, status_code=201, headers=NO_STORE)
    except OAuthError as exc:
        return exc.response()
    except errors.ControlPlaneError as exc:
        return _cp_error(exc)


# ---- /grants: the user's own consents -------------------------------------------------------------

def _own_session(request, db, ref):
    from ..dataplane import _signed_in, project_db

    pdb = project_db(request, db, ref)
    who = _signed_in(pdb, request.headers.get("apikey"), request.headers.get("authorization"))
    return pdb, who


@router.get("/grants")
def list_grants(ref: str, request: Request, db: DB):
    """The apps the signed-in user has allowed. Needs the user's own session: an app's OAuth token
    can't list or revoke grants (TM-OAUTHSRV-13)."""
    from ..dataplane import _owner, _run as run

    pdb, who = _own_session(request, db, ref)
    rows = run(pdb, _owner(pdb), lambda conn: conn.execute(
        "SELECT client_id, scopes, created_at, updated_at FROM auth.oauth_consents WHERE user_id = %s "
        "ORDER BY created_at", (who.user_id,)).fetchall())
    clients = {c.id: c for c in db.scalars(select(StrataOauthClient).where(
        StrataOauthClient.project_id == pdb.project.id, StrataOauthClient.id.in_([r[0] for r in rows] or ["-"])))}
    return {"grants": [{"client_id": r[0], "client_name": clients[r[0]].name if r[0] in clients else None,
                        "verified": bool(clients[r[0]].verified) if r[0] in clients else False,
                        "scopes": list(r[1] or []), "granted_at": r[2].isoformat(), "updated_at": r[3].isoformat()}
                       for r in rows]}


@router.delete("/grants", status_code=204)
def revoke_grant(ref: str, request: Request, db: DB, client_id: str = ""):
    from ..dataplane import _owner, _run as run

    pdb, who = _own_session(request, db, ref)
    if not client_id or len(client_id) > 40:
        raise errors.InvalidRequest("name the app: ?client_id=")
    run(pdb, _owner(pdb), lambda conn: issue.revoke_grants(conn, user_id=who.user_id, client_id=client_id,
                                                           reason="revoked_by_user"))
    return Response(status_code=204)
