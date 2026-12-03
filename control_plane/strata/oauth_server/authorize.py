"""GET /p/{ref}/auth/v1/oauth/authorize, the hosted sign-in and consent pages, and the API an app's
own consent page uses.

/authorize checks, in this order: the server is on; the client exists; the redirect URI is exactly
one it registered (omitted only when it registered one). Until both are known good, every error is a
page, never a redirect, so /authorize can't be an open redirect (TM-OAUTHSRV-4). After that, errors go
back to the redirect URI with `error`, `state` and `iss` (RFC 9207, against mix-up: TM-OAUTHSRV-3):
response_type must be `code`, `state` is required, PKCE with S256 is required (no `plain`, no
implicit), scopes must be the client's, `resource` (RFC 8707) must be this project's API or MCP
server.

The request is kept in the project's database (auth.oauth_authorizations: ten minutes, its ID kept as
SHA-256) and bound to the browser that started it by a cookie (`sob`, HttpOnly, SameSite=Lax, scoped to
/p/<ref>/auth/v1/oauth): the sign-in and consent pages refuse a browser without it, so a link to
someone else's request does nothing (CSRF on consent: TM-OAUTHSRV-6). Each form also carries a token
derived from the request and the binding (HMAC under the project's secret).

Signing in. With the project's own sign-in page set (OAuth settings → "Sign-in page"), the browser
goes there with ?authorization_id=…; the app signs the user in as usual, then calls
GET /auth/v1/oauth/authorizations/{id} and POST …/{id}/consent with the user's own session (never
an app's OAuth token) and sends the browser to the redirect_url it gets back. Otherwise Strata's
hosted page signs the user in with what the project has on: email and password (with the second
factor when the user has one), a magic link, and the sign-in providers. The hosted page keeps its own
short session (`sos`, one hour, a token only it accepts) so the next app doesn't ask again.

Consent shows the app's name, whether it is verified (registered by the project) or registered
itself (dynamic: no logo, a warning), the scopes, where the browser will be sent, and the user's
email, with Allow and Deny (TM-OAUTHSRV-7). An allowed set of scopes is remembered per (user, app):
the next request for the same or fewer scopes skips the screen; users revoke it at /oauth/grants,
project owners in the console. Pages can't be framed (frame-ancestors 'none', X-Frame-Options:
TM-OAUTHSRV-8). The code: 256 bits, SHA-256 only, single use, 60 seconds, bound to the client, the
redirect URI and the PKCE challenge.
"""
from __future__ import annotations

from starlette.concurrency import run_in_threadpool
import hashlib
import hmac
import html
import json
import re
import secrets
import time
from datetime import datetime, timezone
from urllib.parse import quote, urlencode, urlsplit

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from ... import errors
from ...api.deps import DB
from ...crypto import sha256
from .. import tokens
from .common import (AUTHORIZATION_TTL_S, CODE_TTL_S, NO_STORE, base_url, issuer, mcp_resource, resources, server_for,
                     split_scope, supported_scopes)
from .endpoints import client_of

router = APIRouter(prefix="/p/{ref}/auth/v1/oauth", tags=["strata oauth server"])

BIND, SESSION = "sob", "sos"
BROWSER_TTL_S = 3600
CHALLENGE = re.compile(r"^[A-Za-z0-9_-]{43}$")   # base64url SHA-256, no padding
ROW_COLS = ("client_id, redirect_uri, redirect_given, scopes, state, code_challenge, resource, nonce, binding_hash, "
            "user_id, aal, amr, auth_time, status, signin_verifier, mfa_user_id, expires_at > now() AS live")


# ---- pages ----------------------------------------------------------------------------------------

CSS = ("*{box-sizing:border-box}body{margin:0;font:16px/1.5 system-ui,-apple-system,'Segoe UI',sans-serif;color:#111827;"
       "background:#f3f4f6;min-height:100vh;display:flex;align-items:flex-start;justify-content:center;padding:48px 16px}"
       "main{width:100%;max-width:26rem;background:#fff;border:1px solid #e5e7eb;border-radius:14px;padding:28px 24px;"
       "box-shadow:0 1px 3px rgba(0,0,0,.06)}h1{font-size:1.25rem;line-height:1.35;margin:0 0 8px}"
       "p{margin:0 0 12px}.muted{color:#6b7280;font-size:.9rem}.app{display:flex;gap:12px;align-items:center;margin:0 0 16px}"
       ".logo{width:48px;height:48px;border-radius:10px;object-fit:cover;flex:none;background:#e5e7eb;display:flex;"
       "align-items:center;justify-content:center;font-weight:700;font-size:1.3rem;color:#374151}"
       ".badge{display:inline-block;font-size:.75rem;font-weight:600;border-radius:999px;padding:2px 8px;margin-left:4px;"
       "vertical-align:middle}.ok{background:#dcfce7;color:#166534}.warn{background:#fef3c7;color:#92400e}"
       ".notice{border-radius:10px;padding:10px 12px;margin:0 0 14px;font-size:.9rem;background:#fef3c7;color:#78350f}"
       ".err{background:#fee2e2;color:#991b1b}ul.scopes{list-style:none;padding:0;margin:0 0 16px;border:1px solid #e5e7eb;"
       "border-radius:10px}ul.scopes li{padding:10px 12px;border-top:1px solid #e5e7eb}ul.scopes li:first-child{border-top:0}"
       "ul.scopes code{font-size:.8rem;color:#6b7280}label{display:block;font-weight:600;font-size:.9rem;margin:10px 0 4px}"
       "input[type=email],input[type=password],input[type=text]{width:100%;font:inherit;padding:10px 12px;border-radius:8px;"
       "border:1px solid #d1d5db;background:#fff;color:inherit}.row{display:flex;gap:10px;margin-top:16px}"
       "button,.btn{flex:1;font:inherit;font-weight:600;padding:11px 14px;border-radius:8px;border:1px solid #d1d5db;"
       "background:#fff;color:#111827;cursor:pointer;text-align:center;text-decoration:none;display:block}"
       ".primary{background:#2563eb;border-color:#2563eb;color:#fff}hr{border:0;border-top:1px solid #e5e7eb;margin:20px 0}"
       ".stack>*+*{margin-top:8px}a{color:#2563eb}"
       "@media(prefers-color-scheme:dark){body{background:#0b0f17;color:#e5e7eb}main{background:#111827;border-color:#1f2937}"
       ".muted,ul.scopes code{color:#9ca3af}ul.scopes,ul.scopes li,hr{border-color:#1f2937}"
       "input[type=email],input[type=password],input[type=text]{background:#0b0f17;border-color:#374151}"
       "button,.btn{background:#1f2937;border-color:#374151;color:#e5e7eb}.primary{background:#3b82f6;border-color:#3b82f6;color:#fff}"
       ".logo{background:#1f2937;color:#e5e7eb}.ok{background:#14532d;color:#bbf7d0}.warn,.notice{background:#451a03;color:#fde68a}"
       ".err{background:#450a0a;color:#fecaca}a{color:#93c5fd}}"
       "@media(max-width:480px){body{padding:16px 12px}main{padding:22px 16px}.row{flex-direction:column-reverse}}")


def page(title: str, body: str, status: int = 200, *, form_targets: tuple[str, ...] = ()) -> HTMLResponse:
    """A hosted page: every value in `body` is escaped by the caller. No scripts, can't be framed,
    forms post only to this server (and, for consent, to where the browser is sent next)."""
    csp = ("default-src 'none'; style-src 'unsafe-inline'; img-src https:; frame-ancestors 'none'; base-uri 'none'; "
           "form-action 'self'" + "".join(" " + t for t in form_targets))
    return HTMLResponse(
        "<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width,"
        "initial-scale=1'><meta name=color-scheme content='light dark'><title>" + html.escape(title) +
        "</title><style>" + CSS + "</style><main>" + body + "</main>", status_code=status,
        headers={**NO_STORE, "Content-Security-Policy": csp, "X-Frame-Options": "DENY"})


def e(v) -> str:
    return html.escape(str(v if v is not None else ""), quote=True)


def error_page(title: str, msg: str, status: int = 400) -> HTMLResponse:
    return page(title, f"<h1>{e(title)}</h1><p>{e(msg)}</p>", status)


def _go(url: str, status: int = 303) -> RedirectResponse:
    return RedirectResponse(url, status_code=status, headers=NO_STORE)


def with_query(url: str, params: dict) -> str:
    from ..oauth.flow import with_query as wq

    return wq(url, {k: v for k, v in params.items() if v is not None})


# ---- cookies --------------------------------------------------------------------------------------

def _cookie_path(ref: str) -> str:
    return f"/p/{ref}/auth/v1/oauth"


def _set(resp, request: Request, ref: str, name: str, value: str, max_age: int) -> None:
    resp.set_cookie(name, value, max_age=max_age, path=_cookie_path(ref), httponly=True, samesite="lax",
                    secure=base_url(request).startswith("https://"))


def _clear(resp, request: Request, ref: str, name: str) -> None:
    resp.delete_cookie(name, path=_cookie_path(ref), httponly=True, samesite="lax",
                       secure=base_url(request).startswith("https://"))


def _binding(request: Request) -> str | None:
    v = request.cookies.get(BIND) or ""
    return v if re.match(r"^[A-Za-z0-9_-]{43}$", v) else None


def _browser_user(request: Request, pdb, conn) -> dict | None:
    """The hosted page's own session, if it is still good (the user exists, hasn't signed out)."""
    from ..dataplane import _fetch_user

    raw = request.cookies.get(SESSION)
    c = tokens.verify(raw, pdb.secret) if raw else None
    if not c or c.get("role") != "oauth_browser" or c.get("ref") != pdb.project.id or c.get("gen") != pdb.generation:
        return None
    user = _fetch_user(conn, "id = %s", c.get("sub"))
    if user is None:
        return None
    ended = conn.execute("SELECT floor(extract(epoch FROM signed_out_at)) FROM auth.users WHERE id = %s",
                         (user["id"],)).fetchone()
    if ended and ended[0] is not None and int(c.get("iat") or 0) < int(ended[0]):
        return None
    return {"user": user, "aal": c.get("aal") or "aal1", "amr": c.get("amr") or [], "auth_time": c.get("auth_time")}


def _browser_token(pdb, user_id, aal: str, amr: list) -> str:
    now = int(time.time())
    return tokens.sign({"iss": "strata", "ref": pdb.project.id, "gen": pdb.generation, "role": "oauth_browser",
                        "sub": str(user_id), "aal": aal, "amr": amr, "iat": now, "auth_time": now,
                        "exp": now + BROWSER_TTL_S}, pdb.secret)


def form_token(pdb, aid_hash: str, binding_hash: str | None) -> str:
    return hmac.new(pdb.secret.encode(), f"oauth-form:{aid_hash}:{binding_hash or ''}".encode(),
                    hashlib.sha256).hexdigest()


# ---- the authorization request -------------------------------------------------------------------

def _load(conn, aid: str) -> dict | None:
    if not aid or len(aid) > 100:
        return None
    # nosemgrep: sqlalchemy-execute-raw-query -- ROW_COLS is a module constant; the id hash is bound
    cur = conn.execute(f"SELECT {ROW_COLS} FROM auth.oauth_authorizations WHERE id_hash = %s", (sha256(aid),))
    row = cur.fetchone()
    if row is None:
        return None
    d = dict(zip([c.name for c in cur.description], row))
    d["id_hash"] = sha256(aid)
    return d


def _back(request: Request, ref: str, row: dict, **params) -> RedirectResponse:
    """To the client's redirect URI, with `state` and `iss` (RFC 9207)."""
    return _go(with_query(row["redirect_uri"], {**params, "state": row.get("state"),
                                                "iss": issuer(base_url(request), ref)}))


def _covered(conn, user_id, client_id: str, scopes: list[str]) -> bool:
    r = conn.execute("SELECT scopes FROM auth.oauth_consents WHERE user_id = %s AND client_id = %s",
                     (user_id, client_id)).fetchone()
    return r is not None and set(scopes) <= set(r[0] or [])


def _approve(conn, row: dict) -> str:
    """Remember the consent and issue the code (single use, 60 s)."""
    code = secrets.token_urlsafe(32)
    conn.execute("INSERT INTO auth.oauth_consents (user_id, client_id, scopes) VALUES (%s, %s, %s) "
                 "ON CONFLICT (user_id, client_id) DO UPDATE SET scopes = ARRAY(SELECT DISTINCT unnest("
                 "auth.oauth_consents.scopes || EXCLUDED.scopes)), updated_at = now()",
                 (row["user_id"], row["client_id"], list(row["scopes"])))
    conn.execute("UPDATE auth.oauth_authorizations SET status = 'approved', code_hash = %s, "
                 "code_expires_at = now() + make_interval(secs => %s) WHERE id_hash = %s AND status = 'pending'",
                 (sha256(code), CODE_TTL_S, row["id_hash"]))
    return code


def _bind_user(conn, row: dict, user_id, aal: str, amr: list, auth_time) -> None:
    conn.execute("UPDATE auth.oauth_authorizations SET user_id = %s, aal = %s, amr = %s, auth_time = %s, "
                 "mfa_user_id = NULL WHERE id_hash = %s", (user_id, aal, json.dumps(amr or []), auth_time, row["id_hash"]))
    row.update(user_id=user_id, aal=aal, amr=amr, auth_time=auth_time)


def _ts(v):
    if v is None:
        return None
    if isinstance(v, datetime):
        return v
    return datetime.fromtimestamp(int(v), tz=timezone.utc)


def _pdb(request: Request, db, ref: str):
    from ..dataplane import project_db_waiting

    return project_db_waiting(request, db, ref)


def _run(pdb, fn):
    from ..dataplane import _owner, _run as run

    return run(pdb, _owner(pdb), fn)


@router.get("/authorize")
def authorize(ref: str, request: Request, db: DB):
    from ..dataplane import _anon_limit, live_project

    _anon_limit(request)
    q = request.query_params
    try:
        proj = live_project(db, ref)
    except errors.ControlPlaneError as exc:
        return error_page("This app isn't available", exc.message, exc.status_code)
    srv = server_for(db, proj)
    if not srv.enabled:
        return error_page("Sign-in with this project isn't on", "The project's OAuth server is turned off.", 404)
    for k in ("client_id", "redirect_uri", "response_type", "state", "code_challenge", "code_challenge_method",
              "scope", "nonce", "prompt"):
        if len(q.getlist(k)) > 1:
            return error_page("This request is invalid", f"{k} is repeated.")
    client = client_of(db, proj, q.get("client_id"))
    if client is None:
        return error_page("Unknown app", "The app that sent you here isn't registered with this project.")
    redirect_uri = q.get("redirect_uri")
    given = redirect_uri is not None
    if not given:
        if len(client.redirect_uris or []) != 1:
            return error_page("This request is invalid", "The app didn't say where to send you back (redirect_uri).")
        redirect_uri = client.redirect_uris[0]
    elif redirect_uri not in (client.redirect_uris or []):
        # Exact match only, and no redirect to an unregistered address (TM-OAUTHSRV-3, -4).
        return error_page("This request is invalid", "The app asked to send you to an address it didn't register.")
    state = q.get("state")
    row = {"redirect_uri": redirect_uri, "state": state}

    def fail(error: str, desc: str):
        return _back(request, ref, row, error=error, error_description=desc)

    if q.get("response_type") != "code":
        return fail("unsupported_response_type", "response_type must be code (the implicit flow isn't supported)")
    if not state or len(state) > 500:
        return fail("invalid_request", "state is required")
    challenge, method = q.get("code_challenge") or "", q.get("code_challenge_method")
    if method != "S256" or not CHALLENGE.match(challenge):
        return fail("invalid_request", "PKCE is required: code_challenge with code_challenge_method=S256")
    try:
        scopes = split_scope(q.get("scope")) if q.get("scope") else list(client.scopes or [])
    except ValueError:
        return fail("invalid_scope", "scope must be space-separated")
    known = supported_scopes(srv)
    if not scopes or any(s not in known or s not in (client.scopes or []) for s in scopes):
        return fail("invalid_scope", "the app asked for scopes it isn't allowed")
    base = base_url(request)
    res = q.getlist("resource")
    if len(res) > 1 or (res and res[0] not in resources(base, ref)):
        return fail("invalid_target", "resource must be this project's API or its MCP server")
    resource = res[0] if res else (mcp_resource(base, ref) if "mcp" in scopes else None)
    nonce = q.get("nonce")
    if nonce is not None and len(nonce) > 200:
        return fail("invalid_request", "nonce is too long")
    prompt = q.get("prompt") or ""
    if prompt not in ("", "none", "login", "consent", "select_account"):
        return fail("invalid_request", "prompt must be none, login, consent or select_account")
    try:
        pdb = _pdb(request, db, ref)
    except errors.ControlPlaneError as exc:
        return fail("temporarily_unavailable", exc.message)
    bind = _binding(request) or secrets.token_urlsafe(32)
    aid = secrets.token_urlsafe(32)

    def go(conn):
        conn.execute("DELETE FROM auth.oauth_authorizations WHERE expires_at < now() - interval '1 day'")
        conn.execute("INSERT INTO auth.oauth_authorizations (id_hash, client_id, redirect_uri, redirect_given, scopes, "
                     "state, code_challenge, resource, nonce, binding_hash, expires_at) VALUES (%s, %s, %s, %s, %s, %s, "
                     "%s, %s, %s, %s, now() + make_interval(secs => %s))",
                     (sha256(aid), client.id, redirect_uri, given, scopes, state, challenge, resource, nonce,
                      sha256(bind), AUTHORIZATION_TTL_S))
        r = _load(conn, aid)
        who = None if prompt in ("login", "select_account") else _browser_user(request, pdb, conn)
        return _next(request, conn, ref, srv, client, r, aid, who, prompt)

    resp = _run(pdb, go)
    _set(resp, request, ref, BIND, bind, 86400)
    return resp


def _next(request: Request, conn, ref: str, srv, client, row: dict, aid: str, who: dict | None, prompt: str = ""):
    """Where the browser goes once the request is known good: sign in, consent, or back with a code."""
    if who is None:
        if prompt == "none":
            return _back(request, ref, row, error="login_required", error_description="the user isn't signed in")
        if srv.login_url:
            return _go(with_query(srv.login_url, {"authorization_id": aid}))
        return _go(f"{_cookie_path(ref)}/signin?authorization_id={quote(aid)}")
    if row["user_id"] is None or str(row["user_id"]) != str(who["user"]["id"]):
        _bind_user(conn, row, who["user"]["id"], who["aal"], who["amr"], _ts(who.get("auth_time")))
    if prompt != "consent" and _covered(conn, row["user_id"], client.id, list(row["scopes"])):
        return _back(request, ref, row, code=_approve(conn, row))
    if prompt == "none":
        return _back(request, ref, row, error="consent_required", error_description="the user hasn't allowed this app")
    return _go(f"{_cookie_path(ref)}/consent?authorization_id={quote(aid)}")


def _context(request: Request, db, ref: str, aid: str, *, need_binding: bool = True):
    """(project, server, client, pdb) for a hosted page, or an error page. The request must be live,
    pending, and (for the hosted pages) started by this browser."""
    from ..dataplane import live_project

    try:
        proj = live_project(db, ref)
    except errors.ControlPlaneError as exc:
        return error_page("This app isn't available", exc.message, exc.status_code)
    srv = server_for(db, proj)
    if not srv.enabled:
        return error_page("Sign-in with this project isn't on", "The project's OAuth server is turned off.", 404)
    try:
        pdb = _pdb(request, db, ref)
    except errors.ControlPlaneError as exc:
        return error_page("Try again in a moment", exc.message, 503)
    row = _run(pdb, lambda conn: _load(conn, aid))
    if row is None or not row["live"] or row["status"] != "pending":
        return error_page("This sign-in has expired", "Go back to the app and start again.")
    if need_binding and (_binding(request) is None or not hmac.compare_digest(sha256(_binding(request)),
                                                                               row["binding_hash"] or "")):
        # Not the browser that started this request (TM-OAUTHSRV-6).
        return error_page("Start again from the app", "This sign-in was started in another browser or tab. Go back "
                                                      "to the app and sign in from there.", 403)
    client = client_of(db, proj, row["client_id"])
    if client is None:
        return error_page("Unknown app", "This app was removed from the project.")
    return proj, srv, client, pdb, row


def _check_form(pdb, row: dict, form: dict) -> bool:
    return hmac.compare_digest(str(form.get("t") or ""), form_token(pdb, row["id_hash"], row["binding_hash"]))


async def _form(request: Request) -> dict:
    from urllib.parse import parse_qs

    if "application/x-www-form-urlencoded" not in (request.headers.get("content-type") or ""):
        return {}
    raw = await request.body()
    if len(raw) > 16 * 1024:
        return {}
    return {k: v[0] for k, v in parse_qs(raw.decode(errors="replace")).items()}


def _app_header(client, proj) -> str:
    if client.verified and client.logo_url:
        logo = f"<img class=logo src=\"{e(client.logo_url)}\" alt='' referrerpolicy=no-referrer>"
    else:
        logo = f"<div class=logo aria-hidden=true>{e((client.name or '?')[:1].upper())}</div>"
    badge = ("<span class='badge ok'>Verified</span>" if client.verified else
             "<span class='badge warn'>Unverified</span>")
    return (f"<div class=app>{logo}<div><strong>{e(client.name)}</strong>{badge}"
            f"<div class=muted>wants to use your {e(proj.name)} account</div></div></div>")


# ---- hosted sign-in --------------------------------------------------------------------------------

def _signin_page(request: Request, db, ref: str, aid: str, ctx, *, error: str | None = None, email: str = "",
                 notice: str | None = None, link: str | None = None, status: int = 200):
    from ..oauth import providers as P
    from ..oauth.config import rows as provider_rows

    proj, srv, client, pdb, row = ctx
    t = form_token(pdb, row["id_hash"], row["binding_hash"])
    path = _cookie_path(ref)
    body = [f"<h1>Sign in to {e(proj.name)}</h1>", _app_header(client, proj)]
    if error:
        body.append(f"<div class='notice err' role=alert>{e(error)}</div>")
    if notice:
        body.append(f"<div class=notice role=status>{e(notice)}</div>")
    if link:
        body.append(f"<p class=muted>Demo mode (no mail server): <a href=\"{e(link)}\">open the sign-in link</a>.</p>")
    body.append(f"<form method=post action='{e(path)}/signin'><input type=hidden name=authorization_id value=\"{e(aid)}\">"
                f"<input type=hidden name=t value=\"{e(t)}\"><label for=email>Email</label>"
                f"<input type=email id=email name=email autocomplete=email required value=\"{e(email)}\">"
                "<label for=password>Password</label><input type=password id=password name=password "
                "autocomplete=current-password required><div class=row><button class=primary type=submit>Sign in"
                "</button></div></form>")
    s = request.app.state.platform.settings
    if s.smtp_host or s.strata_show_links:
        body.append(f"<hr><form method=post action='{e(path)}/signin/email'>"
                    f"<input type=hidden name=authorization_id value=\"{e(aid)}\"><input type=hidden name=t value=\"{e(t)}\">"
                    "<label for=ml-email>Or get a sign-in link by email</label>"
                    "<input type=email id=ml-email name=email autocomplete=email required>"
                    "<div class=row><button type=submit>Email me a link</button></div></form>")
    on = [r for r in provider_rows(db, proj.id) if r.enabled and r.client_id and r.secret_id and P.known(r.provider)]
    if on:
        names = {c["provider"]: c["name"] for c in P.catalog()}
        links = "".join(
            f"<a class=btn href=\"{e(path)}/signin/provider?{e(urlencode({'authorization_id': aid, 'provider': r.provider, 't': t}))}\">"
            f"Continue with {e((r.config or {}).get('name') or names.get(r.provider) or r.provider)}</a>" for r in on)
        body.append(f"<hr><div class=stack>{links}</div>")
    return page(f"Sign in to {proj.name}", "".join(body), status)


@router.get("/signin")
def signin_page(ref: str, request: Request, db: DB, authorization_id: str = ""):
    ctx = _context(request, db, ref, authorization_id)
    if isinstance(ctx, HTMLResponse):
        return ctx
    resp = _signin_page(request, db, ref, authorization_id, ctx)
    _clear(resp, request, ref, SESSION)  # "use another account" lands here too
    return resp


def _signed_in(request: Request, ref: str, ctx, aid: str, user: dict, aal: str, amr: list):
    """The browser has signed in: remember it (its own session), bind the request, and go on."""
    proj, srv, client, pdb, row = ctx
    now = datetime.now(timezone.utc)

    def go(conn):
        _bind_user(conn, row, user["id"], aal, amr, now)
        return _next(request, conn, ref, srv, client, row, aid,
                     {"user": user, "aal": aal, "amr": amr, "auth_time": int(now.timestamp())})

    resp = _run(pdb, go)
    _set(resp, request, ref, SESSION, _browser_token(pdb, user["id"], aal, amr), BROWSER_TTL_S)
    return resp


@router.post("/signin")
async def signin(ref: str, request: Request, db: DB):
    from ..dataplane import _anon_limit_async, password_user
    from ..endusers import has_verified_factor

    await _anon_limit_async(request)
    form = await _form(request)
    aid = form.get("authorization_id") or ""
    ctx = _context(request, db, ref, aid)
    if isinstance(ctx, HTMLResponse):
        return ctx
    proj, srv, client, pdb, row = ctx
    if not _check_form(pdb, row, form):
        return error_page("Start again from the app", "This form has expired.", 403)
    email = str(form.get("email") or "").strip().lower()[:320]
    from ..endusers import settings_for

    confirm = bool(settings_for(db, proj).confirm_email)

    def go(conn):
        user = password_user(conn, email, str(form.get("password") or ""), confirm_email=confirm)
        if isinstance(user, errors.ControlPlaneError):
            return user
        if has_verified_factor(conn, user["id"]):
            conn.execute("UPDATE auth.oauth_authorizations SET mfa_user_id = %s WHERE id_hash = %s",
                         (user["id"], row["id_hash"]))
            return ("mfa", user)
        return ("ok", user)

    out = await run_in_threadpool(_run, pdb, go)  # password_user hashes: off the event loop
    if isinstance(out, errors.ControlPlaneError):
        return _signin_page(request, db, ref, aid, ctx, error=out.message, email=email,
                            status=429 if out.status_code == 429 else 401)
    now = int(time.time())
    if out[0] == "mfa":
        return _mfa_page(ref, aid, ctx)
    return _signed_in(request, ref, ctx, aid, out[1], "aal1", [{"method": "password", "timestamp": now}])


def _mfa_page(ref: str, aid: str, ctx, error: str | None = None, status: int = 200):
    proj, srv, client, pdb, row = ctx
    t = form_token(pdb, row["id_hash"], row["binding_hash"])
    err = f"<div class='notice err' role=alert>{e(error)}</div>" if error else ""
    return page("Two-step verification", f"<h1>Two-step verification</h1>{err}<p class=muted>Enter the 6-digit code "
                f"from your authenticator app.</p><form method=post action='{e(_cookie_path(ref))}/signin/mfa'>"
                f"<input type=hidden name=authorization_id value=\"{e(aid)}\"><input type=hidden name=t value=\"{e(t)}\">"
                "<label for=code>Code</label><input type=text id=code name=code inputmode=numeric "
                "autocomplete=one-time-code pattern='[0-9]*' maxlength=8 required><div class=row><button class=primary "
                "type=submit>Verify</button></div></form>", status)


@router.post("/signin/mfa")
async def signin_mfa(ref: str, request: Request, db: DB):
    """The second factor, for a user who has one: aal2, like /factors/{id}/verify (ten wrong codes lock
    each factor for 15 minutes; a code works once)."""
    from ..dataplane import _anon_limit_async, _fetch_user
    from ..endusers import FACTOR_LOCK_AFTER, FACTOR_LOCK_FOR, factors_of
    from .. import mfa

    await _anon_limit_async(request)
    form = await _form(request)
    aid = form.get("authorization_id") or ""
    ctx = _context(request, db, ref, aid)
    if isinstance(ctx, HTMLResponse):
        return ctx
    proj, srv, client, pdb, row = ctx
    if not _check_form(pdb, row, form) or row["mfa_user_id"] is None:
        return error_page("Start again from the app", "This form has expired.", 403)
    code = str(form.get("code") or "").strip()[:20]
    vault = request.app.state.platform.vault
    now = time.time()

    def go(conn):
        uid = row["mfa_user_id"]
        for f in factors_of(conn, uid):
            if f["status"] != "verified" or (f["locked_until"] and f["locked_until"] > datetime.now(timezone.utc)):
                continue
            step = mfa.match(vault.decrypt(f["secret_enc"].encode()).decode(), code, now, f["last_step"])
            if step is not None:
                conn.execute("UPDATE auth.mfa_factors SET last_step = %s, failures = 0, locked_until = NULL, "
                             "updated_at = now() WHERE id = %s", (step, f["id"]))
                return _fetch_user(conn, "id = %s", uid)
        # nosemgrep: sqlalchemy-execute-raw-query -- FACTOR_LOCK_AFTER and FACTOR_LOCK_FOR are module constants; the user id is bound
        conn.execute(f"""UPDATE auth.mfa_factors SET
            failures = CASE WHEN failures + 1 >= {FACTOR_LOCK_AFTER} THEN 0 ELSE failures + 1 END,
            locked_until = CASE WHEN failures + 1 >= {FACTOR_LOCK_AFTER} THEN now() + interval '{FACTOR_LOCK_FOR}'
                                ELSE locked_until END, updated_at = now()
            WHERE user_id = %s AND status = 'verified'""", (uid,))
        return None

    user = _run(pdb, go)
    if user is None:
        return _mfa_page(ref, aid, ctx, "That code isn't right. Try the current one.", 401)
    t = int(now)
    return _signed_in(request, ref, ctx, aid, user, "aal2",
                      [{"method": "password", "timestamp": t}, {"method": "totp", "timestamp": t}])


def return_url(request: Request, ref: str, aid: str) -> str:
    return f"{base_url(request)}{_cookie_path(ref)}/signin/return?{urlencode({'authorization_id': aid})}"


def is_return_url(request: Request, ref: str, url: str | None) -> bool:
    """Whether `url` is exactly this server's hosted sign-in return for project `ref` (the one
    redirect target a provider or magic-link sign-in may have besides the app's allowed origins)."""
    if not url or not isinstance(url, str) or len(url) > 500 or request is None:
        return False
    head, sep, query = url.partition("?")
    if head != f"{base_url(request)}{_cookie_path(ref)}/signin/return" or "#" in url:
        return False
    return bool(sep) and re.match(r"^authorization_id=[A-Za-z0-9_-]{20,100}$", query) is not None


def _new_verifier(pdb, row: dict) -> str:
    from ..oauth.flow import _b64

    v = _b64(secrets.token_bytes(48))
    _run(pdb, lambda conn: conn.execute("UPDATE auth.oauth_authorizations SET signin_verifier = %s WHERE id_hash = %s",
                                        (v, row["id_hash"])))
    return v


@router.get("/signin/provider")
def signin_provider(ref: str, request: Request, db: DB, authorization_id: str = "", provider: str = "", t: str = ""):
    """Sign in through one of the project's providers: the provider flow (strata/oauth) with this
    page's return URL as redirect_to and a PKCE verifier only the server knows."""
    from ..oauth.flow import s256

    ctx = _context(request, db, ref, authorization_id)
    if isinstance(ctx, HTMLResponse):
        return ctx
    proj, srv, client, pdb, row = ctx
    if not _check_form(pdb, row, {"t": t}):
        return error_page("Start again from the app", "This link has expired.", 403)
    v = _new_verifier(pdb, row)
    q = {"provider": provider[:80], "redirect_to": return_url(request, ref, authorization_id),
         "code_challenge": s256(v), "code_challenge_method": "S256"}
    return _go(f"/p/{ref}/auth/v1/authorize?{urlencode(q)}", 302)


@router.post("/signin/email")
async def signin_email(ref: str, request: Request, db: DB):
    from ..dataplane import _anon_limit_async
    from ..endusers import settings_for
    from ..oauth.flow import s256
    from ..oauth.otp import EMAIL, send_sign_in

    await _anon_limit_async(request)
    form = await _form(request)
    aid = form.get("authorization_id") or ""
    ctx = _context(request, db, ref, aid)
    if isinstance(ctx, HTMLResponse):
        return ctx
    proj, srv, client, pdb, row = ctx
    if not _check_form(pdb, row, form):
        return error_page("Start again from the app", "This form has expired.", 403)
    email = str(form.get("email") or "").strip().lower()
    if not EMAIL.match(email) or len(email) > 320:
        return _signin_page(request, db, ref, aid, ctx, error="Enter a valid email address.", status=422)
    v = _new_verifier(pdb, row)
    delivery = send_sign_in(request, pdb, settings_for(db, proj), email=email, create=True, data={},
                            redirect_to=return_url(request, ref, aid), challenge=s256(v))
    return _signin_page(request, db, ref, aid, ctx, notice="If you can sign in with that address, we sent you a link. "
                                                           "Open it in this browser.", link=(delivery or {}).get("link"))


@router.get("/signin/return")
def signin_return(ref: str, request: Request, db: DB, authorization_id: str = "", code: str = "",
                  error_description: str = ""):
    """Back from a provider or a magic link with the app-style ?code=, exchanged here with the
    verifier this request kept (so a code read from this URL is useless elsewhere)."""
    from ..dataplane import _fetch_user
    from ..oauth.flow import s256

    ctx = _context(request, db, ref, authorization_id)
    if isinstance(ctx, HTMLResponse):
        return ctx
    proj, srv, client, pdb, row = ctx
    if not code:
        return _signin_page(request, db, ref, authorization_id, ctx,
                            error=(error_description[:200] or "The sign-in didn't finish.") + " Try again.", status=400)
    v = row["signin_verifier"]

    def go(conn):
        r = conn.execute("UPDATE auth.flow_codes SET used_at = now() WHERE code_hash = %s AND used_at IS NULL AND "
                         "expires_at > now() RETURNING user_id, code_challenge, amr", (sha256(code),)).fetchone()
        conn.execute("UPDATE auth.oauth_authorizations SET signin_verifier = NULL WHERE id_hash = %s", (row["id_hash"],))
        if r is None or not v or not hmac.compare_digest(s256(v), r[1] or ""):
            return None
        return _fetch_user(conn, "id = %s", r[0]), r[2] if isinstance(r[2], list) else []

    out = _run(pdb, go)
    if not out or out[0] is None:
        return _signin_page(request, db, ref, authorization_id, ctx, error="That sign-in has expired. Try again.",
                            status=400)
    return _signed_in(request, ref, ctx, authorization_id, out[0], "aal1", out[1])


# ---- consent -------------------------------------------------------------------------------------

def _redirect_target(uri: str) -> tuple[str, str]:
    """(what the user is told, the CSP form-action source) for a redirect URI."""
    u = urlsplit(uri)
    if u.scheme in ("http", "https"):
        return u.netloc, f"{u.scheme}://{u.netloc}"
    return f"{u.scheme}:", f"{u.scheme}:"


def _scope_items(srv, scopes) -> str:
    known = supported_scopes(srv)
    return "".join(f"<li>{e(known.get(s, s))}<br><code>{e(s)}</code></li>" for s in scopes)


@router.get("/consent")
def consent_page(ref: str, request: Request, db: DB, authorization_id: str = ""):
    ctx = _context(request, db, ref, authorization_id)
    if isinstance(ctx, HTMLResponse):
        return ctx
    proj, srv, client, pdb, row = ctx
    who = _run(pdb, lambda conn: _browser_user(request, pdb, conn))
    if who is None or row["user_id"] is None or str(who["user"]["id"]) != str(row["user_id"]):
        return _go(f"{_cookie_path(ref)}/signin?authorization_id={quote(authorization_id)}")
    t = form_token(pdb, row["id_hash"], row["binding_hash"])
    shown, target = _redirect_target(row["redirect_uri"])
    warn = "" if client.verified else (
        "<div class=notice role=note><strong>This app isn't verified.</strong> It registered itself with "
        f"{e(proj.name)}, which hasn't reviewed it. Only allow it if you trust it and you started this.</div>")
    path = _cookie_path(ref)
    body = (f"<h1>Allow {e(client.name)}?</h1>{_app_header(client, proj)}{warn}"
            f"<p class=muted>Signed in as <strong>{e(who['user']['email'])}</strong> · "
            f"<a href=\"{e(path)}/signin?{e(urlencode({'authorization_id': authorization_id}))}\">Use another account</a></p>"
            f"<p>It will be able to:</p><ul class=scopes>{_scope_items(srv, row['scopes'])}</ul>"
            f"<p class=muted>Allowing sends you to <strong>{e(shown)}</strong>. You can remove its access at any time.</p>"
            f"<form method=post action='{e(path)}/consent'><input type=hidden name=authorization_id value=\"{e(authorization_id)}\">"
            f"<input type=hidden name=t value=\"{e(t)}\"><div class=row>"
            "<button type=submit name=decision value=deny>Deny</button>"
            "<button class=primary type=submit name=decision value=allow>Allow</button></div></form>")
    return page(f"Allow {client.name}?", body, form_targets=(target,))


@router.post("/consent")
async def consent(ref: str, request: Request, db: DB):
    form = await _form(request)
    aid = form.get("authorization_id") or ""
    ctx = _context(request, db, ref, aid)
    if isinstance(ctx, HTMLResponse):
        return ctx
    proj, srv, client, pdb, row = ctx
    if not _check_form(pdb, row, form):
        return error_page("Start again from the app", "This form has expired.", 403)
    decision = form.get("decision")

    def go(conn):
        who = _browser_user(request, pdb, conn)
        if who is None or row["user_id"] is None or str(who["user"]["id"]) != str(row["user_id"]):
            return None
        if decision == "allow":
            return _back(request, ref, row, code=_approve(conn, row))
        conn.execute("UPDATE auth.oauth_authorizations SET status = 'denied' WHERE id_hash = %s", (row["id_hash"],))
        return _back(request, ref, row, error="access_denied", error_description="the user denied the request")

    out = _run(pdb, go)
    if out is None:
        return _go(f"{_cookie_path(ref)}/signin?authorization_id={quote(aid)}")
    return out


# ---- the app's own sign-in and consent page ---------------------------------------------------------

def _app_ctx(request: Request, db, ref: str, aid: str):
    from ..dataplane import _signed_in, project_db

    pdb = project_db(request, db, ref)
    who = _signed_in(pdb, request.headers.get("apikey"), request.headers.get("authorization"))
    srv = server_for(db, pdb.project)
    if not srv.enabled:
        raise errors.NotFound("this project's OAuth server is off", error_code="oauth_server_disabled")
    row = _run(pdb, lambda conn: _load(conn, aid))
    if row is None or not row["live"] or row["status"] != "pending":
        raise errors.NotFound("this authorization request has expired or was used", error_code="authorization_not_found")
    if row["user_id"] is not None and str(row["user_id"]) != str(who.user_id):
        raise errors.Forbidden("this authorization request belongs to another user")
    client = client_of(db, pdb.project, row["client_id"])
    if client is None:
        raise errors.NotFound("this app was removed")
    return pdb, who, srv, client, row


def _app_bind(pdb, who, row):
    if row["user_id"] is None:
        _run(pdb, lambda conn: _bind_user(conn, row, who.user_id, who.claims.get("aal") or "aal1",
                                          who.claims.get("amr") or [], _ts(who.claims.get("iat"))))


@router.get("/authorizations/{authorization_id}")
def authorization_details(ref: str, authorization_id: str, request: Request, db: DB):
    """For the app's own consent page, with the user's own session (Authorization: Bearer): what the
    app asks for. The request is bound to this user. When the user already allowed these scopes, a
    `redirect_url` (with the code) comes back at once."""
    pdb, who, srv, client, row = _app_ctx(request, db, ref, authorization_id)
    _app_bind(pdb, who, row)
    known = supported_scopes(srv)
    out = {"authorization_id": authorization_id,
           "client": {"client_id": client.id, "name": client.name, "logo_url": client.logo_url if client.verified else None,
                      "verified": bool(client.verified), "dynamic": bool(client.dynamic)},
           "scopes": [{"name": s, "description": known.get(s, s)} for s in row["scopes"]],
           "redirect_uri": row["redirect_uri"], "user": {"id": str(who.user_id), "email": who.claims.get("email")}}
    if _run(pdb, lambda conn: _covered(conn, row["user_id"], client.id, list(row["scopes"]))):
        out["redirect_url"] = _run(pdb, lambda conn: _back(request, ref, row, code=_approve(conn, row))).headers["location"]
    return JSONResponse(out, headers=NO_STORE)


@router.post("/authorizations/{authorization_id}/consent")
async def authorization_consent(ref: str, authorization_id: str, request: Request, db: DB):
    """{"action": "approve" | "deny"} → {"redirect_url"}: send the browser there."""
    from ..dataplane import _body_json

    pdb, who, srv, client, row = _app_ctx(request, db, ref, authorization_id)
    body = await _body_json(request)
    action = body.get("action") if isinstance(body, dict) else None
    if action not in ("approve", "deny"):
        raise errors.InvalidRequest("action must be approve or deny")
    _app_bind(pdb, who, row)

    def go(conn):
        if action == "approve":
            return _back(request, ref, row, code=_approve(conn, row))
        conn.execute("UPDATE auth.oauth_authorizations SET status = 'denied' WHERE id_hash = %s", (row["id_hash"],))
        return _back(request, ref, row, error="access_denied", error_description="the user denied the request")

    return JSONResponse({"redirect_url": _run(pdb, go).headers["location"]}, headers=NO_STORE)
