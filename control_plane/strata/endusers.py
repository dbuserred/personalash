"""A Strata project's end users: confirmation emails, redirect allow-lists, and TOTP factors.

Served under /p/{project_id}/auth/v1 next to sign-up and sign-in (strata/dataplane.py):
  * GET|POST /verify   follow a confirmation link (GET shows a page with a button, so a mail
                       scanner that fetches links doesn't use them up; POST confirms)
  * POST /resend       another confirmation link, within the per-user hourly quota
  * /factors           enroll, list, challenge, verify and unenroll TOTP factors (Supabase-style)

Confirmation ("Confirm email", per project; on for projects made after it existed). Sign-up then
creates an unconfirmed user and emails a link; the reply is the same whether or not the address
already has an account, so sign-up can't be used to find out who does. An unconfirmed user gets
no tokens (`email_not_confirmed`). Each link is single-use, expires after 24 hours, is kept
hashed, and carries the password of the sign-up it was sent for: a repeat sign-up by someone
else never changes the password of a pending user, and the link the owner of the address opens
confirms the password they chose. After confirming, the user is sent to `redirect_to` only when
its origin is the project's site URL or on its redirect allow-list (exact origin match).

Assurance levels. Access tokens carry `aal` ("aal1" after a password, "aal2" after a TOTP code)
and `amr` (how the user authenticated). `auth.aal()` returns it inside Postgres, so a policy can
require a second factor:  `using (auth.aal() = 'aal2')`. A refresh keeps the level. Adding a factor
when the user already has one, and removing a verified factor, need aal2.
"""
from __future__ import annotations

from starlette.concurrency import run_in_threadpool
import hashlib
import html
import json
import logging
import secrets
import time
import uuid
from email.message import EmailMessage
from urllib.parse import quote, urlsplit

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel, Field

from .. import errors
from ..api.deps import CTX, DB
from ..models import Project, StrataAuthSettings
from . import mfa, tokens

router = APIRouter(prefix="/p/{ref}", tags=["strata data plane"])
manage = APIRouter(prefix="/strata/v1", tags=["strata"])
log = logging.getLogger("control_plane.strata")

LINK_TTL_S = 24 * 3600
LINKS_PER_HOUR = 5             # confirmation emails per user per hour
FACTOR_LOCK_AFTER = 10         # wrong codes for one factor ...
FACTOR_LOCK_FOR = "15 minutes"  # ... lock it for this long
CHALLENGE_TTL_S = 300
MAX_FACTORS = 10
MAX_REDIRECTS = 20


class EmailNotConfirmed(errors.ControlPlaneError):
    status_code, code = 403, "email_not_confirmed"


class AalRequired(errors.ControlPlaneError):
    status_code, code = 403, "insufficient_aal"


# ---- settings ---------------------------------------------------------------------------------------------

def settings_for(db, proj: Project) -> StrataAuthSettings:
    """The project's auth settings; a project without a row (made after these settings existed)
    has confirmation on. Not added to the session: reading never writes."""
    row = db.get(StrataAuthSettings, proj.id)
    return row if row is not None else StrataAuthSettings(project_id=proj.id, tenant_id=proj.tenant_id,
                                                          confirm_email=True, site_url=None, redirect_urls=[])


def origin(url: str) -> str | None:
    """scheme://host[:port] of an http(s) URL, lowercased, default ports dropped; None otherwise."""
    try:
        u = urlsplit(str(url or "").strip())
        port = u.port
    except ValueError:
        return None
    if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password:
        return None
    host = u.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    default = {"http": 80, "https": 443}[u.scheme]
    return f"{u.scheme}://{host}" + (f":{port}" if port and port != default else "")


def allowed_origins(st: StrataAuthSettings) -> set[str]:
    out = {o for o in (origin(u) for u in (st.redirect_urls or [])) if o}
    if st.site_url and origin(st.site_url):
        out.add(origin(st.site_url))
    return out


def redirect_allowed(st: StrataAuthSettings, url: str | None, request: Request | None = None) -> bool:
    """Whether `url` may be a redirect target now: its origin is the site URL's or on the allow-list,
    or (with `request`) it is exactly the OAuth server's hosted sign-in return for this project
    (strata/oauth_server/authorize.py)."""
    if not url:
        return False
    if origin(url) in allowed_origins(st):
        return True
    from .oauth_server.authorize import is_return_url

    return request is not None and is_return_url(request, st.project_id, url)


def check_redirect(st: StrataAuthSettings, redirect_to: str | None, request: Request | None = None) -> str | None:
    """`redirect_to` if its origin is exactly the site URL's or one on the allow-list; refused
    otherwise (no open redirect). None when none was asked for."""
    if not redirect_to:
        return None
    if len(redirect_to) > 2000 or not redirect_allowed(st, redirect_to, request):
        raise errors.InvalidRequest("redirect_to isn't allowed for this project",
                                    next_step="Add its origin to the redirect allow-list on the project's "
                                              "Authentication page, or leave it out.")
    return redirect_to


def _settings_view(st: StrataAuthSettings) -> dict:
    return {"confirm_email": bool(st.confirm_email), "site_url": st.site_url,
            "redirect_urls": list(st.redirect_urls or []),
            "mail_configured": None, "mail_mode": None}


def _mail_view(settings) -> dict:
    """For the console's banner: none (no relay: a warning), capture (an info note: email is caught
    for testing, not delivered) or delivered (nothing to say)."""
    from ..mail import delivery_mode

    mode = delivery_mode(settings)
    return {"mail_configured": mode != "none", "mail_mode": mode}


class AuthSettingsIn(BaseModel):
    confirm_email: bool | None = None
    site_url: str | None = Field(default=None, max_length=500)
    redirect_urls: list[str] | None = Field(default=None, max_length=MAX_REDIRECTS)


@manage.get("/projects/{project_id}/auth/settings")
def get_auth_settings(project_id: str, request: Request, db: DB, ctx: CTX):
    from ..api.projects import _project_for
    from ..authz import VIEWER

    proj = _project_for(db, ctx, project_id, VIEWER, "project.read")
    out = _settings_view(settings_for(db, proj))
    out.update(_mail_view(request.app.state.platform.settings))
    return out


@manage.patch("/projects/{project_id}/auth/settings")
def update_auth_settings(project_id: str, body: AuthSettingsIn, request: Request, db: DB, ctx: CTX):
    """Change the project's end-user auth settings (editors; not environment-bound identities)."""
    from ..api.projects import _project_for
    from ..authz import EDITOR, audit

    proj = _project_for(db, ctx, project_id, EDITOR, "project.auth_settings")
    row = db.get(StrataAuthSettings, proj.id)
    if row is None:
        row = StrataAuthSettings(project_id=proj.id, tenant_id=proj.tenant_id, confirm_email=True, redirect_urls=[])
        db.add(row)
    if body.site_url is not None:
        if body.site_url.strip() and origin(body.site_url) is None:
            raise errors.InvalidRequest("the site URL must be an http or https address",
                                        next_step="For example https://app.example.com.")
        row.site_url = body.site_url.strip() or None
    if body.redirect_urls is not None:
        cleaned = []
        for u in body.redirect_urls:
            o = origin(u)
            if o is None:
                raise errors.InvalidRequest(f"{str(u)[:100]!r} isn't an http or https address",
                                            next_step="Enter origins such as https://app.example.com or "
                                                      "http://localhost:3000.")
            if o not in cleaned:
                cleaned.append(o)
        row.redirect_urls = cleaned
    if body.confirm_email is not None:
        row.confirm_email = body.confirm_email
    audit(db, ctx, "project.auth_settings", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
          confirm_email=row.confirm_email, site_url=row.site_url, redirect_urls=row.redirect_urls)
    db.commit()
    out = _settings_view(row)
    out.update(_mail_view(request.app.state.platform.settings))
    return out


# ---- confirmation links ----------------------------------------------------------------------------------

def _sha(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def project_email_allowed(conn, settings) -> bool:
    """The project's end-user auth emails in the last 24 hours (confirmation links, magic links and
    codes, counted from their tokens in the project's own database) are under its daily cap. Over
    it nothing is sent, and the reply is the same as ever (no oracle)."""
    cap = int(getattr(settings, "strata_project_emails_per_day", 0) or 0)
    if cap <= 0:
        return True
    n = conn.execute("SELECT (SELECT count(*) FROM auth.email_tokens WHERE created_at > now() - interval '1 day') + "
                     "(SELECT count(*) FROM auth.otp_tokens WHERE created_at > now() - interval '1 day')").fetchone()[0]
    if n >= cap:
        log.warning("end-user email not sent: the project sent its daily cap (%d emails in 24 hours)", cap)
        return False
    return True


def _link_base(request: Request, *, mailed: bool) -> str | None:
    """As for console links (TM-ACCOUNTS-1): a mailed link is built only from CP_PUBLIC_URL."""
    public = request.app.state.platform.settings.public_url.rstrip("/")
    if mailed:
        return public or None
    return public or str(request.base_url).rstrip("/")


def send_confirmation(request: Request, pdb, conn, user_id, email: str, password_hash: str,
                      redirect_to: str | None) -> dict:
    """Issue and deliver a confirmation link, within the hourly quota. What the reply may carry
    (only a link shown in show-links mode); never whether a link was sent."""
    s = request.app.state.platform.settings
    recent = conn.execute("SELECT count(*) FROM auth.email_tokens WHERE user_id = %s "
                          "AND created_at > now() - interval '1 hour'", (user_id,)).fetchone()[0]
    if recent >= LINKS_PER_HOUR:
        log.info("end-user confirmation not sent: %d already sent to this user in the last hour", recent)
        return {}
    mailed = bool(s.smtp_host)
    base = _link_base(request, mailed=mailed)
    if mailed and base is None:
        log.error("end-user confirmation email not sent: CP_SMTP_HOST is set but CP_PUBLIC_URL is not")
        return {}
    if not mailed and not s.strata_show_links:
        log.warning("end-user confirmation link not sent: email delivery isn't configured (CP_SMTP_HOST)")
        return {}
    if mailed and not project_email_allowed(conn, s):
        return {}
    token = secrets.token_urlsafe(32)
    conn.execute("INSERT INTO auth.email_tokens (token_hash, user_id, purpose, redirect_to, password_hash, expires_at) "
                 "VALUES (%s, %s, 'signup', %s, %s, now() + make_interval(secs => %s))",
                 (_sha(token), user_id, redirect_to, password_hash, LINK_TTL_S))
    link = f"{base}/p/{pdb.project.id}/auth/v1/verify?token={token}&type=signup"
    if not mailed:
        return {"link": link, "expires_in_s": LINK_TTL_S,
                "reason": "email delivery isn't configured on this server, so the link is shown here (demo mode)"}
    from ..mail import MailError, also_show_links, header_text, send

    msg = EmailMessage()
    msg["From"], msg["To"] = s.smtp_from, email
    msg["Subject"] = f"Confirm your email for {header_text(pdb.project.name)}"
    msg.set_content(f"Confirm your email to finish signing up for {pdb.project.name}:\n\n{link}\n\n"
                    f"This link confirms the sign-up made just now, with the password chosen then. It works once "
                    f"and expires in 24 hours. If you didn't sign up, ignore this email.")
    try:
        send(s, msg)
    except MailError:
        log.exception("end-user confirmation email failed")
    if also_show_links(s):
        return {"link": link, "expires_in_s": LINK_TTL_S, "reason": "email is only captured on this server (not delivered), so the link is also shown here (testing)"}
    return {}


def _confirm(conn, token: str, password: str | None) -> tuple[str | None, str | None]:
    """Use a link: the user is confirmed with the password of the sign-up the link was sent for,
    and the user's other pending links stop working. (user_id, redirect_to), or (None, reason)."""
    row = conn.execute("SELECT user_id, redirect_to, password_hash FROM auth.email_tokens WHERE token_hash = %s "
                       "AND used_at IS NULL AND expires_at > now() FOR UPDATE", (_sha(token),)).fetchone()
    if row is None:
        return None, "invalid"
    user_id, redirect_to, pw_hash = row
    if password is not None and not tokens.check_password(password, pw_hash):
        return None, "password"
    conn.execute("UPDATE auth.email_tokens SET used_at = now() WHERE token_hash = %s", (_sha(token),))
    conn.execute("UPDATE auth.email_tokens SET used_at = now() WHERE user_id = %s AND used_at IS NULL", (user_id,))
    conn.execute("UPDATE auth.users SET email_confirmed_at = coalesce(email_confirmed_at, now()), "
                 "encrypted_password = CASE WHEN email_confirmed_at IS NULL THEN %s ELSE encrypted_password END "
                 "WHERE id = %s", (pw_hash, user_id))
    return str(user_id), redirect_to


_PAGE_HEADERS = {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; "
                                            "frame-ancestors 'none'; base-uri 'none'",
                 "X-Frame-Options": "DENY", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}


def _page(title: str, body: str, status: int = 200) -> HTMLResponse:
    return HTMLResponse(
        "<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width,"
        "initial-scale=1'><title>" + html.escape(title) + "</title><style>body{font:16px/1.5 system-ui,sans-serif;"
        "max-width:28rem;margin:4rem auto;padding:0 16px;color:#111;background:#fff}button{font:inherit;padding:.6rem "
        "1.2rem;border-radius:8px;border:0;background:#2563eb;color:#fff;cursor:pointer}@media(prefers-color-scheme:"
        "dark){body{color:#eee;background:#111}}</style><h1>" + html.escape(title) + "</h1>" + body,
        status_code=status, headers=_PAGE_HEADERS)


@router.get("/auth/v1/verify")
def verify_page(ref: str, request: Request, db: DB, token: str = "", type: str = "signup"):
    """The page an emailed link opens: one button that confirms (a POST), so a link scanner that
    fetches the link doesn't use it up."""
    from .dataplane import live_project

    if type == "magiclink":
        from .oauth.otp import landing_page

        return landing_page(ref, db, token)  # a sign-in link (strata/oauth/otp.py)
    proj = live_project(db, ref)
    if not token or len(token) > 200:
        return _page("This link is incomplete", "<p>Open the full link from your email.</p>", 400)
    return _page(f"Confirm your email for {proj.name}",
                 "<p>Press the button to confirm your email address.</p><form method=post>"
                 f"<input type=hidden name=token value=\"{html.escape(token)}\">"
                 f"<input type=hidden name=type value=\"{html.escape(type[:20])}\">"
                 "<button type=submit>Confirm my email</button></form>")


@router.post("/auth/v1/verify")
async def verify(ref: str, request: Request, db: DB):
    """Confirm an email. JSON (`{"type": "signup", "token": ..., "password"?: ...}`) answers JSON;
    the form from the emailed page answers with a redirect to the allowed `redirect_to`, the site
    URL, or a page saying it worked. With `password`, the link confirms only if it is the password
    of the sign-up the link was sent for."""
    from .dataplane import _anon_limit_async, _owner, _run, project_db

    await _anon_limit_async(request)
    form = "application/x-www-form-urlencoded" in (request.headers.get("content-type") or "")
    if form:
        from urllib.parse import parse_qs

        q = parse_qs((await request.body()).decode(errors="replace"))
        body = {k: v[0] for k, v in q.items()}
    else:
        from .dataplane import _body_json

        body = await _body_json(request)
        if not isinstance(body, dict):
            raise errors.InvalidRequest("send type and token")
    if not form and str(body.get("type") or "") in ("sms", "phone_change"):
        from .phone import verify_code  # phone sign-in and phone change (strata/phone.py)

        return verify_code(ref, request, db, body)
    from .oauth.otp import verify_hook

    signed_in = await verify_hook(ref, request, db, body, form)  # magic links and email codes (strata/oauth)
    if signed_in is not None:
        return signed_in
    if str(body.get("type") or "signup") not in ("signup", "email"):
        raise errors.InvalidRequest("type must be signup")
    token = str(body.get("token") or body.get("token_hash") or "")[:200]
    password = body.get("password")
    pdb = project_db(request, db, ref)
    # Checking a password hashes (slow on purpose): off the event loop.
    user_id, info = await run_in_threadpool(_run, pdb, _owner(pdb), lambda conn: _confirm(conn, token, None if password is None else str(password)))
    st = settings_for(db, pdb.project)
    if user_id is None:
        if form:
            return _page("This link has expired", "<p>It may have been used already. Ask the app to send another "
                                                  "confirmation email.</p>", 400)
        if info == "password":
            raise errors.Forbidden("that isn't the password this sign-up was made with")
        raise errors.InvalidRequest("this link is invalid or has expired",
                                    next_step="Ask for another one with POST /auth/v1/resend.")
    # The redirect is re-checked against the current settings: an origin removed since sign-up is
    # no longer a target.
    target = info if info and origin(info) in allowed_origins(st) else (st.site_url if st.site_url and origin(st.site_url) else None)
    if form:
        if target:
            sep = "&" if "#" in target else "#"
            return RedirectResponse(f"{target}{sep}type=signup&email_confirmed=true", status_code=303,
                                    headers={"Referrer-Policy": "no-referrer", "Cache-Control": "no-store"})
        return _page("Your email is confirmed", f"<p>You can now sign in to {html.escape(pdb.project.name)}.</p>")
    return {"confirmed": True, "user_id": user_id, "redirect_to": target}


@router.post("/auth/v1/resend")
async def resend(ref: str, request: Request, db: DB):
    """Another confirmation email (`{"type": "signup", "email": ...}`). The same reply for every
    address."""
    from .dataplane import _anon_limit_async, _body_json, _owner, _run, caller, project_db

    await _anon_limit_async(request)
    pdb = project_db(request, db, ref)
    caller(pdb, request.headers.get("apikey"), request.headers.get("authorization"))
    body = await _body_json(request)
    if not isinstance(body, dict) or str(body.get("type") or "signup") != "signup":
        raise errors.InvalidRequest("send type signup and the email")
    email = str(body.get("email") or "").strip().lower()[:320]
    st = settings_for(db, pdb.project)
    redirect_to = check_redirect(st, request.query_params.get("redirect_to") or body.get("redirect_to")
                                 or (body.get("options") or {}).get("email_redirect_to"))

    def go(conn):
        row = conn.execute("SELECT id, encrypted_password FROM auth.users WHERE email = %s AND email_confirmed_at IS NULL",
                           (email,)).fetchone()
        if row is None:
            return {}
        # The link carries the password of the latest pending sign-up.
        last = conn.execute("SELECT password_hash FROM auth.email_tokens WHERE user_id = %s AND used_at IS NULL "
                            "AND expires_at > now() ORDER BY created_at DESC LIMIT 1", (row[0],)).fetchone()
        return send_confirmation(request, pdb, conn, row[0], email, last[0] if last else row[1], redirect_to)

    delivery = _run(pdb, _owner(pdb), go) if st.confirm_email else {}
    out = {"message": "If this address has a sign-up waiting for confirmation, we sent another link."}
    if delivery:
        out["delivery"] = delivery
    return out


def signup_confirming(request: Request, pdb, st: StrataAuthSettings, email: str, password: str, meta: dict,
                      redirect_to: str | None) -> dict:
    """Sign-up with confirmation on. The same reply for a new address, a pending one and one that
    already has an account (TM-ACCOUNTS-14): no session, and a link only for the first two."""
    from .dataplane import _fetch_user, _owner, _run

    new_hash = tokens.hash_password(password)  # spent in every case, so timing doesn't tell them apart

    def go(conn):
        user = _fetch_user(conn, "email = %s", email)
        if user is None:
            conn.execute("INSERT INTO auth.users (email, encrypted_password, raw_user_meta_data) VALUES (%s, %s, %s)",
                         (email, new_hash, json.dumps(meta)))
            user = _fetch_user(conn, "email = %s", email)
            return send_confirmation(request, pdb, conn, user["id"], email, new_hash, redirect_to)
        if user.get("email_confirmed_at") is None:
            # Pending: the user's password is not touched; this sign-up gets its own link, which
            # confirms this sign-up's password if it is the one opened.
            return send_confirmation(request, pdb, conn, user["id"], email, new_hash, redirect_to)
        return {}  # already confirmed: nothing sent, nothing changed

    delivery = _run(pdb, _owner(pdb), go)
    out = {"user": None, "session": None, "confirmation_required": True,
           "message": "Check your email for a link to confirm your address."}
    if delivery:
        out["delivery"] = delivery
    return out


# ---- TOTP factors -------------------------------------------------------------------------------------

def _factor_view(f: dict) -> dict:
    return {"id": str(f["id"]), "friendly_name": f.get("friendly_name"), "factor_type": f["factor_type"],
            "status": f["status"], "created_at": f["created_at"].isoformat(),
            "updated_at": f["updated_at"].isoformat()}


FACTOR_COLS = "id, user_id, friendly_name, factor_type, status, secret_enc, last_step, failures, locked_until, " \
              "created_at, updated_at"


def _rows(cur) -> list[dict]:
    names = [c.name for c in cur.description]
    return [dict(zip(names, r)) for r in cur.fetchall()]


def factors_of(conn, user_id) -> list[dict]:
    # nosemgrep: sqlalchemy-execute-raw-query -- FACTOR_COLS is a module constant; the user id is bound
    return _rows(conn.execute(f"SELECT {FACTOR_COLS} FROM auth.mfa_factors WHERE user_id = %s ORDER BY created_at",
                              (user_id,)))


def _uuid(s: str) -> str:
    try:
        return str(uuid.UUID(str(s)))
    except ValueError:
        raise errors.NotFound("factor not found") from None


def _aal(who) -> str:
    return who.claims.get("aal") or "aal1"


def _vault(request: Request):
    return request.app.state.platform.vault


async def _signed_in_pdb(request: Request, db, ref: str):
    from .dataplane import _signed_in, project_db

    pdb = project_db(request, db, ref)
    who = _signed_in(pdb, request.headers.get("apikey"), request.headers.get("authorization"))
    return pdb, who


@router.get("/auth/v1/factors")
async def list_factors(ref: str, request: Request, db: DB):
    from .dataplane import _owner, _run

    pdb, who = await _signed_in_pdb(request, db, ref)
    rows = _run(pdb, _owner(pdb), lambda conn: factors_of(conn, who.user_id))
    return {"all": [_factor_view(f) for f in rows], "totp": [_factor_view(f) for f in rows if f["status"] == "verified"]}


@router.post("/auth/v1/factors")
async def enroll(ref: str, request: Request, db: DB):
    """Start a TOTP factor: the secret, as an otpauth:// URI, an SVG QR code and text. It counts
    once verified. A user who already has a verified factor needs aal2 to add another (otherwise
    a stolen password would be enough to add the thief's own phone and reach aal2)."""
    from .dataplane import _body_json, _owner, _run
    from . import qr

    pdb, who = await _signed_in_pdb(request, db, ref)
    body = await _body_json(request, default={})
    if not isinstance(body, dict) or str(body.get("factor_type") or "totp") != "totp":
        raise errors.InvalidRequest("factor_type must be totp")
    name = str(body.get("friendly_name") or "")[:100] or None
    issuer = str(body.get("issuer") or pdb.project.name)[:100]
    secret = mfa.new_secret()
    enc = _vault(request).encrypt_for(pdb.project.tenant_id, secret.encode()).decode()

    def go(conn):
        conn.execute("SELECT id FROM auth.users WHERE id = %s FOR UPDATE", (who.user_id,))
        mine = factors_of(conn, who.user_id)
        if has_verified_factor(conn, who.user_id) and _aal(who) != "aal2":
            return AalRequired("adding another factor needs a session verified with a current one (aal2)",
                               next_step="Challenge and verify an existing factor first.")
        if name and any(f["friendly_name"] == name for f in mine):
            return errors.Conflict("a factor with this friendly_name already exists")
        # Unverified factors older than a day are abandoned enrolments.
        conn.execute("DELETE FROM auth.mfa_factors WHERE user_id = %s AND status = 'unverified' "
                     "AND created_at < now() - interval '1 day'", (who.user_id,))
        if len(factors_of(conn, who.user_id)) >= MAX_FACTORS:
            return errors.Conflict(f"a user can have at most {MAX_FACTORS} factors",
                                   next_step="Remove one you no longer use.")
        cur = conn.execute("INSERT INTO auth.mfa_factors (user_id, friendly_name, secret_enc) VALUES (%s, %s, %s) "
                           "RETURNING id", (who.user_id, name, enc))
        return str(cur.fetchone()[0])

    fid = _run(pdb, _owner(pdb), go)
    if isinstance(fid, errors.ControlPlaneError):
        raise fid
    email = str(who.claims.get("email") or who.user_id)
    uri = mfa.otpauth_uri(secret, email, issuer)
    return {"id": fid, "type": "totp", "friendly_name": name,
            "totp": {"qr_code": "data:image/svg+xml;utf-8," + quote(qr.svg(uri)), "secret": secret, "uri": uri}}


@router.post("/auth/v1/factors/{factor_id}/challenge")
async def challenge(ref: str, factor_id: str, request: Request, db: DB):
    from .dataplane import _owner, _run

    pdb, who = await _signed_in_pdb(request, db, ref)
    fid = _uuid(factor_id)

    def go(conn):
        ok = conn.execute("SELECT 1 FROM auth.mfa_factors WHERE id = %s AND user_id = %s", (fid, who.user_id)).fetchone()
        if not ok:
            return None
        conn.execute("DELETE FROM auth.mfa_challenges WHERE expires_at < now() - interval '1 day'")
        return conn.execute("INSERT INTO auth.mfa_challenges (factor_id, expires_at) VALUES "
                            "(%s, now() + make_interval(secs => %s)) RETURNING id, extract(epoch FROM expires_at)",
                            (fid, CHALLENGE_TTL_S)).fetchone()

    row = _run(pdb, _owner(pdb), go)
    if row is None:
        raise errors.NotFound("factor not found")
    return {"id": str(row[0]), "type": "totp", "expires_at": int(row[1])}


@router.post("/auth/v1/factors/{factor_id}/verify")
async def verify_factor(ref: str, factor_id: str, request: Request, db: DB):
    """A code for a challenge of this factor. Right: the factor is verified (if it wasn't), and a
    new session at aal2 is issued. Wrong: counted, and ten wrong codes lock the factor for 15
    minutes. A code is accepted once (its 30-second step is recorded), a challenge is used once."""
    from .dataplane import _body_json, _owner, _run, _session

    pdb, who = await _signed_in_pdb(request, db, ref)
    fid = _uuid(factor_id)
    body = await _body_json(request)
    if not isinstance(body, dict):
        raise errors.InvalidRequest("send challenge_id and code")
    try:
        cid = str(uuid.UUID(str(body.get("challenge_id") or "")))
    except ValueError:
        raise errors.InvalidRequest("challenge_id is required") from None
    code = str(body.get("code") or "")[:20]
    vault = _vault(request)
    now = time.time()
    bad = errors.Unauthorized("invalid code", next_step="Enter the current 6-digit code from the authenticator app.")

    def go(conn):
        rows = _rows(conn.execute(f"SELECT {FACTOR_COLS}, locked_until > now() AS locked FROM auth.mfa_factors "
                                  "WHERE id = %s AND user_id = %s FOR UPDATE", (fid, who.user_id)))
        if not rows:
            return errors.NotFound("factor not found")
        f = rows[0]
        if f["locked"]:
            return errors.Throttled("too many wrong codes for this factor", retry_after=900,
                                    next_step="Wait 15 minutes, then try again.")
        ch = conn.execute("SELECT 1 FROM auth.mfa_challenges WHERE id = %s AND factor_id = %s AND verified_at IS NULL "
                          "AND expires_at > now()", (cid, fid)).fetchone()
        if ch is None:
            return errors.Unauthorized("this challenge has expired or was used", next_step="Create a new challenge.")
        secret = vault.decrypt(f["secret_enc"].encode()).decode()
        step = mfa.match(secret, code, now, f["last_step"])
        if step is None:
            # nosemgrep: sqlalchemy-execute-raw-query -- FACTOR_LOCK_AFTER and FACTOR_LOCK_FOR are module constants; the id is bound
            conn.execute(f"""UPDATE auth.mfa_factors SET
                failures = CASE WHEN failures + 1 >= {FACTOR_LOCK_AFTER} THEN 0 ELSE failures + 1 END,
                locked_until = CASE WHEN failures + 1 >= {FACTOR_LOCK_AFTER} THEN now() + interval '{FACTOR_LOCK_FOR}'
                                    ELSE locked_until END,
                updated_at = now() WHERE id = %s""", (fid,))
            return bad  # committed, then raised
        conn.execute("UPDATE auth.mfa_challenges SET verified_at = now() WHERE id = %s", (cid,))
        conn.execute("UPDATE auth.mfa_factors SET status = 'verified', last_step = %s, failures = 0, "
                     "locked_until = NULL, updated_at = now() WHERE id = %s", (step, fid))
        user = _fetch(conn, who.user_id)
        if user is None:
            return errors.Unauthorized("this user no longer exists")
        amr = [m for m in (who.claims.get("amr") or []) if isinstance(m, dict) and m.get("method") != "totp"]
        return _session(pdb, conn, user, aal="aal2", amr=amr + [{"method": "totp", "timestamp": int(now)}])

    out = _run(pdb, _owner(pdb), go)
    if isinstance(out, errors.ControlPlaneError):
        raise out
    return out


def _fetch(conn, user_id):
    from .dataplane import _fetch_user

    return _fetch_user(conn, "id = %s", user_id)


@router.delete("/auth/v1/factors/{factor_id}")
async def unenroll(ref: str, factor_id: str, request: Request, db: DB):
    """Remove a factor. A verified one needs aal2 (so a stolen password can't strip the second
    factor); a pending one doesn't."""
    from .dataplane import _owner, _run

    pdb, who = await _signed_in_pdb(request, db, ref)
    fid = _uuid(factor_id)

    def go(conn):
        row = conn.execute("SELECT status FROM auth.mfa_factors WHERE id = %s AND user_id = %s FOR UPDATE",
                           (fid, who.user_id)).fetchone()
        if row is None:
            return errors.NotFound("factor not found")
        if row[0] == "verified" and _aal(who) != "aal2":
            return AalRequired("removing a verified factor needs a session verified with a second factor (aal2)",
                               next_step="Challenge and verify a factor first.")
        conn.execute("DELETE FROM auth.mfa_factors WHERE id = %s", (fid,))
        return {"id": fid}

    out = _run(pdb, _owner(pdb), go)
    if isinstance(out, errors.ControlPlaneError):
        raise out
    return out


def has_verified_factor(conn, user_id) -> bool:
    """A verified TOTP factor, or a passkey registered with user verification (strata/passkeys.py):
    what keeps a session at aal2 across refreshes, and what adding another factor must prove."""
    return conn.execute("SELECT 1 FROM auth.mfa_factors WHERE user_id = %s AND status = 'verified' "
                        "UNION ALL SELECT 1 FROM auth.passkeys WHERE user_id = %s AND user_verified LIMIT 1",
                        (user_id, user_id)).fetchone() is not None

