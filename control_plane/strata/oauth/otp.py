"""Email magic links and one-time codes for a project's end users.

  POST /auth/v1/otp     {"email", "create_user"?: true, "redirect_to"?, "code_challenge"?, "data"?}
                        (supabase-js: signInWithOtp, `options.shouldCreateUser`, `options.emailRedirectTo`,
                        `options.data`) → one email with a link and a 6-digit code. Always the same reply.
  POST /auth/v1/verify  {"type": "email" | "magiclink", "email", "token": "123456"}   → a session
                        {"type": "magiclink" | "email", "token_hash": "<from the link>"} → a session
  GET  /auth/v1/verify?token=…&type=magiclink   the link's page: one button (a POST), so a mail
                        scanner that fetches the link doesn't use it up (TM-OAUTH-11). The button
                        then sends the user to redirect_to with ?code= (if the app sent a PKCE
                        challenge: exchange it with grant_type=pkce), #access_token= (only with the
                        implicit flow on), or ?token_hash=…&type=magiclink for the app to verify.

A link and its code are one record: single use (either spends both), ten minutes, kept as SHA-256
(the link, 256 bits) and HMAC-SHA-256 under the project's secret (the code, so a copy of the table
alone can't test the million candidates). Five wrong codes spend it; at most five emails an hour,
one a minute, per address; and the per-address request limit (TM-DATAPLANE-4) applies to every
call (TM-OAUTH-12). The reply to /otp is the same whether or not the address has an account, or
was sent anything (TM-OAUTH-13).
"""
from __future__ import annotations

import hashlib
import hmac
import html
import json
import logging
import re
import secrets
import time
from email.message import EmailMessage

from fastapi import APIRouter, Request

from ... import errors
from ...api.deps import DB
from ...crypto import sha256
from . import flow

router = APIRouter(prefix="/p/{ref}", tags=["strata data plane"])
log = logging.getLogger("control_plane.strata.oauth")

TTL_S = 600
PER_HOUR = 5
MIN_GAP_S = 60
MAX_ATTEMPTS = 5
EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
MESSAGE = "If this address can sign in, we sent it a sign-in link and code."


def _code_hash(secret: str, email: str, code: str) -> str:
    return hmac.new(secret.encode(), f"otp:{email}:{code}".encode(), hashlib.sha256).hexdigest()


def send_sign_in(request: Request, pdb, st, *, email: str, create: bool, data: dict, redirect_to: str | None,
                 challenge: str | None) -> dict:
    """Issue and deliver a magic link and code, within the address's quota. What the reply may carry
    (only in show-links mode); never whether anything was sent. Also the OAuth server's hosted sign-in."""
    from ..dataplane import _owner, _run
    from ..endusers import _link_base, project_email_allowed

    s = request.app.state.platform.settings
    mailed = bool(s.smtp_host)
    base = _link_base(request, mailed=mailed)

    def go(conn):
        row = conn.execute("SELECT count(*), max(extract(epoch FROM created_at)) FROM auth.otp_tokens "
                           "WHERE email = %s AND created_at > now() - interval '1 hour'", (email,)).fetchone()
        if row[0] >= PER_HOUR or (row[1] is not None and time.time() - float(row[1]) < MIN_GAP_S):
            log.info("end-user sign-in email not sent: the address's quota is used")
            return {}
        exists = conn.execute("SELECT 1 FROM auth.users WHERE email = %s", (email,)).fetchone() is not None
        if not exists and not create:
            return {}
        # A user who signs in through their company's identity provider (SAML) must keep doing so:
        # a link to the mailbox would skip the IdP (its MFA, its offboarding). Same reply as ever.
        if exists and conn.execute("SELECT to_regclass('auth.saml_identities')").fetchone()[0] is not None \
                and conn.execute("SELECT 1 FROM auth.saml_identities s JOIN auth.users u ON u.id = s.user_id "
                                   "WHERE u.email = %s", (email,)).fetchone() is not None:
            log.info("end-user sign-in email not sent: the address signs in with SSO")
            return {}
        if (mailed and base is None) or (not mailed and not s.strata_show_links):
            log.warning("end-user sign-in email not sent: email delivery isn't configured (CP_SMTP_HOST, CP_PUBLIC_URL)")
            return {}
        if mailed and not project_email_allowed(conn, s):
            return {}
        token, code = secrets.token_urlsafe(32), f"{secrets.randbelow(10 ** 6):06d}"
        # One live link and code per address: a new email retires the previous one.
        conn.execute("UPDATE auth.otp_tokens SET used_at = now() WHERE email = %s AND used_at IS NULL", (email,))
        conn.execute("DELETE FROM auth.otp_tokens WHERE created_at < now() - interval '1 day'")
        conn.execute("INSERT INTO auth.otp_tokens (email, link_hash, code_hash, create_user, user_data, redirect_to, "
                     "code_challenge, expires_at) VALUES (%s, %s, %s, %s, %s, %s, %s, now() + make_interval(secs => %s))",
                     (email, sha256(token), _code_hash(pdb.secret, email, code), create, json.dumps(data), redirect_to,
                      challenge, TTL_S))
        link = f"{base}/p/{pdb.project.id}/auth/v1/verify?token={token}&type=magiclink"
        if not mailed:
            return {"link": link, "code": code, "expires_in_s": TTL_S,
                    "reason": "email delivery isn't configured on this server, so the link and code are shown here "
                              "(demo mode)"}
        from ...mail import MailError, also_show_links, header_text, send

        msg = EmailMessage()
        msg["From"], msg["To"] = s.smtp_from, email
        msg["Subject"] = f"Your sign-in code for {header_text(pdb.project.name)}: {code}"
        msg.set_content(f"Sign in to {pdb.project.name}:\n\n{link}\n\nOr enter this code: {code}\n\n"
                        f"The link and code work once and expire in 10 minutes. If you didn't ask to sign in, "
                        f"ignore this email.")
        try:
            send(s, msg)
        except MailError:
            log.exception("end-user sign-in email failed")
        if also_show_links(s):
            return {"link": link, "code": code, "expires_in_s": TTL_S,
                    "reason": "email is only captured on this server (not delivered), so the link and code are also "
                              "shown here (testing)"}
        return {}

    return _run(pdb, _owner(pdb), go)


# Served through strata/phone.py's POST /auth/v1/otp (one route for phone and email).
async def otp_request(ref: str, request: Request, db: DB):
    from ..dataplane import _anon_limit_async, _body_json, caller, project_db
    from ..endusers import check_redirect, settings_for

    await _anon_limit_async(request)
    pdb = project_db(request, db, ref)
    caller(pdb, request.headers.get("apikey"), request.headers.get("authorization"))
    body = await _body_json(request)
    if not isinstance(body, dict):
        raise errors.InvalidRequest("send the email")
    opts = body.get("options") if isinstance(body.get("options"), dict) else {}
    email = str(body.get("email") or "").strip().lower()
    if not EMAIL.match(email) or len(email) > 320:
        raise errors.InvalidRequest("a valid email is required")
    create = body.get("create_user", opts.get("should_create_user", opts.get("shouldCreateUser", True)))
    create = create is not False
    data = body.get("data") if isinstance(body.get("data"), dict) else opts.get("data")
    data = data if isinstance(data, dict) and len(json.dumps(data)) <= 4000 else {}
    st = settings_for(db, pdb.project)
    redirect_to = check_redirect(st, request.query_params.get("redirect_to") or body.get("redirect_to")
                                 or opts.get("email_redirect_to") or opts.get("emailRedirectTo"), request)
    challenge = body.get("code_challenge")
    if challenge is not None:
        challenge = str(challenge)
        if str(body.get("code_challenge_method") or "s256").lower() != "s256" or not (43 <= len(challenge) <= 128):
            raise errors.InvalidRequest("code_challenge must be an S256 challenge")
    delivery = send_sign_in(request, pdb, st, email=email, create=create, data=data, redirect_to=redirect_to,
                            challenge=challenge)
    out = {"message": MESSAGE}
    if delivery:
        out["delivery"] = delivery
    return out


def _find_or_create(conn, row: dict) -> dict | None:
    from ..dataplane import _fetch_user

    user = _fetch_user(conn, "email = %s", row["email"])
    if user is None:
        if not row["create_user"]:
            return None
        conn.execute("INSERT INTO auth.users (email, encrypted_password, raw_user_meta_data, email_confirmed_at) "
                     "VALUES (%s, %s, %s, now()) ON CONFLICT (email) DO NOTHING",
                     (row["email"], flow.UNUSABLE_PASSWORD, json.dumps(row.get("user_data") or {})))
        user = _fetch_user(conn, "email = %s", row["email"])
    elif user.get("email_confirmed_at") is None:
        conn.execute("SELECT 1 FROM auth.users WHERE id = %s FOR UPDATE", (user["id"],))
        flow.claim_unconfirmed(conn, user["id"])  # the mailbox is proven: TM-OAUTH-4
    conn.execute("UPDATE auth.users SET last_sign_in_at = now() WHERE id = %s", (user["id"],))
    return _fetch_user(conn, "id = %s", user["id"])


COLS = "id, email, create_user, user_data, redirect_to, code_challenge, attempts, code_hash"


def _row(cur) -> dict | None:
    r = cur.fetchone()
    return dict(zip([c.name for c in cur.description], r)) if r else None


def _by_link(conn, token: str, *, consume: bool) -> dict | None:
    if not token or len(token) > 200:
        return None
    if consume:
        return _row(conn.execute(f"UPDATE auth.otp_tokens SET used_at = now() WHERE link_hash = %s AND used_at IS NULL "
                                 f"AND expires_at > now() RETURNING {COLS}", (sha256(token),)))
    return _row(conn.execute(f"SELECT {COLS} FROM auth.otp_tokens WHERE link_hash = %s AND used_at IS NULL "
                             f"AND expires_at > now()", (sha256(token),)))


def _by_code(conn, pdb, email: str, code: str):
    """The live record for `email` if `code` is its code. A wrong code counts; the fifth spends it."""
    row = _row(conn.execute(f"SELECT {COLS} FROM auth.otp_tokens WHERE email = %s AND used_at IS NULL "
                            f"AND expires_at > now() ORDER BY created_at DESC LIMIT 1 FOR UPDATE", (email,)))
    if row is None:
        return None
    if not (re.fullmatch(r"\d{6}", code) and hmac.compare_digest(_code_hash(pdb.secret, email, code), row["code_hash"])):
        conn.execute("UPDATE auth.otp_tokens SET attempts = attempts + 1, used_at = CASE WHEN attempts + 1 >= %s "
                     "THEN now() END WHERE id = %s", (MAX_ATTEMPTS, row["id"]))
        return None
    conn.execute("UPDATE auth.otp_tokens SET used_at = now() WHERE id = %s", (row["id"],))
    return row


def _bad():
    return errors.Unauthorized("the code or link is invalid or has expired",
                               next_step="Ask for a new one with POST /auth/v1/otp.", error_code="otp_expired")


async def verify_hook(ref: str, request: Request, db, body: dict, form: bool):
    """Called first by POST /auth/v1/verify (strata/endusers.py): handles magic links and codes, and
    answers None for anything else (a sign-up confirmation), which then goes on as before."""
    from ..dataplane import _owner, _run, _session, project_db

    kind = str(body.get("type") or "")
    if kind not in ("magiclink", "email"):
        return None
    token_hash = str(body.get("token_hash") or "")[:200]
    email = str(body.get("email") or "").strip().lower()[:320]
    code = str(body.get("token") or "")[:20]
    if form:
        if kind != "magiclink":
            return None
        return _landing_post(ref, request, db, str(body.get("token") or "")[:200])
    if kind == "email" and not email and not token_hash:
        return None  # {"type": "email", "token": <confirmation link token>}: a sign-up confirmation
    pdb = project_db(request, db, ref)
    now = int(time.time())

    def go(conn):
        if email:
            row = _by_code(conn, pdb, email, code)
            method = "otp"
        else:
            row = _by_link(conn, token_hash, consume=True)
            method = "magiclink"
        if row is None:
            return "fallthrough" if (kind == "email" and not email) else _bad()
        user = _find_or_create(conn, row)
        if user is None:
            return _bad()
        return _session(pdb, conn, user, aal="aal1", amr=[{"method": method, "timestamp": now}])

    out = _run(pdb, _owner(pdb), go)
    if out == "fallthrough":
        return None  # not a magic link: maybe a sign-up confirmation's token
    if isinstance(out, errors.ControlPlaneError):
        raise out
    return out


def landing_page(ref: str, db, token: str):
    """GET /auth/v1/verify?type=magiclink: a button, nothing used up yet."""
    from ..dataplane import live_project
    from ..endusers import _page

    proj = live_project(db, ref)
    if not token or len(token) > 200:
        return _page("This link is incomplete", "<p>Open the full link from your email.</p>", 400)
    return _page(f"Sign in to {proj.name}",
                 "<p>Press the button to finish signing in.</p><form method=post>"
                 f"<input type=hidden name=token value=\"{html.escape(token)}\">"
                 "<input type=hidden name=type value=magiclink>"
                 "<button type=submit>Sign in</button></form>")


def _landing_post(ref: str, request: Request, db, token: str):
    from ..dataplane import _owner, _run, _session, project_db
    from ..endusers import _page, origin, redirect_allowed, settings_for

    pdb = project_db(request, db, ref)
    st = settings_for(db, pdb.project)
    now = int(time.time())
    expired = _page("This link has expired", "<p>It may have been used already. Ask the app for a new sign-in "
                                            "email.</p>", 400)

    def go(conn):
        row = _by_link(conn, token, consume=False)
        if row is None:
            return None
        target = row["redirect_to"] if redirect_allowed(st, row["redirect_to"], request) else \
            (st.site_url if st.site_url and origin(st.site_url) else None)
        if target is None:
            return ("page", None)
        amr = [{"method": "magiclink", "timestamp": now}]
        if row["code_challenge"]:
            _by_link(conn, token, consume=True)
            user = _find_or_create(conn, row)
            if user is None:
                return None
            return ("go", flow.with_query(target, {"code": flow.issue_code(conn, user["id"], row["code_challenge"], amr)}))
        if getattr(st, "allow_implicit_flow", False):
            _by_link(conn, token, consume=True)
            user = _find_or_create(conn, row)
            if user is None:
                return None
            s = _session(pdb, conn, user, aal="aal1", amr=amr)
            return ("go", flow.with_fragment(target, {**{k: s[k] for k in ("access_token", "refresh_token", "expires_in",
                                                                          "expires_at", "token_type")},
                                                      "type": "magiclink"}))
        # Neither: the app verifies the link itself (POST /verify {type: magiclink, token_hash}).
        return ("go", flow.with_query(target, {"token_hash": token, "type": "magiclink"}))

    out = _run(pdb, _owner(pdb), go)
    if out is None:
        return expired
    if out[0] == "page":
        return _page("Finish signing in in the app", "<p>Enter the 6-digit code from the email in the app.</p>")
    return flow._go(out[1])
