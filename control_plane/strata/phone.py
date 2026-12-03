"""Phone sign-in with SMS codes, for a project's end users (Supabase's `signInWithOtp({phone})`).

  * POST /auth/v1/otp  {"phone": "+14155550123", "create_user"?: true}   sends a 6-digit code
  * POST /auth/v1/verify {"type": "sms", "phone": ..., "token": "123456"}  a session
  * PUT  /auth/v1/user {"phone": ...} (signed in) sends a code to a new number;
    POST /auth/v1/verify {"type": "phone_change", "phone": ..., "token": ...} (signed in) moves the
    user to it
  * POST /strata/v1/projects/{id}/auth/phone/test {"phone": ...} (owners): one test message

Codes. Six random digits, good for five minutes and one use, kept only as HMAC-SHA-256 under a key
derived from the master key (a copy of the project's database can't be used to test guesses). A
new code replaces the number's previous one. Five wrong codes end a code; ten wrong codes for a
number within 15 minutes lock that number for 15 minutes. With Twilio Verify, Twilio makes and
checks the code; the attempt counting and lockout here still apply.

Abuse (SMS pumping: someone sending codes to premium numbers they are paid for). Every send needs
the project's API key, and is limited per number (one a minute, five an hour), per client address
(ten an hour, and the anonymous request budget), by the project's country allow-list (calling-code
prefixes; default all), and by a daily cap per project that depends on the plan (counted in the
control plane, where a project's own SQL can't reset it).

Enumeration. `/otp` answers the same whether or not the number has an account (with
`create_user: false` and no account, nothing is sent, and the answer is still the same), and a wrong
code, an expired one and a number without a code all answer `invalid or expired code`.

Assurance. A phone code is one factor and SIMs can be swapped: the session is aal1, amr
[{"method": "otp"}]; policies that need more require aal2 (a TOTP factor or a passkey).
"""
from __future__ import annotations

from starlette.concurrency import run_in_threadpool
import hashlib
import hmac
import json
import logging
import re
import secrets
import time

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field
from sqlalchemy import update

from .. import clock, errors
from ..api.deps import CTX, DB
from ..models import StrataSmsUsage
from . import sms, tokens

router = APIRouter(prefix="/p/{ref}", tags=["strata data plane"])
manage = APIRouter(prefix="/strata/v1", tags=["strata"])
log = logging.getLogger("control_plane.strata")

E164 = re.compile(r"^\+[1-9][0-9]{6,14}$")
CODE_TTL_S = 300
MAX_TRIES_PER_CODE = 5
LOCK_AFTER = 10                 # wrong codes for one number ...
LOCK_WINDOW = "15 minutes"      # ... within this long lock it for as long again
PER_NUMBER_GAP_S = 60
PER_NUMBER_HOUR = 5
PER_IP_HOUR = 10
NO_PASSWORD = "phone$"          # users made by phone sign-in have no password (check_password says no)

SENT = {"message": "If this number can receive SMS, a code is on its way. It expires in 5 minutes."}


# A trunk zero written after the country code, as UK (and other) numbers often are: "+44 (0)20 ...".
# It isn't dialled from abroad and isn't part of the E.164 number.
_TRUNK_ZERO = re.compile(r"^\s*(\+|00)\s*([1-9][0-9]{0,2})\s*\(\s*0\s*\)")


def normalize(phone) -> str:
    p = _TRUNK_ZERO.sub(r"\1\2", str(phone or ""), count=1)
    p = re.sub(r"[\s().-]", "", p)[:20]
    if p.startswith("00"):
        p = "+" + p[2:]
    if not E164.match(p):
        raise errors.InvalidRequest("enter the phone number in international form",
                                    next_step="Start with + and the country code, such as +14155550123.")
    return p


def _code_hash(request: Request, project_id: str, phone: str, purpose: str, code: str) -> str:
    key = request.app.state.platform.vault.derive("strata-sms-otp")
    return hmac.new(key.encode(), f"{project_id}:{purpose}:{phone}:{code}".encode(), hashlib.sha256).hexdigest()


def _methods(db, proj):
    from .authmethods import methods_for

    return methods_for(db, proj)


def _country_ok(row, phone: str) -> bool:
    allowed = list(row.phone_countries or [])
    return not allowed or any(phone.startswith(p) for p in allowed)


def _ip(request: Request) -> str:
    """The per-address key: an IPv6 client by its /64 (clientip.address_key)."""
    from ..clientip import request_address_key

    return request_address_key(request)


async def _ip_limit(request: Request) -> None:
    """A bucket for SMS sends per client address, before the database is touched: the region's with
    CP_VALKEY_URL, else this process's. Its Valkey round trip runs off the event loop (TM-VALKEY-6)."""
    from ..limits import AnonymousLimiter

    st = request.app.state
    lim = getattr(st, "strata_sms_ip", None)
    if lim is None:
        # Twice the hourly count: the shared count in the project database is the exact limit.
        lim = st.strata_sms_ip = AnonymousLimiter(2 * PER_IP_HOUR, PER_IP_HOUR / 3600, name="sms.ip")
    if not await lim.allow_async(_ip(request)):
        raise errors.Throttled("too many codes requested from this address", retry_after=600,
                               next_step="Wait a while before asking for another code.")


def _provider_ctx(request: Request, db, proj, row) -> tuple[sms.Provider, dict]:
    from ..crypto import read_secret

    p = sms.PROVIDERS.get(row.phone_provider or "")
    s = request.app.state.platform.settings
    if p is None or not sms.available(s, p.kind):
        raise errors.Unavailable("phone sign-in isn't set up for this project", next_step="The project's owner "
                                 "chooses an SMS provider on the Authentication page.")
    secrets_ = json.loads(read_secret(db, request.app.state.platform.vault, row.phone_secret_ref,
                                      tenant_id=proj.tenant_id)) if row.phone_secret_ref else {}
    ctx = {"config": dict(row.phone_config or {}), "secrets": secrets_, "settings": s, "aws": None}
    if p.kind == "aws_sns":
        from .aws.core import owned as aws_owned

        conn = aws_owned(db, proj.id, proj.tenant_id)
        if conn is not None and conn.status == "verified" and conn.role_arn:
            ctx["aws"] = conn
        elif not s.strata_sms_sns_region:
            raise errors.Unavailable("Amazon SNS needs the project's AWS connection",
                                     next_step="Connect AWS in Settings, Integrations, or choose another provider.")
    return p, ctx


def _count_today(db, proj, cap: int) -> bool:
    """Count one SMS against the project's daily cap: False (and nothing counted) when it is reached."""
    day = clock.now().strftime("%Y-%m-%d")
    if db.get(StrataSmsUsage, (proj.id, day)) is None:
        db.add(StrataSmsUsage(project_id=proj.id, day=day, tenant_id=proj.tenant_id, sent=0))
        try:
            db.flush()
        except Exception:  # noqa: BLE001 - another request made today's row first
            db.rollback()
    res = db.execute(update(StrataSmsUsage).where(StrataSmsUsage.project_id == proj.id, StrataSmsUsage.day == day,
                                                  StrataSmsUsage.sent < cap)
                     .values(sent=StrataSmsUsage.sent + 1, updated_at=clock.now())
                     .execution_options(synchronize_session=False))
    db.commit()
    return res.rowcount == 1


def _message(proj, code: str, st) -> str:
    from .endusers import origin

    text = f"{code} is your {proj.name[:40]} code. It expires in 5 minutes. Don't share it."
    o = origin(st.site_url) if st.site_url else None
    if o and o.startswith("https://"):
        text += f"\n\n@{o.split('://', 1)[1]} #{code}"  # the WebOTP format: browsers can fill the code in
    return text


async def send_code(request: Request, db, pdb, phone: str, purpose: str, user_id: str | None, *, deliver: bool) -> dict:
    """Make a code for `phone` and send it (when `deliver`; otherwise everything but the send, so the
    reply and the work look the same). What the reply may carry beyond SENT: only a code shown in
    show-links mode with the test provider."""
    from ..metering import tenant_plan
    from ..models import Tenant
    from .dataplane import _owner, _run
    from .endusers import settings_for

    proj = pdb.project
    row = _methods(db, proj)
    if not row.phone_enabled:
        raise errors.InvalidRequest("phone sign-in is off for this project",
                                    next_step="Turn it on in the project's Authentication page, Phone.")
    if not _country_ok(row, phone):
        raise errors.InvalidRequest("this project doesn't send codes to this country",
                                    next_step="Use a number from a country the app supports.")
    provider, ctx = _provider_ctx(request, db, proj, row)
    await _ip_limit(request)
    ip = _ip(request)

    def limits(conn):
        r = conn.execute("SELECT count(*) FILTER (WHERE created_at > now() - make_interval(secs => %s)), count(*) "
                         "FROM auth.sms_sends WHERE phone = %s AND created_at > now() - interval '1 hour'",
                         (PER_NUMBER_GAP_S, phone)).fetchone()
        by_ip = conn.execute("SELECT count(*) FROM auth.sms_sends WHERE ip = %s AND created_at > now() - interval "
                             "'1 hour'", (ip,)).fetchone()[0]
        if r[0] or r[1] >= PER_NUMBER_HOUR:
            return errors.Throttled("a code was sent to this number moments ago", retry_after=PER_NUMBER_GAP_S,
                                    next_step="Wait a minute before asking for another code.")
        if by_ip >= PER_IP_HOUR:
            return errors.Throttled("too many codes requested from this address", retry_after=600,
                                    next_step="Wait a while before asking for another code.")
        conn.execute("INSERT INTO auth.sms_sends (phone, ip) VALUES (%s, %s)", (phone, ip))
        conn.execute("DELETE FROM auth.sms_sends WHERE created_at < now() - interval '1 day'")
        return None

    refused = _run(pdb, _owner(pdb), limits)
    if refused is not None:
        raise refused
    if deliver:
        cap = tenant_plan(db.get(Tenant, proj.tenant_id)).sms_per_day
        if not _count_today(db, proj, cap):
            raise errors.Throttled("this project has sent its SMS limit for today", retry_after=3600,
                                   next_step="Try again tomorrow, or sign in another way. Owners: upgrade the plan "
                                             "for a higher daily limit.")
    code = f"{secrets.randbelow(10 ** 6):06d}"
    h = _code_hash(request, proj.id, phone, purpose, code)

    def store(conn):
        conn.execute("UPDATE auth.otp_codes SET used_at = now() WHERE phone = %s AND purpose = %s AND used_at IS NULL",
                     (phone, purpose))
        conn.execute("DELETE FROM auth.otp_codes WHERE expires_at < now() - interval '1 day'")
        conn.execute("INSERT INTO auth.otp_codes (phone, purpose, user_id, code_hash, expires_at) VALUES "
                     "(%s, %s, %s, %s, now() + make_interval(secs => %s))", (phone, purpose, user_id, h, CODE_TTL_S))

    _run(pdb, _owner(pdb), store)
    if not deliver:
        return {}
    try:
        if provider.verify_service:
            provider.start(ctx, phone)
        else:
            provider.send(ctx, phone, _message(proj, code, settings_for(db, proj)))
    except sms.SmsError as exc:
        log.warning("end-user SMS not sent (%s): %s", provider.kind, exc)
        raise errors.Unavailable("the code couldn't be sent", retry_after=30,
                                 next_step="Try again in a moment, or sign in another way.") from None
    if provider.kind == "test":
        return {"delivery": {"code": code, "expires_in_s": CODE_TTL_S,
                             "reason": "the test SMS provider sends nothing, so the code is shown here (demo mode)"}}
    return {}


@router.post("/auth/v1/otp")
async def otp(ref: str, request: Request, db: DB):
    """Send a sign-in code: to a phone number here, or (a body with `email` and no `phone`) a magic
    link and email code, handed to strata/oauth/otp.py. One route, so neither shadows the other."""
    from .dataplane import _anon_limit_async, _body_json, _fetch_user, _owner, _run, caller, project_db

    body = await _body_json(request)  # Starlette caches the body, so the email path can read it again
    if isinstance(body, dict) and not body.get("phone") and body.get("email"):
        from .oauth.otp import otp_request

        return await otp_request(ref, request, db)
    await _anon_limit_async(request)
    pdb = project_db(request, db, ref)
    caller(pdb, request.headers.get("apikey"), request.headers.get("authorization"))
    if not isinstance(body, dict) or not body.get("phone"):
        raise errors.InvalidRequest("send the phone number", next_step='{"phone": "+14155550123"}')
    phone = normalize(body["phone"])
    create = body.get("create_user", (body.get("options") or {}).get("shouldCreateUser", True)) is not False
    exists = _run(pdb, _owner(pdb), lambda conn: _fetch_user(conn, "phone = %s", phone) is not None)
    out = await send_code(request, db, pdb, phone, "sms", None, deliver=exists or create)
    return {**SENT, **out}


class PhoneChangeIn(BaseModel):
    phone: str | None = Field(default=None, max_length=40)


USER_UPDATE_FIELDS = {"phone", "data", "password"}
# Sent by supabase-js's updateUser() for an email change's PKCE flow; there is no email change here.
USER_UPDATE_IGNORED = {"code_challenge", "code_challenge_method"}


@router.put("/auth/v1/user")
async def update_user(ref: str, request: Request, db: DB):
    """Change the signed-in user (supabase-js's auth.updateUser()):
      * `data`: merged into the user's metadata (`user_metadata`; a key set to null stays, as null).
      * `password`: the new password. Every other session of the user ends (their refresh tokens
        are revoked); a user with a second factor needs an aal2 session for it.
      * `phone`: a code goes to the new number, and `POST /verify {"type": "phone_change"}` finishes.
    The email address can't be changed here. With `phone`, the answer is the code's; otherwise the
    user, as GET /auth/v1/user's."""
    from .dataplane import (_anon_limit_async, _body_json, _fetch_user, _owner, _run, _signed_in, _user_view,
                            project_db)
    from .endusers import AalRequired, _aal, has_verified_factor
    from .oauth.flow import signs_in_with_sso

    await _anon_limit_async(request)
    pdb = project_db(request, db, ref)
    who = _signed_in(pdb, request.headers.get("apikey"), request.headers.get("authorization"))
    body = await _body_json(request)
    if not isinstance(body, dict):
        raise errors.InvalidRequest("send a JSON object", next_step='{"data": {...}}, {"password": ...} or {"phone": ...}')
    if "email" in body:
        raise errors.InvalidRequest("the email address can't be changed here",
                                    next_step="Change data, password or phone; to use another address, sign up with it.")
    unknown = set(body) - USER_UPDATE_FIELDS - USER_UPDATE_IGNORED
    fields = {k: v for k, v in body.items() if k in USER_UPDATE_FIELDS and v is not None}
    if unknown or not fields:
        raise errors.InvalidRequest("send what to change: data, password or phone",
                                    next_step='{"data": {...}}, {"password": ...} or {"phone": "+14155550123"}')
    if "data" in fields and not isinstance(fields["data"], dict):
        raise errors.InvalidRequest("data must be a JSON object")
    new_hash = None
    if "password" in fields:
        password = fields["password"]
        if not isinstance(password, str) or not 6 <= len(password) <= 200:  # the sign-up rule (_credentials)
            raise errors.InvalidRequest("the password must be 6 to 200 characters")
        new_hash = await run_in_threadpool(tokens.hash_password, password)  # slow on purpose: off the event loop
    phone = normalize(fields["phone"]) if "phone" in fields else None  # checked before anything is changed

    if "data" in fields or new_hash is not None:
        def go(conn):
            conn.execute("SELECT id FROM auth.users WHERE id = %s FOR UPDATE", (who.user_id,))
            if new_hash is not None:
                if signs_in_with_sso(conn, who.user_id):
                    # TM-IDENTITY-3: a user of the company's identity provider keeps signing in there; a
                    # password would outlive the IdP's MFA and offboarding.
                    return errors.Forbidden("this account signs in with single sign-on, so it has no password",
                                            next_step="Sign in through your organization's identity provider.")
                if has_verified_factor(conn, who.user_id) and _aal(who) != "aal2":
                    return AalRequired("changing the password needs a session verified with a second factor (aal2)",
                                       next_step="Challenge and verify a factor first.")
                # The caller's own session stays: its refresh token was issued with its access token
                # (iat), at sign-in or its latest refresh. Every other session's is revoked.
                conn.execute("UPDATE auth.users SET encrypted_password = %s WHERE id = %s", (new_hash, who.user_id))
                conn.execute("UPDATE auth.refresh_tokens SET revoked = true WHERE user_id = %s AND NOT revoked "
                             "AND created_at NOT BETWEEN to_timestamp(%s) - interval '2 seconds' "
                             "AND to_timestamp(%s) + interval '2 seconds'",
                             (who.user_id, int(who.claims.get("iat") or 0), int(who.claims.get("iat") or 0)))
            if "data" in fields:
                conn.execute("UPDATE auth.users SET raw_user_meta_data = raw_user_meta_data || %s::jsonb WHERE id = %s",
                             (json.dumps(fields["data"]), who.user_id))
            return _fetch_user(conn, "id = %s", who.user_id)

        user = _run(pdb, _owner(pdb), go)
        if isinstance(user, errors.ControlPlaneError):
            raise user
        if user is None:
            raise errors.Unauthorized("this user no longer exists")
        if phone is None:
            return _user_view(user)
    taken = _run(pdb, _owner(pdb), lambda conn: (_fetch_user(conn, "phone = %s", phone) or {}).get("id"))
    # A number another user has gets the same answer and no code (no enumeration).
    out = await send_code(request, db, pdb, phone, "phone_change", who.user_id, deliver=taken is None)
    return {**SENT, **out}


def verify_code(ref: str, request: Request, db, body: dict) -> dict:
    """POST /auth/v1/verify for `sms` and `phone_change` (dispatched from strata/endusers.py)."""
    from .dataplane import _fetch_user, _owner, _run, _session, _signed_in, caller, project_db

    pdb = project_db(request, db, ref)
    kind = str(body.get("type"))
    if kind == "phone_change":
        who = _signed_in(pdb, request.headers.get("apikey"), request.headers.get("authorization"))
    else:
        who = caller(pdb, request.headers.get("apikey"), request.headers.get("authorization"))
    phone = normalize(body.get("phone"))
    code = re.sub(r"\s", "", str(body.get("token") or ""))[:12]
    purpose = "phone_change" if kind == "phone_change" else "sms"
    row = _methods(db, pdb.project)
    if not row.phone_enabled:
        raise errors.InvalidRequest("phone sign-in is off for this project")
    provider, ctx = _provider_ctx(request, db, pdb.project, row)
    want = _code_hash(request, pdb.project.id, phone, purpose, code)
    bad = errors.Unauthorized("invalid or expired code", next_step="Ask for a new code and enter it within 5 minutes.")
    locked = errors.Throttled("too many wrong codes for this number", retry_after=900,
                              next_step="Wait 15 minutes, then ask for a new code.")

    def fail(conn):
        # nosemgrep: sqlalchemy-execute-raw-query -- LOCK_WINDOW and LOCK_AFTER are module constants; the phone number is bound
        conn.execute(f"""INSERT INTO auth.phone_attempts AS a (phone, failures) VALUES (%s, 1)
            ON CONFLICT (phone) DO UPDATE SET
              failures = CASE WHEN a.first_failure_at < now() - interval '{LOCK_WINDOW}' THEN 1 ELSE a.failures + 1 END,
              first_failure_at = CASE WHEN a.first_failure_at < now() - interval '{LOCK_WINDOW}' THEN now()
                                      ELSE a.first_failure_at END,
              locked_until = CASE WHEN a.first_failure_at >= now() - interval '{LOCK_WINDOW}'
                                   AND a.failures + 1 >= {LOCK_AFTER} THEN now() + interval '{LOCK_WINDOW}' END""",
                     (phone,))
        return bad  # committed, then raised

    def go(conn):
        lk = conn.execute("SELECT locked_until > now() FROM auth.phone_attempts WHERE phone = %s", (phone,)).fetchone()
        if lk and lk[0]:
            return locked
        c = conn.execute("SELECT id, code_hash, attempts, user_id FROM auth.otp_codes WHERE phone = %s AND purpose = %s "
                         "AND used_at IS NULL AND expires_at > now() ORDER BY created_at DESC LIMIT 1 FOR UPDATE",
                         (phone, purpose)).fetchone()
        if c is None or len(code) != 6 or not code.isdigit():
            return fail(conn)
        cid, h, attempts, owner = c
        if purpose == "phone_change" and str(owner) != str(who.user_id):
            return fail(conn)
        if attempts + 1 >= MAX_TRIES_PER_CODE:
            conn.execute("UPDATE auth.otp_codes SET attempts = attempts + 1, used_at = CASE WHEN attempts + 1 >= %s "
                         "THEN now() END WHERE id = %s", (MAX_TRIES_PER_CODE, cid))
        else:
            conn.execute("UPDATE auth.otp_codes SET attempts = attempts + 1 WHERE id = %s", (cid,))
        if provider.verify_service:
            try:
                ok = provider.check(ctx, phone, code)
            except sms.SmsError as exc:
                log.warning("end-user SMS code check failed (%s): %s", provider.kind, exc)
                return errors.Unavailable("the code couldn't be checked", retry_after=30)
        else:
            ok = hmac.compare_digest(h, want)
        if not ok:
            return fail(conn)
        conn.execute("UPDATE auth.otp_codes SET used_at = now() WHERE id = %s", (cid,))
        conn.execute("DELETE FROM auth.phone_attempts WHERE phone = %s", (phone,))
        now = int(time.time())
        if purpose == "phone_change":
            if _fetch_user(conn, "phone = %s", phone):
                return errors.Conflict("this number belongs to another user")
            conn.execute("UPDATE auth.users SET phone = %s, phone_confirmed_at = now() WHERE id = %s",
                         (phone, who.user_id))
            user = _fetch_user(conn, "id = %s", who.user_id)
            aal = who.claims.get("aal") or "aal1"
            amr = [m for m in (who.claims.get("amr") or []) if isinstance(m, dict)]
            return _session(pdb, conn, user, aal=aal if aal in ("aal1", "aal2") else "aal1",
                            amr=amr + [{"method": "otp", "provider": "phone_change", "timestamp": now}])
        user = _fetch_user(conn, "phone = %s", phone)
        if user is None:
            conn.execute("INSERT INTO auth.users (phone, phone_confirmed_at, encrypted_password, last_sign_in_at) "
                         "VALUES (%s, now(), %s, now())", (phone, NO_PASSWORD))
            user = _fetch_user(conn, "phone = %s", phone)
        else:
            conn.execute("UPDATE auth.users SET phone_confirmed_at = coalesce(phone_confirmed_at, now()), "
                         "last_sign_in_at = now() WHERE id = %s", (user["id"],))
        return _session(pdb, conn, user, aal="aal1", amr=[{"method": "otp", "timestamp": now}])

    out = _run(pdb, _owner(pdb), go)
    if isinstance(out, errors.ControlPlaneError):
        raise out
    return out


# ---- the console: a test message ------------------------------------------------------------------------

class TestIn(BaseModel):
    phone: str = Field(max_length=40)


@manage.post("/projects/{project_id}/auth/phone/test")
def test_send(project_id: str, body: TestIn, request: Request, db: DB, ctx: CTX):
    """Send one test message with the project's SMS provider (owners). Counts in the daily cap."""
    from ..authz import audit
    from ..metering import tenant_plan
    from ..models import Tenant
    from .authmethods import _owned

    proj = _owned(db, ctx, project_id)
    row = _methods(db, proj)
    phone = normalize(body.phone)
    if not row.phone_provider:
        raise errors.InvalidRequest("choose an SMS provider first")
    if not _country_ok(row, phone):
        raise errors.InvalidRequest("this number's country isn't on the project's allow-list")
    provider, pctx = _provider_ctx(request, db, proj, row)
    if not _count_today(db, proj, tenant_plan(db.get(Tenant, proj.tenant_id)).sms_per_day):
        raise errors.Throttled("this project has sent its SMS limit for today", retry_after=3600)
    try:
        provider.send(pctx, phone, f"A test message from {proj.name[:40]} on Strata: phone sign-in works.")
        result, detail = "ok", None
    except sms.SmsError as exc:
        result, detail = "failed", str(exc)[:300]
    audit(db, ctx, "project.auth_phone_test", tenant_id=proj.tenant_id, project_id=proj.id, result=result,
          provider=provider.kind)
    db.commit()
    if detail:
        raise errors.InvalidRequest(f"the test message wasn't sent: {detail}",
                                    next_step="Check the provider's settings and credentials.")
    return {"sent": True, "provider": provider.kind}
