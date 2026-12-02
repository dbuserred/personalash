"""Passkeys (WebAuthn) for a project's end users, under /p/{project}/auth/v1/passkeys:

  * POST /register/options, /register/verify   a signed-in user adds a passkey
  * POST /authenticate/options, /authenticate/verify   sign in with a passkey: usernameless (a
    discoverable credential; the browser offers the user's passkeys), or with `email` to list that
    user's credentials (allowCredentials)
  * GET /passkeys, PATCH /passkeys/{id} {"friendly_name"}, DELETE /passkeys/{id}

The project's owner turns passkeys on and sets the RP ID (the domain passkeys are bound to) on the
Authentication page (strata/authmethods.py). Origins are the project's allow-listed origins on that
domain, compared exactly.

Assurance. A passkey verified with user verification (PIN or biometrics: something the user has and
is or knows, phishing-resistant) gives aal2, amr [{"method": "webauthn"}]; one without it gives aal1.
A user who already has a verified TOTP factor or a user-verified passkey needs aal2 to add a passkey,
and removing a user-verified passkey needs aal2 (as for TOTP factors, so a stolen password alone
can't add the thief's authenticator or remove the user's).

Enumeration. Options with `email` answer with that user's credential IDs, or, for an address without
an account or without passkeys, one ID derived from the address under a key derived from the master
key: the same shape, stable across requests. Verification failures all answer the same.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import time
import uuid

from fastapi import APIRouter, Request

from .. import errors
from ..api.deps import DB
from . import webauthn_core as wa

router = APIRouter(prefix="/p/{ref}", tags=["strata data plane"])

MAX_PASSKEYS = 10


def _rp(db, pdb) -> tuple[str, list[str]]:
    from .authmethods import methods_for, rp_origins
    from .endusers import settings_for

    row = methods_for(db, pdb.project)
    if not row.passkeys_enabled or not row.passkey_rp_id:
        raise errors.InvalidRequest("passkeys are off for this project",
                                    next_step="The project's owner turns them on in the Authentication page, Passkeys.")
    origins = rp_origins(settings_for(db, pdb.project), row.passkey_rp_id)
    if not origins:
        raise errors.InvalidRequest("no allowed origin is on the project's passkey domain",
                                    next_step="Add your app's origin to the redirect allow-list.")
    return row.passkey_rp_id, origins


def _view(r: dict) -> dict:
    return {"id": str(r["id"]), "friendly_name": r.get("friendly_name"), "aaguid": r.get("aaguid"),
            "backed_up": bool(r.get("backed_up")), "user_verified": bool(r.get("user_verified")),
            "transports": r.get("transports") or [], "created_at": r["created_at"].isoformat(),
            "last_used_at": r["last_used_at"].isoformat() if r.get("last_used_at") else None}


COLS = "id, user_id, credential_id, public_key, sign_count, aaguid, transports, backed_up, user_verified, " \
       "friendly_name, created_at, last_used_at"


def _rows(cur) -> list[dict]:
    names = [c.name for c in cur.description]
    return [dict(zip(names, r)) for r in cur.fetchall()]


def passkeys_of(conn, user_id) -> list[dict]:
    # nosemgrep: sqlalchemy-execute-raw-query -- COLS is a module constant; the user id is bound
    return _rows(conn.execute(f"SELECT {COLS} FROM auth.passkeys WHERE user_id = %s ORDER BY created_at", (user_id,)))


def _handle(conn, user_id) -> bytes:
    row = conn.execute("SELECT handle FROM auth.webauthn_handles WHERE user_id = %s", (user_id,)).fetchone()
    if row:
        return bytes(row[0])
    h = wa.new_user_handle()
    conn.execute("INSERT INTO auth.webauthn_handles (user_id, handle) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                 (user_id, h))
    return bytes(conn.execute("SELECT handle FROM auth.webauthn_handles WHERE user_id = %s", (user_id,)).fetchone()[0])


def _new_challenge(conn, purpose: str, user_id=None) -> bytes:
    c = wa.new_challenge()
    conn.execute("DELETE FROM auth.webauthn_challenges WHERE expires_at < now() - interval '1 hour'")
    conn.execute("INSERT INTO auth.webauthn_challenges (challenge_hash, purpose, user_id, expires_at) VALUES "
                 "(%s, %s, %s, now() + make_interval(secs => %s))", (wa.challenge_hash(c), purpose, user_id,
                                                                     wa.CHALLENGE_TTL_S))
    return c


def _use_challenge(conn, cred: dict, purpose: str, user_id=None) -> bytes | None:
    """The challenge the credential signed, if this project issued it for `purpose` (and this user),
    unused and unexpired: marked used here, before the signature is checked."""
    c = wa.client_challenge(cred)
    if not c:
        return None
    row = conn.execute("UPDATE auth.webauthn_challenges SET used_at = now() WHERE challenge_hash = %s AND purpose = %s "
                       "AND used_at IS NULL AND expires_at > now() AND user_id IS NOT DISTINCT FROM %s RETURNING 1",
                       (wa.challenge_hash(c), purpose, user_id)).fetchone()
    return c if row else None


async def _signed_in(request: Request, db, ref: str):
    from .endusers import _signed_in_pdb

    return await _signed_in_pdb(request, db, ref)


def _aal(who) -> str:
    return who.claims.get("aal") or "aal1"


# ---- adding a passkey ----------------------------------------------------------------------------------

@router.post("/auth/v1/passkeys/register/options")
async def register_options(ref: str, request: Request, db: DB):
    from .dataplane import _fetch_user, _owner, _run
    from .endusers import AalRequired, has_verified_factor

    pdb, who = await _signed_in(request, db, ref)
    rp_id, _ = _rp(db, pdb)

    def go(conn):
        conn.execute("SELECT id FROM auth.users WHERE id = %s FOR UPDATE", (who.user_id,))
        if has_verified_factor(conn, who.user_id) and _aal(who) != "aal2":
            return AalRequired("adding a passkey needs a session verified with a second factor (aal2)",
                               next_step="Sign in with an existing passkey, or verify a TOTP factor, first.")
        mine = passkeys_of(conn, who.user_id)
        if len(mine) >= MAX_PASSKEYS:
            return errors.Conflict(f"a user can have at most {MAX_PASSKEYS} passkeys",
                                   next_step="Remove one you no longer use.")
        user = _fetch_user(conn, "id = %s", who.user_id)
        name = (user or {}).get("email") or (user or {}).get("phone") or "user"
        return wa.registration_options(rp_id=rp_id, rp_name=pdb.project.name, user_handle=_handle(conn, who.user_id),
                                       user_name=name, display_name=name,
                                       exclude=[bytes(p["credential_id"]) for p in mine], require_uv=False,
                                       challenge=_new_challenge(conn, "register", who.user_id))

    out = _run(pdb, _owner(pdb), go)
    if isinstance(out, errors.ControlPlaneError):
        raise out
    return out


@router.post("/auth/v1/passkeys/register/verify")
async def register_verify(ref: str, request: Request, db: DB):
    from .dataplane import _body_json, _owner, _run

    pdb, who = await _signed_in(request, db, ref)
    rp_id, origins = _rp(db, pdb)
    body = await _body_json(request)
    if not isinstance(body, dict):
        raise errors.InvalidRequest("send the credential")
    cred = wa.parse_credential(body.get("credential"))
    name = str(body.get("friendly_name") or "")[:100] or None

    def go(conn):
        challenge = _use_challenge(conn, cred, "register", who.user_id)
        if challenge is None:
            return wa.rejected()
        try:
            v = wa.verify_registration(cred, challenge=challenge, rp_id=rp_id, origins=origins, require_uv=False)
        except errors.ControlPlaneError as exc:
            return exc
        if len(passkeys_of(conn, who.user_id)) >= MAX_PASSKEYS:
            return errors.Conflict(f"a user can have at most {MAX_PASSKEYS} passkeys")
        if conn.execute("SELECT 1 FROM auth.passkeys WHERE credential_id = %s", (v["credential_id"],)).fetchone():
            return errors.Conflict("this passkey is already registered")
        cur = conn.execute(f"INSERT INTO auth.passkeys (user_id, credential_id, public_key, sign_count, aaguid, "
                           f"transports, backed_up, user_verified, friendly_name) VALUES "
                           f"(%s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING {COLS}",
                           (who.user_id, v["credential_id"], v["public_key"], v["sign_count"], v["aaguid"],
                            json.dumps(wa.transports(cred)), v["backed_up"], v["user_verified"], name))
        return _view(_rows(cur)[0])

    out = _run(pdb, _owner(pdb), go)
    if isinstance(out, errors.ControlPlaneError):
        raise out
    return out


# ---- signing in ----------------------------------------------------------------------------------------

def _decoy_id(request: Request, project_id: str, email: str) -> bytes:
    key = request.app.state.platform.vault.derive("strata-passkey-decoy")
    return hmac.new(key.encode(), f"{project_id}:{email}".encode(), hashlib.sha256).digest()


@router.post("/auth/v1/passkeys/authenticate/options")
async def authenticate_options(ref: str, request: Request, db: DB):
    from .dataplane import _anon_limit_async, _body_json, _fetch_user, _owner, _run, caller, project_db

    await _anon_limit_async(request)
    pdb = project_db(request, db, ref)
    caller(pdb, request.headers.get("apikey"), request.headers.get("authorization"))
    rp_id, _ = _rp(db, pdb)
    body = await _body_json(request, default={})
    email = str((body or {}).get("email") or "").strip().lower()[:320] if isinstance(body, dict) else ""

    def go(conn):
        allow = []
        if email:
            user = _fetch_user(conn, "email = %s", email)
            if user is not None:
                allow = [(bytes(p["credential_id"]), p["transports"]) for p in passkeys_of(conn, user["id"])]
            if not allow:
                allow = [(_decoy_id(request, pdb.project.id, email), ["internal", "hybrid"])]
        return wa.authentication_options(rp_id=rp_id, allow=allow, require_uv=False,
                                         challenge=_new_challenge(conn, "authenticate"))

    return _run(pdb, _owner(pdb), go)


@router.post("/auth/v1/passkeys/authenticate/verify")
async def authenticate_verify(ref: str, request: Request, db: DB):
    from .dataplane import _anon_limit_async, _body_json, _fetch_user, _owner, _run, _session, caller, project_db

    await _anon_limit_async(request)
    pdb = project_db(request, db, ref)
    caller(pdb, request.headers.get("apikey"), request.headers.get("authorization"))
    rp_id, origins = _rp(db, pdb)
    body = await _body_json(request)
    if not isinstance(body, dict):
        raise errors.InvalidRequest("send the credential")
    cred = wa.parse_credential(body.get("credential"))
    rid = wa.raw_id(cred)

    def go(conn):
        challenge = _use_challenge(conn, cred, "authenticate")
        if challenge is None or rid is None:
            return wa.rejected()
        # nosemgrep: sqlalchemy-execute-raw-query -- COLS is a module constant; the credential id is bound
        rows = _rows(conn.execute(f"SELECT {COLS} FROM auth.passkeys WHERE credential_id = %s FOR UPDATE", (rid,)))
        if not rows:
            return wa.rejected()
        pk = rows[0]
        uh = wa.user_handle(cred)
        if uh is not None:
            h = conn.execute("SELECT handle FROM auth.webauthn_handles WHERE user_id = %s", (pk["user_id"],)).fetchone()
            if h is None or not hmac.compare_digest(bytes(h[0]), uh):
                return wa.rejected()
        try:
            v = wa.verify_authentication(cred, challenge=challenge, rp_id=rp_id, origins=origins,
                                         public_key=bytes(pk["public_key"]), sign_count=pk["sign_count"],
                                         require_uv=False)
        except errors.ControlPlaneError as exc:
            return exc
        conn.execute("UPDATE auth.passkeys SET sign_count = %s, last_used_at = now(), backed_up = %s, "
                     "user_verified = user_verified OR %s WHERE id = %s",
                     (v["sign_count"], v["backed_up"], v["user_verified"], pk["id"]))
        user = _fetch_user(conn, "id = %s", pk["user_id"])
        if user is None:
            return wa.rejected()
        conn.execute("UPDATE auth.users SET last_sign_in_at = now() WHERE id = %s", (user["id"],))
        aal = "aal2" if v["user_verified"] else "aal1"
        return _session(pdb, conn, user, aal=aal, amr=[{"method": "webauthn", "timestamp": int(time.time())}])

    out = _run(pdb, _owner(pdb), go)
    if isinstance(out, errors.ControlPlaneError):
        raise out
    return out


# ---- managing passkeys ---------------------------------------------------------------------------------

def _uuid(s: str) -> str:
    try:
        return str(uuid.UUID(str(s)))
    except ValueError:
        raise errors.NotFound("passkey not found") from None


@router.get("/auth/v1/passkeys")
async def list_passkeys(ref: str, request: Request, db: DB):
    from .dataplane import _owner, _run

    pdb, who = await _signed_in(request, db, ref)
    return {"passkeys": [_view(p) for p in _run(pdb, _owner(pdb), lambda conn: passkeys_of(conn, who.user_id))]}


@router.patch("/auth/v1/passkeys/{passkey_id}")
async def rename_passkey(ref: str, passkey_id: str, request: Request, db: DB):
    from .dataplane import _body_json, _owner, _run

    pdb, who = await _signed_in(request, db, ref)
    pid = _uuid(passkey_id)
    body = await _body_json(request)
    name = str((body or {}).get("friendly_name") or "")[:100] if isinstance(body, dict) else ""
    if not name:
        raise errors.InvalidRequest("send friendly_name")
    # nosemgrep: sqlalchemy-execute-raw-query -- COLS is a module constant; the values are bound
    rows = _run(pdb, _owner(pdb), lambda conn: _rows(conn.execute(
        f"UPDATE auth.passkeys SET friendly_name = %s WHERE id = %s AND user_id = %s RETURNING {COLS}",
        (name, pid, who.user_id))))
    if not rows:
        raise errors.NotFound("passkey not found")
    return _view(rows[0])


@router.delete("/auth/v1/passkeys/{passkey_id}")
async def delete_passkey(ref: str, passkey_id: str, request: Request, db: DB):
    from .dataplane import _owner, _run
    from .endusers import AalRequired

    pdb, who = await _signed_in(request, db, ref)
    pid = _uuid(passkey_id)

    def go(conn):
        row = conn.execute("SELECT user_verified FROM auth.passkeys WHERE id = %s AND user_id = %s FOR UPDATE",
                           (pid, who.user_id)).fetchone()
        if row is None:
            return errors.NotFound("passkey not found")
        if row[0] and _aal(who) != "aal2":
            return AalRequired("removing a passkey needs a session verified with a second factor (aal2)",
                               next_step="Sign in with a passkey, or verify a TOTP factor, first.")
        conn.execute("DELETE FROM auth.passkeys WHERE id = %s", (pid,))
        return {"id": pid, "deleted": True}

    out = _run(pdb, _owner(pdb), go)
    if isinstance(out, errors.ControlPlaneError):
        raise out
    return out
