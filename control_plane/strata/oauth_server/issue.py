"""Issuing the server's tokens: access tokens (RFC 9068 JWTs), ID tokens, grants and refresh tokens.

Access tokens carry what the project's REST API needs to run the request as the user, exactly like
their own session: sub, role=authenticated, aal and amr from the sign-in, email (with the `email`
scope), plus iss (this project's issuer), aud (the resource: the project's API or its MCP server),
scope, client_id, sid (the grant), ref and gen (the project and its key generation). A refresh
token comes with the `offline_access` scope; it is 256 random bits, kept as SHA-256, single use: each use returns a new one in the same grant,
and presenting a used one again revokes the whole grant (TM-OAUTHSRV-10).
"""
from __future__ import annotations

import json
import secrets
import time

from ...crypto import sha256
from . import keys
from .common import api_resource, issuer


def new_session(conn, *, user_id, client_id: str, scopes: list[str], resource: str | None, aal: str,
                amr: list | None, auth_time, nonce: str | None, generation: int) -> str:
    return str(conn.execute(
        "INSERT INTO auth.oauth_sessions (user_id, client_id, scopes, resource, aal, amr, auth_time, nonce, generation) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id",
        (user_id, client_id, scopes, resource, aal, json.dumps(amr or []), auth_time, nonce, generation)).fetchone()[0])


def new_refresh(conn, session_id: str, ttl_s: int) -> str:
    token = "ort_" + secrets.token_urlsafe(32)
    conn.execute("DELETE FROM auth.oauth_refresh_tokens WHERE expires_at < now() - interval '7 days'")
    conn.execute("INSERT INTO auth.oauth_refresh_tokens (token_hash, session_id, expires_at) VALUES "
                 "(%s, %s, now() + make_interval(secs => %s))", (sha256(token), session_id, ttl_s))
    return token


def revoke_session(conn, session_id, reason: str) -> None:
    conn.execute("UPDATE auth.oauth_sessions SET revoked_at = now(), revoked_reason = %s WHERE id = %s "
                 "AND revoked_at IS NULL", (reason, session_id))


def revoke_grants(conn, *, user_id=None, client_id: str | None = None, reason: str) -> int:
    """End every live grant of a user (for one client, or all), or of a client; drop the consents."""
    where, args = [], []
    if user_id is not None:
        where.append("user_id = %s")
        args.append(user_id)
    if client_id is not None:
        where.append("client_id = %s")
        args.append(client_id)
    if not where:
        raise ValueError("name a user or a client")
    w = " AND ".join(where)
    n = conn.execute(f"UPDATE auth.oauth_sessions SET revoked_at = now(), revoked_reason = %s WHERE {w} "
                     "AND revoked_at IS NULL", [reason, *args]).rowcount
    # nosemgrep: sqlalchemy-execute-raw-query -- WHERE built from constant conditions only; the values are bound
    conn.execute(f"DELETE FROM auth.oauth_consents WHERE {w}", args)
    return n


def access_token(db, platform, proj, base: str, *, client, scopes: list[str], aud: str, ttl_s: int,
                 generation: int, user: dict | None = None, sid: str | None = None, aal: str | None = None,
                 amr: list | None = None) -> tuple[str, int]:
    now = int(time.time())
    claims = {"iss": issuer(base, proj.id), "aud": aud, "iat": now, "exp": now + ttl_s, "jti": secrets.token_hex(12),
              "client_id": client.id, "scope": " ".join(scopes), "ref": proj.id, "gen": generation}
    if user is not None:
        claims.update(sub=str(user["id"]), role="authenticated", sid=sid, aal=aal or "aal1", amr=amr or [])
        if "email" in scopes:
            claims["email"] = user["email"]
    else:
        claims.update(sub=client.id, role="anon")  # client_credentials: the client itself
    return keys.sign(db, platform, proj, claims, typ="at+jwt"), now + ttl_s


def id_token(db, platform, proj, base: str, *, client, user: dict, scopes: list[str], nonce: str | None,
             auth_time, aal: str | None, amr: list | None) -> str:
    now = int(time.time())
    claims = {"iss": issuer(base, proj.id), "aud": client.id, "azp": client.id, "sub": str(user["id"]), "iat": now,
              "exp": now + 3600, "acr": aal or "aal1",
              "amr": [m.get("method") for m in (amr or []) if isinstance(m, dict) and m.get("method")]}
    if auth_time is not None:
        claims["auth_time"] = int(auth_time.timestamp()) if hasattr(auth_time, "timestamp") else int(auth_time)
    if nonce:
        claims["nonce"] = nonce
    claims.update(profile_claims(user, scopes))
    return keys.sign(db, platform, proj, claims, typ="JWT")


def profile_claims(user: dict, scopes: list[str]) -> dict:
    out: dict = {}
    if "email" in scopes:
        out.update(email=user["email"], email_verified=user.get("email_confirmed_at") is not None)
    if "profile" in scopes:
        meta = user.get("raw_user_meta_data") or {}
        for k, src in (("name", ("full_name", "name")), ("picture", ("avatar_url", "picture"))):
            v = next((meta.get(s) for s in src if isinstance(meta.get(s), str) and meta.get(s)), None)
            if v:
                out[k] = v[:500]
    return out


def default_aud(base: str, ref: str, resource: str | None) -> str:
    return resource or api_resource(base, ref)
