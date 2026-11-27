"""Accepting the OAuth server's access tokens where a user's own session works (TM-OAUTHSRV-9).

A bearer token that is an ES256 JWT with a `kid` is one of this server's (the project's own keys and
sessions are HS256). It is accepted only if:
  * its signature verifies under one of *this* project's keys (its JWKS, from the control plane's
    store, cached briefly; an unknown kid reloads it), and its `typ` is `at+jwt` (an ID token,
    signed with the same key, is not an access token);
  * `ref` is this project, `gen` its current key generation (rotating the API keys ends them too),
    `iss` this project's issuer, and `aud` names the resource being called: the project's API
    (`<base>/p/<ref>`) for /rest and /storage, its MCP server (`<base>/p/<ref>/mcp`) for /mcp;
  * it hasn't expired, and the client it was issued to still exists;
  * for a user's token, the grant (`sid`) it was issued under is still live: revoking the app, the
    user's consent, a refresh-token replay or the user signing out end it at once (checked in
    ProjectDB.connect, next to signed_out_at).
The request then runs as `authenticated` with the token's claims (so auth.uid(), auth.aal(),
auth.client_id() and auth.has_scope() work in policies), or, for a client_credentials token (no
user), as `anon` with the client's claims. Never service_role.
"""
from __future__ import annotations

import threading
import time

from sqlalchemy import select

from ... import errors
from ...models import StrataOauthClient
from . import keys
from .common import api_resource, mcp_resource

LEEWAY_S = 30
CLIENTS_TTL_S = 15
_lock = threading.Lock()
_clients: dict[str, tuple[float, set]] = {}


def forget(project_id: str) -> None:
    with _lock:
        _clients.pop(project_id, None)


def live_clients(sessions, project_id: str) -> set[str]:
    now = time.monotonic()
    with _lock:
        hit = _clients.get(project_id)
    if hit and hit[0] > now:
        return hit[1]
    with sessions() as db:
        ids = set(db.scalars(select(StrataOauthClient.id).where(StrataOauthClient.project_id == project_id)))
    with _lock:
        _clients[project_id] = (now + CLIENTS_TTL_S, ids)
    return ids


def bad(msg: str = "invalid or expired access token") -> errors.Unauthorized:
    return errors.Unauthorized(msg, next_step="Get a new token from the app's OAuth flow.", error_code="invalid_token")


def check(platform, project, generation: int, token: str, *, resource: str) -> dict:
    """The claims of a valid access token of this project for `resource` ("api" or "mcp")."""
    sessions = platform.sessions
    claims = keys.verify(token, lambda refresh: keys.public_keys(sessions, project.id, refresh=refresh))
    if not claims or claims.pop("_typ", None) != "at+jwt":
        raise bad()
    now = time.time()
    try:
        exp, iat = float(claims.get("exp")), float(claims.get("iat", now))
    except (TypeError, ValueError):
        raise bad() from None
    if exp < now or iat > now + LEEWAY_S:
        raise bad()
    if claims.get("ref") != project.id or claims.get("gen") != generation:
        raise bad()
    iss = str(claims.get("iss") or "")
    suffix = f"/p/{project.id}/auth/v1"
    public = platform.settings.public_url.rstrip("/")
    if not iss.endswith(suffix) or (public and iss != public + suffix):
        raise bad("this token was issued by another server")
    base = iss[: -len(suffix)]
    want = mcp_resource(base, project.id) if resource == "mcp" else api_resource(base, project.id)
    aud = claims.get("aud")
    if want not in (aud if isinstance(aud, list) else [aud]):
        raise bad("this token is for another resource")
    if claims.get("client_id") not in live_clients(sessions, project.id):
        raise bad("the app this token was issued to was removed")
    if claims.get("role") not in ("authenticated", "anon"):
        raise bad()
    if claims["role"] == "authenticated" and not (claims.get("sub") and claims.get("sid")):
        raise bad()
    from ...iam.enforce import oauth_cap

    oauth_cap(platform, project, claims, resource)  # the org's guardrails and the app's IAM cap, if any
    return claims


def caller(pdb, apikey: str | None, bearer: str | None):
    """dataplane._caller's hook: a Caller for one of this server's tokens, or None for anything else."""
    if not keys.looks_issued(bearer):
        return None
    from .. import tokens
    from ..dataplane import Caller

    platform = getattr(pdb, "platform", None)
    if platform is None:
        raise bad()
    if apikey:
        k = tokens.verify(apikey, pdb.secret)
        if not k or k.get("ref") != pdb.project.id or k.get("role") not in ("anon", "service_role") \
                or k.get("gen") != pdb.generation:
            raise errors.Unauthorized("invalid API key", next_step="Use a current key from the project's API page.")
        if k["role"] == "service_role":
            return Caller("service_role", {"role": "service_role"})
    claims = check(platform, pdb.project, pdb.generation, bearer, resource="api")
    if claims["role"] == "authenticated":
        return Caller("authenticated", claims, user_id=claims["sub"])
    # client_credentials: no user, so no sub for auth.uid() to read
    return Caller("anon", {k: v for k, v in claims.items() if k != "sub"})


def check_session(conn, claims: dict) -> None:
    """In ProjectDB.connect (as the owner): the grant a user's OAuth token was issued under is live."""
    row = conn.execute("SELECT revoked_at IS NULL FROM auth.oauth_sessions WHERE id = %s AND user_id = %s "
                       "AND client_id = %s", (str(claims.get("sid")), str(claims.get("sub")),
                                              str(claims.get("client_id")))).fetchone()
    if row is None or not row[0]:
        raise errors.Unauthorized("this app's access was revoked", next_step="Sign in to the app again.",
                                  error_code="invalid_token")
