"""CORS for a project's API: /p/<project>/... (REST, auth, storage, the MCP server; never /pg, the
dashboard's admin SQL, which gets no CORS headers at all).

Who may call from a browser, per project ("Allowed origins" on the Authentication page):
  * the site URL's origin and the redirect allow-list (the origins the project already trusts),
    plus any extra origins entered there: matched exactly (scheme, host and port), echoed back;
  * for the OAuth endpoints a browser app uses (/auth/v1/oauth/token, /revoke, /userinfo), also the
    origins of the registered apps' redirect URIs; /auth/v1/oauth/register any origin while dynamic
    registration is on (it takes no credential);
  * "Allow any origin for public reads" (off by default): `Access-Control-Allow-Origin: *` for GET
    and HEAD of /rest/v1 and public storage objects, only when the request carries the anon key and
    no other credential. Never for the service_role key (a browser would never be allowed to read
    the answer), never for writes, never with Authorization in the preflight.
Credentials are never allowed (no Access-Control-Allow-Credentials): the API takes bearer tokens and
API keys in headers, not cookies. Preflights answer the methods and the headers the API reads
(apikey, authorization, content-type, prefer, range, x-client-info), with a max-age; a preflight from
an origin that isn't allowed gets 403 and no CORS headers. Every response says `Vary: Origin`.
Discovery documents and the JWKS are public (`*`, set by their routes). TM-OAUTHSRV-14.
"""
from __future__ import annotations

import re
import threading
import time

from starlette.concurrency import run_in_threadpool

PATH = re.compile(r"^/p/([A-Za-z0-9_-]{1,64})/(.*)$")
METHODS = "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS"
HEADERS = "apikey, authorization, content-type, prefer, range, x-client-info, accept-profile, content-profile, " \
          "x-upsert, mcp-protocol-version"
ALLOWED_HEADERS = {h.strip() for h in HEADERS.split(",")}
PUBLIC_HEADERS = "apikey, content-type, prefer, range, x-client-info, accept-profile"
EXPOSE = "content-range, content-length, retry-after, www-authenticate, x-request-id"
MAX_AGE = "600"
TTL_S = 10
BROWSER_OAUTH = ("auth/v1/oauth/token", "auth/v1/oauth/revoke", "auth/v1/oauth/userinfo")
PUBLIC_DOCS = re.compile(r"^(\.well-known/|mcp/\.well-known/|auth/v1/\.well-known/|auth/v1/oauth/jwks$)")

_lock = threading.Lock()
_cache: dict[str, tuple[float, dict]] = {}


def forget(project_id: str) -> None:
    with _lock:
        _cache.pop(project_id, None)


def _load(platform, ref: str) -> dict:
    from ...models import Project
    from ..endusers import allowed_origins, origin, settings_for
    from .common import server_for
    from .console import clients

    with platform.sessions() as db:
        proj = db.get(Project, ref)
        if proj is None or proj.deleted_at is not None:
            return {"origins": set(), "clients": set(), "public_read": False, "dcr": False}
        srv = server_for(db, proj)
        return {"origins": allowed_origins(settings_for(db, proj)) | set(srv.cors_origins or []),
                "clients": {o for c in clients(db, proj.id) for o in (origin(u) for u in c.redirect_uris or []) if o},
                "public_read": bool(srv.cors_public_read),
                "dcr": bool(srv.enabled and srv.dynamic_registration)}


async def policy(platform, ref: str) -> dict:
    now = time.monotonic()
    with _lock:
        hit = _cache.get(ref)
    if hit and hit[0] > now:
        return hit[1]
    p = await run_in_threadpool(_load, platform, ref)
    with _lock:
        _cache[ref] = (now + TTL_S, p)
    return p


def _public_read_path(rest: str) -> bool:
    return rest.startswith("rest/v1/") or rest.startswith("storage/v1/object/public/")


def _anon_only(headers: dict) -> bool:
    from .. import tokens

    key = headers.get("apikey") or ""
    auth = headers.get("authorization") or ""
    if auth and auth != f"Bearer {key}" and auth != f"bearer {key}":
        return False
    return not key or tokens.unverified_claims(key).get("role") == "anon"


def decide(p: dict, rest: str, origin: str, method: str, headers: dict, *, preflight: bool) -> str | None:
    """The Access-Control-Allow-Origin value for this request, or None."""
    if origin in p["origins"]:
        return origin
    if rest in BROWSER_OAUTH and origin in p["clients"]:
        return origin
    if rest == "auth/v1/oauth/register" and p["dcr"]:
        return origin
    if p["public_read"] and _public_read_path(rest):
        if preflight:
            want = {h.strip().lower() for h in (headers.get("access-control-request-headers") or "").split(",") if h.strip()}
            if method in ("GET", "HEAD") and "authorization" not in want:
                return "*"
        elif method in ("GET", "HEAD") and _anon_only(headers):
            return "*"
    return None


def _vary(raw: list) -> list:
    for i, (k, v) in enumerate(raw):
        if k.lower() == b"vary":
            if b"origin" not in v.lower():
                raw[i] = (k, v + b", Origin")
            return raw
    raw.append((b"vary", b"Origin"))
    return raw


class CORSMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        m = PATH.match(scope.get("path") or "")
        if not m or m.group(2).startswith("pg/"):
            return await self.app(scope, receive, send)
        ref, rest = m.group(1), m.group(2)
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers") or []}
        origin = headers.get("origin")
        method = scope["method"]
        if PUBLIC_DOCS.match(rest):
            allow = "*" if origin else None
            if method == "OPTIONS" and origin and "access-control-request-method" in headers:
                return await self._preflight(send, "*", "GET, OPTIONS", "content-type, mcp-protocol-version")
        elif origin:
            try:
                p = await policy(scope["app"].state.platform, ref)
            except Exception:  # noqa: BLE001 - no CORS is the safe answer
                p = {"origins": set(), "clients": set(), "public_read": False, "dcr": False}
            if method == "OPTIONS" and "access-control-request-method" in headers:
                want = headers["access-control-request-method"].upper()
                allow = decide(p, rest, origin, want, headers, preflight=True)
                asked = {h.strip().lower() for h in (headers.get("access-control-request-headers") or "").split(",")
                         if h.strip()}
                if allow is None or want not in METHODS.split(", ") or not asked <= ALLOWED_HEADERS:
                    return await self._refuse(send)
                if allow == "*":
                    return await self._preflight(send, "*", "GET, HEAD, OPTIONS", PUBLIC_HEADERS)
                return await self._preflight(send, allow, METHODS, HEADERS)
            allow = decide(p, rest, origin, method, headers, preflight=False)
        else:
            allow = None

        async def wrapped(msg):
            if msg["type"] == "http.response.start":
                raw = [(k, v) for k, v in msg.get("headers") or []
                       if k.lower() not in (b"access-control-allow-origin", b"access-control-allow-credentials")]
                if allow:
                    raw += [(b"access-control-allow-origin", allow.encode("latin-1")),
                            (b"access-control-expose-headers", EXPOSE.encode())]
                msg = {**msg, "headers": _vary(raw)}
            await send(msg)

        return await self.app(scope, receive, wrapped)

    @staticmethod
    async def _preflight(send, allow: str, methods: str, headers: str):
        raw = [(b"access-control-allow-origin", allow.encode("latin-1")),
               (b"access-control-allow-methods", methods.encode()), (b"access-control-allow-headers", headers.encode()),
               (b"access-control-max-age", MAX_AGE.encode()), (b"vary", b"Origin"), (b"content-length", b"0")]
        await send({"type": "http.response.start", "status": 204, "headers": raw})
        await send({"type": "http.response.body", "body": b""})

    @staticmethod
    async def _refuse(send):
        body = b'{"error":"cors_origin_not_allowed"}'
        await send({"type": "http.response.start", "status": 403,
                    "headers": [(b"content-type", b"application/json"), (b"vary", b"Origin"),
                                (b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})
