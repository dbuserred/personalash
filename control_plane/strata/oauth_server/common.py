"""The OAuth server's settings, URLs and scopes, shared by its routes."""
from __future__ import annotations

import re

from fastapi import Request
from fastapi.responses import JSONResponse

from ... import errors
from ...models import Project, StrataOauthServer

# Scopes every project's server knows. Project-defined ("custom") scopes come on top; they are the
# only ones a client may get for itself, with no user (client_credentials).
BUILTIN_SCOPES = {
    "openid": "Confirm who you are (an ID token)",
    "email": "See your email address",
    "profile": "See your name and picture",
    "offline_access": "Stay connected when you're not using it (a refresh token)",
    "mcp": "Use this app's data through its MCP server, as you",
}
SCOPE_NAME = re.compile(r"^[a-z][a-z0-9_.:-]{0,63}$")
MAX_CUSTOM_SCOPES = 50
CODE_TTL_S = 60
AUTHORIZATION_TTL_S = 600        # an authorization request waiting for sign-in and consent
DEFAULT_ACCESS_TTL_S = 3600
DEFAULT_REFRESH_TTL_S = 30 * 86400
NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache", "Referrer-Policy": "no-referrer"}


class OAuthError(Exception):
    """An RFC 6749 error for the token-style endpoints: {"error", "error_description"}."""

    def __init__(self, error: str, description: str, status: int = 400, headers: dict | None = None):
        super().__init__(description)
        self.error, self.description, self.status, self.headers = error, description, status, headers or {}

    def response(self) -> JSONResponse:
        return JSONResponse({"error": self.error, "error_description": self.description}, status_code=self.status,
                            headers={**NO_STORE, **self.headers})


def server_for(db, proj: Project) -> StrataOauthServer:
    """The project's settings; a default (off, no extra origins) when it has none. Not added to the
    session: reading never writes."""
    row = db.get(StrataOauthServer, proj.id)
    if row is not None:
        return row
    return StrataOauthServer(project_id=proj.id, tenant_id=proj.tenant_id, enabled=False, dynamic_registration=False,
                             login_url=None, custom_scopes=[], cors_origins=[], cors_public_read=False)


def require_enabled(db, proj: Project) -> StrataOauthServer:
    srv = server_for(db, proj)
    if not srv.enabled:
        raise errors.NotFound("this project's OAuth server is off",
                              next_step="Turn it on under Authentication → OAuth apps.", error_code="oauth_server_disabled")
    return srv


def base_url(request: Request) -> str:
    """Built from CP_PUBLIC_URL when set (as mailed links and provider callbacks are), so a forged
    Host header can't change the issuer, the resources or where a browser is sent."""
    return request.app.state.platform.settings.public_url.rstrip("/") or str(request.base_url).rstrip("/")


def issuer(base: str, ref: str) -> str:
    return f"{base}/p/{ref}/auth/v1"


def api_resource(base: str, ref: str) -> str:
    """The audience of tokens for the project's API (/rest, /storage, /auth/v1/oauth/userinfo)."""
    return f"{base}/p/{ref}"


def mcp_resource(base: str, ref: str) -> str:
    return f"{base}/p/{ref}/mcp"


def resources(base: str, ref: str) -> tuple[str, str]:
    return api_resource(base, ref), mcp_resource(base, ref)


def supported_scopes(srv: StrataOauthServer) -> dict[str, str]:
    out = dict(BUILTIN_SCOPES)
    for s in srv.custom_scopes or []:
        if isinstance(s, dict) and SCOPE_NAME.match(str(s.get("name") or "")):
            out.setdefault(s["name"], str(s.get("description") or s["name"])[:200])
    return out


def app_scopes(srv: StrataOauthServer) -> set[str]:
    """The scopes a client may hold with no user (client_credentials): the project's own."""
    return set(supported_scopes(srv)) - set(BUILTIN_SCOPES)


def split_scope(raw) -> list[str]:
    """A space-separated scope string as a de-duplicated list, in order."""
    if raw is None:
        return []
    if not isinstance(raw, str) or len(raw) > 2000:
        raise ValueError("scope must be a space-separated string")
    out = []
    for s in raw.split(" "):
        if s and s not in out:
            out.append(s)
    return out
