"""Discovery: RFC 8414 authorization-server metadata, OpenID Connect discovery, the JWKS, and RFC 9728
protected-resource metadata for the project's MCP server (and its API).

The issuer is `<base>/p/<ref>/auth/v1`. Its metadata is served at every place a client may look:
  /.well-known/oauth-authorization-server/p/<ref>/auth/v1   (RFC 8414 §3.1, path inserted)
  /.well-known/openid-configuration/p/<ref>/auth/v1
  /p/<ref>/auth/v1/.well-known/openid-configuration         (OIDC Discovery, path appended)
  /p/<ref>/auth/v1/.well-known/oauth-authorization-server
  /p/<ref>/.well-known/oauth-authorization-server and /openid-configuration (the project's root)
Protected resources: /p/<ref>/mcp → /.well-known/oauth-protected-resource/p/<ref>/mcp (RFC 9728 §3.1)
and /p/<ref>/.well-known/oauth-protected-resource; the API's at …/p/<ref> likewise.
These documents and the JWKS are public (no credentials, CORS `*`).
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from ... import errors
from ...api.deps import DB
from . import keys
from .common import api_resource, base_url, issuer, mcp_resource, server_for, supported_scopes

router = APIRouter(tags=["strata oauth server"])
PUBLIC = {"Cache-Control": "public, max-age=300", "Access-Control-Allow-Origin": "*"}


def _proj(db, ref: str):
    from ..dataplane import live_project

    return live_project(db, ref)


def as_metadata(request: Request, db, ref: str) -> dict:
    proj = _proj(db, ref)
    srv = server_for(db, proj)
    if not srv.enabled:
        raise errors.NotFound("this project's OAuth server is off", error_code="oauth_server_disabled")
    base = base_url(request)
    iss = issuer(base, ref)
    o = f"{iss}/oauth"
    doc = {
        "issuer": iss,
        "authorization_endpoint": f"{o}/authorize",
        "token_endpoint": f"{o}/token",
        "revocation_endpoint": f"{o}/revoke",
        "introspection_endpoint": f"{o}/introspect",
        "userinfo_endpoint": f"{o}/userinfo",
        "jwks_uri": f"{o}/jwks",
        "scopes_supported": sorted(supported_scopes(srv)),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "revocation_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "introspection_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": [keys.ALG],
        "claims_supported": ["sub", "email", "email_verified", "name", "picture", "auth_time", "nonce", "acr", "amr"],
        "prompt_values_supported": ["none", "login", "consent", "select_account"],
        "authorization_response_iss_parameter_supported": True,
        "resource_indicators_supported": True,
        "protected_resources": [api_resource(base, ref), mcp_resource(base, ref)],
    }
    if srv.dynamic_registration:
        doc["registration_endpoint"] = f"{o}/register"
    return doc


def _as(ref: str, request: Request, db: DB):
    return JSONResponse(as_metadata(request, db, ref), headers=PUBLIC)


for _path in ("/.well-known/oauth-authorization-server/p/{ref}/auth/v1", "/.well-known/openid-configuration/p/{ref}/auth/v1",
              "/p/{ref}/auth/v1/.well-known/openid-configuration", "/p/{ref}/auth/v1/.well-known/oauth-authorization-server",
              "/p/{ref}/.well-known/oauth-authorization-server", "/p/{ref}/.well-known/openid-configuration"):
    router.add_api_route(_path, _as, methods=["GET"])


@router.get("/p/{ref}/auth/v1/oauth/jwks")
def jwks(ref: str, db: DB):
    """The project's public signing keys (the active one and any retired ones still verifying)."""
    proj = _proj(db, ref)
    return JSONResponse({"keys": keys.jwks(db, proj.id)}, headers=PUBLIC)


def resource_metadata(request: Request, db, ref: str, which: str) -> dict:
    proj = _proj(db, ref)
    srv = server_for(db, proj)
    base = base_url(request)
    res = mcp_resource(base, ref) if which == "mcp" else api_resource(base, ref)
    scopes = ["mcp", "offline_access"] if which == "mcp" else sorted(set(supported_scopes(srv)) - {"mcp"})
    return {"resource": res, "authorization_servers": [issuer(base, ref)] if srv.enabled else [],
            "scopes_supported": scopes, "bearer_methods_supported": ["header"],
            "resource_signing_alg_values_supported": [keys.ALG],
            "resource_name": f"{proj.name} {'MCP server' if which == 'mcp' else 'API'}",
            "resource_documentation": f"{base}/dashboard"}


def prm_url(base: str, ref: str) -> str:
    return f"{base}/p/{ref}/.well-known/oauth-protected-resource"


def _prm_mcp(ref: str, request: Request, db: DB):
    return JSONResponse(resource_metadata(request, db, ref, "mcp"), headers=PUBLIC)


def _prm_api(ref: str, request: Request, db: DB):
    return JSONResponse(resource_metadata(request, db, ref, "api"), headers=PUBLIC)


for _path in ("/.well-known/oauth-protected-resource/p/{ref}/mcp", "/p/{ref}/.well-known/oauth-protected-resource",
              "/p/{ref}/mcp/.well-known/oauth-protected-resource"):
    router.add_api_route(_path, _prm_mcp, methods=["GET"])
router.add_api_route("/.well-known/oauth-protected-resource/p/{ref}", _prm_api, methods=["GET"])
