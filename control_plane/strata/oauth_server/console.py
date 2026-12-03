"""The console's "OAuth apps" (Authentication page): /strata/v1/projects/{id}/oauth.

  GET    …/oauth                         settings, apps, signing keys, URLs, the plan's app limit
  PATCH  …/oauth                         {enabled, dynamic_registration, login_url, custom_scopes,
                                          cors_origins, cors_public_read}
  POST   …/oauth/clients                 register an app; a confidential app's secret is in the reply,
                                          once (only its SHA-256 is kept: TM-OAUTHSRV-12)
  PATCH  …/oauth/clients/{client_id}     edit it; {"verified": true} marks a self-registered app reviewed
  POST   …/oauth/clients/{client_id}/secret   a new secret (shown once); the old one stops working
  DELETE …/oauth/clients/{client_id}     remove it: its tokens stop working, its grants are revoked
  GET    …/oauth/grants?client_id=       who allowed which app (from the project's database)
  DELETE …/oauth/grants?client_id=&user_id=   revoke (one user's, or every user's for an app)
  POST   …/oauth/keys/rotate             a new signing key; the old one keeps verifying until removed
  DELETE …/oauth/keys/{kid}              remove a retired key (tokens it signed stop working)

Editors change these, like the other auth settings. Free projects have up to 3 apps (dynamic
registrations included); Pro has no limit (a plan limit, shown with the project's limits).
"""
from __future__ import annotations

import secrets

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field
from sqlalchemy import select

from ... import clock, errors
from ...api.deps import CTX, DB
from ...crypto import sha256
from ...models import Project, StrataOauthClient, StrataOauthServer
from . import keys, verify
from .common import (BUILTIN_SCOPES, DEFAULT_ACCESS_TTL_S, DEFAULT_REFRESH_TTL_S, MAX_CUSTOM_SCOPES, SCOPE_NAME,
                     api_resource, base_url, issuer, mcp_resource, server_for, supported_scopes)

router = APIRouter(prefix="/strata/v1", tags=["strata"])
MAX_CORS_ORIGINS = 20


def _project(db, ctx, project_id: str, edit: bool) -> Project:
    from ...api.projects import _project_for
    from ...authz import EDITOR, VIEWER

    return _project_for(db, ctx, project_id, EDITOR if edit else VIEWER,
                        "project.auth_settings" if edit else "project.read")


def clients(db, project_id: str) -> list[StrataOauthClient]:
    return list(db.scalars(select(StrataOauthClient).where(StrataOauthClient.project_id == project_id)
                           .order_by(StrataOauthClient.created_at)))


def client_limit(db, proj: Project) -> tuple[int, int, str]:
    from ...limits import override
    from ...metering import project_plan
    from ...models import Tenant

    plan = project_plan(db, proj)
    limit = override(db.get(Tenant, proj.tenant_id), "max_oauth_clients", plan.max_oauth_clients)
    return len(clients(db, proj.id)), limit, plan.name


def client_view(c: StrataOauthClient) -> dict:
    return {"client_id": c.id, "name": c.name, "logo_url": c.logo_url, "client_type": c.client_type,
            "redirect_uris": list(c.redirect_uris or []), "scopes": list(c.scopes or []),
            "access_ttl_s": c.access_ttl_s, "refresh_ttl_s": c.refresh_ttl_s, "dynamic": bool(c.dynamic),
            "verified": bool(c.verified), "secret_hint": c.secret_hint,
            "created_at": c.created_at.isoformat() if c.created_at else None}


def view(db, request: Request, proj: Project) -> dict:
    from ..endusers import allowed_origins, settings_for

    srv = server_for(db, proj)
    base = base_url(request)
    used, limit, plan = client_limit(db, proj)
    iss = issuer(base, proj.id)
    return {"enabled": bool(srv.enabled), "dynamic_registration": bool(srv.dynamic_registration),
            "login_url": srv.login_url, "custom_scopes": list(srv.custom_scopes or []),
            "scopes": [{"name": k, "description": v, "builtin": k in BUILTIN_SCOPES}
                       for k, v in supported_scopes(srv).items()],
            "cors_origins": list(srv.cors_origins or []), "cors_public_read": bool(srv.cors_public_read),
            "cors_allowed": sorted(allowed_origins(settings_for(db, proj)) | set(srv.cors_origins or [])),
            "clients": [client_view(c) for c in clients(db, proj.id)],
            "keys": [{"kid": k.kid, "alg": k.alg, "status": k.status, "created_at": k.created_at.isoformat(),
                      "retired_at": k.retired_at.isoformat() if k.retired_at else None}
                     for k in keys.rows(db, proj.id)],
            "urls": {"issuer": iss, "authorize": f"{iss}/oauth/authorize", "token": f"{iss}/oauth/token",
                     "jwks": f"{iss}/oauth/jwks", "metadata": f"{base}/p/{proj.id}/.well-known/oauth-authorization-server",
                     "openid_configuration": f"{iss}/.well-known/openid-configuration",
                     "api_resource": api_resource(base, proj.id), "mcp_resource": mcp_resource(base, proj.id),
                     "protected_resource_metadata": f"{base}/p/{proj.id}/.well-known/oauth-protected-resource"},
            "client_limit": {"used": used, "limit": limit or None, "plan": plan}}


@router.get("/projects/{project_id}/oauth")
def get_oauth(project_id: str, request: Request, db: DB, ctx: CTX):
    return view(db, request, _project(db, ctx, project_id, False))


class ScopeIn(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    description: str = Field(default="", max_length=200)


class ServerIn(BaseModel):
    enabled: bool | None = None
    dynamic_registration: bool | None = None
    login_url: str | None = Field(default=None, max_length=500)
    custom_scopes: list[ScopeIn] | None = Field(default=None, max_length=MAX_CUSTOM_SCOPES)
    cors_origins: list[str] | None = Field(default=None, max_length=MAX_CORS_ORIGINS)
    cors_public_read: bool | None = None


def _row(db, proj: Project) -> StrataOauthServer:
    row = db.get(StrataOauthServer, proj.id)
    if row is None:
        row = StrataOauthServer(project_id=proj.id, tenant_id=proj.tenant_id, enabled=False, dynamic_registration=False,
                                custom_scopes=[], cors_origins=[], cors_public_read=False)
        db.add(row)
    return row


@router.patch("/projects/{project_id}/oauth")
def set_oauth(project_id: str, body: ServerIn, request: Request, db: DB, ctx: CTX):
    from ...authz import audit
    from ..endusers import allowed_origins, origin, settings_for
    from .cors import forget as forget_cors

    proj = _project(db, ctx, project_id, True)
    row = _row(db, proj)
    if body.enabled is not None:
        row.enabled = body.enabled
    if body.dynamic_registration is not None:
        row.dynamic_registration = body.dynamic_registration
    if body.login_url is not None:
        u = body.login_url.strip()
        if u and origin(u) not in allowed_origins(settings_for(db, proj)):
            raise errors.InvalidRequest("the sign-in page must be on your site URL's origin or the redirect allow-list",
                                        next_step="Add its origin under Sign-up settings first.")
        row.login_url = u or None
    if body.custom_scopes is not None:
        seen = []
        for s in body.custom_scopes:
            n = s.name.strip()
            if not SCOPE_NAME.match(n) or n in BUILTIN_SCOPES:
                raise errors.InvalidRequest(f"{n[:64]!r} can't be a scope name",
                                            next_step="Lowercase letters, digits and . _ : -, starting with a letter, "
                                                      "and not one of " + ", ".join(BUILTIN_SCOPES) + ".")
            if n not in [x["name"] for x in seen]:
                seen.append({"name": n, "description": s.description.strip()[:200] or n})
        row.custom_scopes = seen
    if body.cors_origins is not None:
        out = []
        for u in body.cors_origins:
            if u.strip() == "*":
                raise errors.InvalidRequest("'*' isn't an origin", next_step="Turn on 'Allow any origin for public "
                                                                             "reads' instead (anon key, reads only).")
            o = origin(u)
            if o is None:
                raise errors.InvalidRequest(f"{u[:100]!r} isn't an http or https origin",
                                            next_step="For example https://app.example.com or http://localhost:3000.")
            if o not in out:
                out.append(o)
        row.cors_origins = out
    if body.cors_public_read is not None:
        row.cors_public_read = body.cors_public_read
    row.updated_at = clock.now()
    audit(db, ctx, "project.oauth_server", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
          enabled=row.enabled, dynamic_registration=row.dynamic_registration, login_url=row.login_url,
          custom_scopes=[s["name"] for s in row.custom_scopes or []], cors_origins=row.cors_origins,
          cors_public_read=row.cors_public_read)
    db.commit()
    forget_cors(proj.id)
    return view(db, request, proj)


class ClientIn(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=100)
    logo_url: str | None = Field(default=None, max_length=500)
    client_type: str | None = None
    redirect_uris: list[str] | None = Field(default=None, min_length=1, max_length=10)
    scopes: list[str] | None = Field(default=None, min_length=1, max_length=60)
    access_ttl_s: int | None = Field(default=None, ge=300, le=86400)
    refresh_ttl_s: int | None = Field(default=None, ge=3600, le=365 * 86400)
    verified: bool | None = None


def _apply(db, proj: Project, c: StrataOauthClient, body: ClientIn) -> None:
    from urllib.parse import urlsplit

    from .endpoints import check_redirect_uri

    if body.name is not None:
        c.name = body.name.strip()[:100] or c.name
    if body.logo_url is not None:
        u = body.logo_url.strip()
        if u:
            p = urlsplit(u)
            if p.scheme != "https" or not p.hostname or p.username or any(ch in u for ch in "\"'<> "):
                raise errors.InvalidRequest("the logo URL must be an https address")
        c.logo_url = u or None
    if body.redirect_uris is not None:
        try:
            c.redirect_uris = list(dict.fromkeys(check_redirect_uri(u, dynamic=False) for u in body.redirect_uris))
        except ValueError as exc:
            raise errors.InvalidRequest(str(exc)) from None
    if body.scopes is not None:
        known = supported_scopes(server_for(db, proj))
        bad = [s for s in body.scopes if s not in known]
        if bad:
            raise errors.InvalidRequest(f"unknown scope {bad[0][:64]!r}", next_step="Add it under Custom scopes first.")
        c.scopes = list(dict.fromkeys(body.scopes))
    if body.access_ttl_s is not None:
        c.access_ttl_s = body.access_ttl_s
    if body.refresh_ttl_s is not None:
        c.refresh_ttl_s = body.refresh_ttl_s
    if body.verified is not None:
        c.verified = body.verified


def _new_secret(c: StrataOauthClient) -> str:
    secret = "ocs_" + secrets.token_urlsafe(32)
    c.secret_hash, c.secret_hint = sha256(secret), "…" + secret[-4:]
    return secret


@router.post("/projects/{project_id}/oauth/clients", status_code=201)
def create_client(project_id: str, body: ClientIn, request: Request, db: DB, ctx: CTX):
    from ...authz import audit
    from ...limits import check

    proj = _project(db, ctx, project_id, True)
    from ...authz import refuse_operator

    refuse_operator(db, ctx, proj.tenant_id, "project.oauth_client.create")  # a client and its secret outlive a grant
    if not body.name or not body.redirect_uris:
        raise errors.InvalidRequest("name the app and give at least one redirect URI")
    ctype = body.client_type or "confidential"
    if ctype not in ("confidential", "public"):
        raise errors.InvalidRequest("client_type must be confidential (a server that keeps a secret) or public "
                                    "(a browser or mobile app, with PKCE)")
    used, limit, plan = client_limit(db, proj)
    check(used, limit, name="OAuth apps", scope=f"project:{proj.id}", plan=plan)
    c = StrataOauthClient(id="oc_" + secrets.token_hex(12), tenant_id=proj.tenant_id, project_id=proj.id, name="-",
                          client_type=ctype, redirect_uris=[], scopes=body.scopes or ["openid", "email", "profile"],
                          access_ttl_s=DEFAULT_ACCESS_TTL_S, refresh_ttl_s=DEFAULT_REFRESH_TTL_S, dynamic=False,
                          verified=True, created_by=ctx.principal_id)
    _apply(db, proj, c, body.model_copy(update={"verified": True}))
    secret = _new_secret(c) if ctype == "confidential" else None
    db.add(c)
    audit(db, ctx, "project.oauth_client", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
          client_id=c.id, change="create", client_type=ctype, redirect_uris=c.redirect_uris, scopes=c.scopes)
    db.commit()
    verify.forget(proj.id)
    out = client_view(c)
    if secret:
        out["client_secret"] = secret
    return out


def _client(db, proj: Project, client_id: str) -> StrataOauthClient:
    c = db.get(StrataOauthClient, client_id)
    if c is None or c.project_id != proj.id:
        raise errors.NotFound("OAuth app not found")
    return c


@router.patch("/projects/{project_id}/oauth/clients/{client_id}")
def update_client(project_id: str, client_id: str, body: ClientIn, request: Request, db: DB, ctx: CTX):
    from ...authz import audit

    proj = _project(db, ctx, project_id, True)
    c = _client(db, proj, client_id)
    if body.redirect_uris is not None and list(body.redirect_uris) != list(c.redirect_uris or []):
        from ...authz import refuse_operator_lasting

        refuse_operator_lasting(db, ctx, proj.tenant_id, "project.oauth_client.redirect_uris",
                                "it changes where the app's users' sign-ins are sent")
    if body.client_type is not None and body.client_type != c.client_type:
        raise errors.InvalidRequest("an app's type can't change", next_step="Register a new app instead.")
    _apply(db, proj, c, body)
    c.updated_at = clock.now()
    audit(db, ctx, "project.oauth_client", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
          client_id=c.id, change="update", redirect_uris=c.redirect_uris, scopes=c.scopes, verified=c.verified)
    db.commit()
    return client_view(c)


@router.post("/projects/{project_id}/oauth/clients/{client_id}/secret")
def rotate_client_secret(project_id: str, client_id: str, db: DB, ctx: CTX):
    from ...authz import audit

    proj = _project(db, ctx, project_id, True)
    from ...authz import refuse_operator_secrets

    refuse_operator_secrets(db, ctx, proj.tenant_id, "project.oauth_client.rotate_secret")
    c = _client(db, proj, client_id)
    if c.client_type != "confidential":
        raise errors.InvalidRequest("a public app has no secret")
    secret = _new_secret(c)
    audit(db, ctx, "project.oauth_client", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
          client_id=c.id, change="rotate_secret")
    db.commit()
    return {**client_view(c), "client_secret": secret}


def _project_grants(request: Request, db, proj: Project, fn):
    from ..dataplane import _owner, _run, project_db_waiting

    pdb = project_db_waiting(request, db, proj.id)
    return _run(pdb, _owner(pdb), fn)


@router.delete("/projects/{project_id}/oauth/clients/{client_id}")
def delete_client(project_id: str, client_id: str, request: Request, db: DB, ctx: CTX):
    from ...authz import audit
    from .issue import revoke_grants

    proj = _project(db, ctx, project_id, True)
    c = _client(db, proj, client_id)
    db.delete(c)
    audit(db, ctx, "project.oauth_client", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
          client_id=client_id, change="delete")
    db.commit()
    verify.forget(proj.id)  # its tokens are refused from now on (within seconds in other processes)
    revoked = None
    try:
        revoked = _project_grants(request, db, proj, lambda conn: revoke_grants(conn, client_id=client_id,
                                                                                reason="client_removed"))
    except errors.ControlPlaneError:
        pass  # the tokens are refused anyway: the client is gone
    return {"deleted": client_id, "grants_revoked": revoked}


@router.get("/projects/{project_id}/oauth/grants")
def list_grants(project_id: str, request: Request, db: DB, ctx: CTX, client_id: str | None = None):
    proj = _project(db, ctx, project_id, False)

    def go(conn):
        q = ("SELECT c.user_id, u.email, c.client_id, c.scopes, c.created_at, c.updated_at, "
             "(SELECT count(*) FROM auth.oauth_sessions s WHERE s.user_id = c.user_id AND s.client_id = c.client_id "
             "AND s.revoked_at IS NULL) FROM auth.oauth_consents c JOIN auth.users u ON u.id = c.user_id")
        args = []
        if client_id:
            q += " WHERE c.client_id = %s"
            args.append(client_id)
        # nosemgrep: sqlalchemy-execute-raw-query -- a constant query with a constant WHERE clause; the client id is bound
        return conn.execute(q + " ORDER BY c.updated_at DESC LIMIT 500", args).fetchall()

    rows = _project_grants(request, db, proj, go)
    names = {c.id: c.name for c in clients(db, proj.id)}
    return {"grants": [{"user_id": str(r[0]), "email": r[1], "client_id": r[2], "client_name": names.get(r[2]),
                        "scopes": list(r[3] or []), "granted_at": r[4].isoformat(), "updated_at": r[5].isoformat(),
                        "live_sessions": int(r[6])} for r in rows]}


@router.delete("/projects/{project_id}/oauth/grants")
def revoke_grants_route(project_id: str, request: Request, db: DB, ctx: CTX, client_id: str = "",
                        user_id: str | None = None):
    import uuid

    from ...authz import audit
    from .issue import revoke_grants

    proj = _project(db, ctx, project_id, True)
    if not client_id:
        raise errors.InvalidRequest("name the app: ?client_id=")
    if user_id:
        try:
            user_id = str(uuid.UUID(user_id))
        except ValueError:
            raise errors.InvalidRequest("user_id must be a user's ID") from None
    n = _project_grants(request, db, proj, lambda conn: revoke_grants(conn, user_id=user_id, client_id=client_id,
                                                                      reason="revoked_by_project"))
    audit(db, ctx, "project.oauth_grants_revoke", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
          client_id=client_id, user_id=user_id, sessions=n)
    db.commit()
    return {"revoked_sessions": n}


@router.post("/projects/{project_id}/oauth/keys/rotate")
def rotate_key(project_id: str, request: Request, db: DB, ctx: CTX):
    from ...authz import audit

    proj = _project(db, ctx, project_id, True)
    k = keys.rotate(db, request.app.state.platform, proj)
    audit(db, ctx, "project.oauth_key_rotate", tenant_id=proj.tenant_id, project_id=proj.id, result="ok", kid=k.kid)
    db.commit()
    keys.forget(proj.id)
    return view(db, request, proj)


@router.delete("/projects/{project_id}/oauth/keys/{kid}")
def remove_key(project_id: str, kid: str, request: Request, db: DB, ctx: CTX):
    from ...authz import audit

    proj = _project(db, ctx, project_id, True)
    if not keys.remove(db, proj, kid):
        raise errors.NotFound("no retired key with that ID", next_step="Only a retired key can be removed.")
    audit(db, ctx, "project.oauth_key_remove", tenant_id=proj.tenant_id, project_id=proj.id, result="ok", kid=kid)
    db.commit()
    return view(db, request, proj)


def purge(db, project_id: str) -> None:
    """A deleted project's OAuth server: its apps, settings, and signing keys (and their secrets)."""
    from sqlalchemy import delete

    keys.purge(db, project_id)
    db.execute(delete(StrataOauthClient).where(StrataOauthClient.project_id == project_id)
               .execution_options(synchronize_session=False))
    row = db.get(StrataOauthServer, project_id)
    if row is not None:
        db.delete(row)
    verify.forget(project_id)
