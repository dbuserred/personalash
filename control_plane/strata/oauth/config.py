"""The console's "Sign-in providers" (Authentication page): /strata/v1/projects/{id}/auth/providers.

  GET    …/auth/providers              every built-in provider (with setup help), the custom ones, the
                                       Callback URL to register, and the plan's custom-provider limit
  PATCH  …/auth/providers              {"allow_implicit_flow": bool} (off by default)
  PUT    …/auth/providers/{provider}   enable/disable, client ID, client secret (write-only), fields
  DELETE …/auth/providers/{provider}   remove it and its secret

Client secrets (Apple: the .p8 key) go to the vault and are never returned or logged: replies say
only whether one is set (TM-OAUTH-7). Editors change providers, like the other auth settings.
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field
from sqlalchemy import select

from ... import clock, errors
from ...api.deps import CTX, DB
from ...models import Project, Secret, StrataAuthProvider, StrataAuthSettings
from . import providers as P

router = APIRouter(prefix="/strata/v1", tags=["strata"])


def allow_private(request_or_settings) -> bool:
    s = getattr(getattr(getattr(request_or_settings, "app", None), "state", None), "platform", None)
    s = s.settings if s is not None else request_or_settings
    return bool(getattr(s, "allow_private_webhooks", False))


def callback_url(request: Request, proj_id: str) -> str:
    """What to register at the provider. Built from CP_PUBLIC_URL when set (as mailed links are), so
    a forged Host header can't change where providers send codes."""
    base = request.app.state.platform.settings.public_url.rstrip("/") or str(request.base_url).rstrip("/")
    return f"{base}/p/{proj_id}/auth/v1/callback"


def custom_limit(db, proj: Project) -> tuple[int, int, str]:
    from ...limits import override
    from ...metering import project_plan
    from ...models import Tenant

    plan = project_plan(db, proj)
    t = db.get(Tenant, proj.tenant_id)
    limit = override(t, "max_custom_auth_providers", plan.max_custom_auth_providers)
    used = len([r for r in rows(db, proj.id) if P.is_custom(r.provider)])
    return used, limit, plan.name


def rows(db, project_id: str) -> list[StrataAuthProvider]:
    return list(db.scalars(select(StrataAuthProvider).where(StrataAuthProvider.project_id == project_id)
                           .order_by(StrataAuthProvider.created_at)))


def _row_view(r: StrataAuthProvider | None) -> dict:
    if r is None:
        return {"enabled": False, "client_id": None, "secret_set": False, "config": {}, "configured": False}
    return {"enabled": bool(r.enabled), "client_id": r.client_id, "secret_set": bool(r.secret_id),
            "config": dict(r.config or {}), "configured": bool(r.client_id and r.secret_id),
            "updated_at": r.updated_at.isoformat() if r.updated_at else None}


def view(db, request: Request, proj: Project) -> dict:
    mine = {r.provider: r for r in rows(db, proj.id)}
    used, limit, plan = custom_limit(db, proj)
    st = db.get(StrataAuthSettings, proj.id)
    return {"callback_url": callback_url(request, proj.id),
            "allow_implicit_flow": bool(st and st.allow_implicit_flow),
            "providers": [{**c, **_row_view(mine.get(c["provider"]))} for c in P.catalog()],
            "custom": [{"provider": r.provider, "name": (r.config or {}).get("name") or r.provider[7:],
                        "protocol": (r.config or {}).get("type") or "oidc", **_row_view(r)}
                       for r in mine.values() if P.is_custom(r.provider)],
            "custom_catalog": P.custom_catalog(),
            "custom_limit": {"used": used, "limit": limit or None, "plan": plan}}


def _project(db, ctx, project_id: str, level_name: str):
    from ...api.projects import _project_for
    from ...authz import EDITOR, VIEWER

    level = {"view": VIEWER, "edit": EDITOR}[level_name]
    return _project_for(db, ctx, project_id, level, "project.read" if level_name == "view" else "project.auth_settings")


@router.get("/projects/{project_id}/auth/providers")
def list_providers(project_id: str, request: Request, db: DB, ctx: CTX):
    return view(db, request, _project(db, ctx, project_id, "view"))


class FlowIn(BaseModel):
    allow_implicit_flow: bool


@router.patch("/projects/{project_id}/auth/providers")
def set_flow(project_id: str, body: FlowIn, request: Request, db: DB, ctx: CTX):
    from ...authz import audit

    proj = _project(db, ctx, project_id, "edit")
    st = db.get(StrataAuthSettings, proj.id)
    if st is None:
        st = StrataAuthSettings(project_id=proj.id, tenant_id=proj.tenant_id, confirm_email=True, redirect_urls=[])
        db.add(st)
    st.allow_implicit_flow = body.allow_implicit_flow
    audit(db, ctx, "project.auth_settings", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
          allow_implicit_flow=body.allow_implicit_flow)
    db.commit()
    return view(db, request, proj)


class ProviderIn(BaseModel):
    enabled: bool | None = None
    client_id: str | None = Field(default=None, max_length=500)
    client_secret: str | None = Field(default=None, max_length=10_000)
    config: dict | None = None


def _slug(provider: str) -> str:
    provider = (provider or "").strip().lower()
    if not P.known(provider):
        raise errors.NotFound("no such sign-in provider",
                              next_step="Use one of the listed providers, or custom:<name> (lowercase letters, digits "
                                        "and dashes) for your own.")
    return provider


@router.put("/projects/{project_id}/auth/providers/{provider}")
def put_provider(project_id: str, provider: str, body: ProviderIn, request: Request, db: DB, ctx: CTX):
    from ...authz import audit
    from ...crypto import put_secret, rotate_secret

    proj = _project(db, ctx, project_id, "edit")
    slug = _slug(provider)
    private = allow_private(request)
    row = db.scalars(select(StrataAuthProvider).where(StrataAuthProvider.project_id == proj.id,
                                                      StrataAuthProvider.provider == slug)).first()
    if row is None:
        if P.is_custom(slug):
            from ...limits import check

            used, limit, plan = custom_limit(db, proj)
            check(used, limit, name="custom sign-in providers", scope=f"project:{proj.id}", plan=plan)
        row = StrataAuthProvider(tenant_id=proj.tenant_id, project_id=proj.id, provider=slug, enabled=False,
                                 config={})
        db.add(row)
    if body.config is not None or row.created_at is None or P.is_custom(slug):
        merged = {**(row.config or {}), **(body.config or {})}
        row.config = P.clean_config(slug, merged, allow_private=private)
    if body.client_id is not None:
        cid = body.client_id.strip()
        if cid and not all(32 < ord(ch) < 127 for ch in cid):
            raise errors.InvalidRequest("the client ID has characters a client ID can't have")
        row.client_id = cid or None
    vault = request.app.state.platform.vault
    if body.client_secret is not None and body.client_secret.strip():
        value = body.client_secret.strip()
        if slug == "apple":
            from .jose import load_p8

            try:
                load_p8(value)
            except Exception:  # noqa: BLE001 - any parse failure
                raise errors.InvalidRequest("that isn't a Sign in with Apple .p8 key",
                                            next_step="Paste the whole .p8 file you downloaded from Apple.") from None
        elif len(value) > 2000:
            raise errors.InvalidRequest("the client secret is too long")
        sec = db.get(Secret, row.secret_id) if row.secret_id else None
        if sec is not None and sec.deleted_at is None and sec.tenant_id == proj.tenant_id:
            rotate_secret(db, vault, sec, value)
        else:
            sec = put_secret(db, vault, tenant_id=proj.tenant_id, project_id=proj.id, region=proj.region,
                             name=f"strata-auth-provider:{slug}", value=value)
            row.secret_id = sec.id
    if body.enabled is not None:
        row.enabled = body.enabled
    if row.enabled and not (row.client_id and row.secret_id):
        raise errors.InvalidRequest(f"enter the {'Services ID and .p8 key' if slug == 'apple' else 'client ID and secret'}"
                                    " before turning the provider on")
    row.updated_at = clock.now()
    audit(db, ctx, "project.auth_provider", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
          provider=slug, enabled=row.enabled, client_id=row.client_id, config=row.config,
          secret_changed=bool(body.client_secret and body.client_secret.strip()))
    db.commit()
    return view(db, request, proj)


@router.delete("/projects/{project_id}/auth/providers/{provider}")
def delete_provider(project_id: str, provider: str, request: Request, db: DB, ctx: CTX):
    from ...authz import audit

    proj = _project(db, ctx, project_id, "edit")
    slug = _slug(provider)
    row = db.scalars(select(StrataAuthProvider).where(StrataAuthProvider.project_id == proj.id,
                                                      StrataAuthProvider.provider == slug)).first()
    if row is None:
        raise errors.NotFound("this provider isn't set up")
    _drop(db, row)
    audit(db, ctx, "project.auth_provider", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
          provider=slug, removed=True)
    db.commit()
    return view(db, request, proj)


def _drop(db, row: StrataAuthProvider) -> None:
    if row.secret_id:
        sec = db.get(Secret, row.secret_id)
        if sec is not None and sec.deleted_at is None:
            sec.deleted_at = clock.now()
    db.delete(row)


def purge(db, project_id: str) -> None:
    """A deleted project's providers and their secrets (dataplane.purge)."""
    from sqlalchemy import delete

    from ...models import StrataOauthState

    for row in rows(db, project_id):
        _drop(db, row)
    db.execute(delete(StrataOauthState).where(StrataOauthState.project_id == project_id)
               .execution_options(synchronize_session=False))
