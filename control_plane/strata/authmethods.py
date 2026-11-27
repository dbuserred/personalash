"""A project's extra end-user sign-in methods: passkeys, phone (SMS codes) and enterprise SSO
(SAML). The settings are a `strata_auth_methods` row in the control plane (no row: all off).

  GET   /strata/v1/projects/{id}/auth/methods   viewers
  PATCH /strata/v1/projects/{id}/auth/methods   owners (who may sign in how is access)

Passkeys need an RP ID: the domain passkeys are bound to, which must be the host of the project's
site URL or of an origin on its redirect allow-list, or a parent domain of one (`example.com` for
`https://app.example.com`). Origins checked at sign-in are those allow-listed origins on that domain.

Phone sign-in needs a provider (strata/sms.py). Its credentials go to the secret store and are never
returned: the reply says only whether some are set. The country allow-list holds calling-code
prefixes (`+1`, `+44`, `+3538`); empty allows every number.
"""
from __future__ import annotations

import re

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

from .. import errors
from ..api.deps import CTX, DB
from ..models import Project, StrataAuthMethods

manage = APIRouter(prefix="/strata/v1", tags=["strata"])

HOST = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
CALLING_PREFIX = re.compile(r"^\+[1-9][0-9]{0,5}$")
MAX_COUNTRIES = 250


def methods_for(db, proj: Project) -> StrataAuthMethods:
    row = db.get(StrataAuthMethods, proj.id)
    return row if row is not None else StrataAuthMethods(project_id=proj.id, tenant_id=proj.tenant_id,
                                                         passkeys_enabled=False, phone_enabled=False,
                                                         phone_config={}, phone_countries=[],
                                                         saml_idp_initiated=False)


def _host_of(origin: str) -> str:
    return origin.split("://", 1)[1].rsplit(":", 1)[0] if origin.count(":") >= 2 else origin.split("://", 1)[1]


def rp_origins(st, rp_id: str | None) -> list[str]:
    """The allow-listed origins (site URL and redirect allow-list) whose host is the RP ID or under it.
    http only for localhost (browsers allow WebAuthn there and on https only)."""
    from .endusers import allowed_origins

    if not rp_id:
        return []
    out = []
    for o in sorted(allowed_origins(st)):
        host = _host_of(o)
        if (host == rp_id or host.endswith("." + rp_id)) and (o.startswith("https://") or host == "localhost"):
            out.append(o)
    return out


def check_rp_id(st, rp_id: str) -> str:
    rp_id = (rp_id or "").strip().lower().rstrip(".")
    if not HOST.match(rp_id) or ("." not in rp_id and rp_id != "localhost"):
        raise errors.InvalidRequest("the passkey domain must be a host name such as example.com",
                                    next_step="Use your app's domain (or a parent domain of it), without https://.")
    if not rp_origins(st, rp_id):
        raise errors.InvalidRequest(f"no allowed origin is on {rp_id}",
                                    next_step="Set the site URL (or add a redirect allow-list origin) on this domain "
                                              "first, for example https://" + rp_id + ".")
    return rp_id


def view(request: Request, db, proj: Project, row: StrataAuthMethods) -> dict:
    from . import sms
    from .endusers import allowed_origins, settings_for
    from ..metering import tenant_plan
    from ..models import Tenant

    st = settings_for(db, proj)
    plan = tenant_plan(db.get(Tenant, proj.tenant_id))
    base = public_base(request)
    sp = f"{base}/p/{proj.id}/auth/v1/sso/saml"
    return {
        "passkeys": {"enabled": bool(row.passkeys_enabled), "rp_id": row.passkey_rp_id,
                     "origins": rp_origins(st, row.passkey_rp_id),
                     "suggested_rp_id": next((_host_of(o) for o in sorted(allowed_origins(st))
                                              if o.startswith("https://") or _host_of(o) == "localhost"), None)},
        "phone": {"enabled": bool(row.phone_enabled), "provider": row.phone_provider,
                  "config": dict(row.phone_config or {}), "credentials_set": bool(row.phone_secret_ref),
                  "countries": list(row.phone_countries or []),
                  "providers": sms.catalog(request.app.state.platform.settings),
                  "daily_limit": plan.sms_per_day},
        "saml": {"available": bool(plan.enterprise_sso), "idp_initiated": bool(row.saml_idp_initiated),
                 "metadata_url": f"{sp}/metadata", "acs_url": f"{sp}/acs", "entity_id": f"{sp}/metadata",
                 "plan": plan.name},
    }


def public_base(request: Request) -> str:
    """Where SAML and passkey URLs point: CP_PUBLIC_URL, or (local development) the request's own."""
    s = request.app.state.platform.settings
    return (s.public_url or str(request.base_url)).rstrip("/")


class PhoneIn(BaseModel):
    enabled: bool | None = None
    provider: str | None = Field(default=None, max_length=16)
    config: dict | None = None
    credentials: dict | None = None
    countries: list[str] | None = Field(default=None, max_length=MAX_COUNTRIES)


class PasskeysIn(BaseModel):
    enabled: bool | None = None
    rp_id: str | None = Field(default=None, max_length=253)


class SamlIn(BaseModel):
    idp_initiated: bool | None = None


class MethodsIn(BaseModel):
    passkeys: PasskeysIn | None = None
    phone: PhoneIn | None = None
    saml: SamlIn | None = None


def _owned(db, ctx, project_id: str, level: str = "owner") -> Project:
    from ..api.projects import _project_for
    from ..authz import OWNER, VIEWER
    from .dataplane import require_production_scope

    if level == "viewer":
        return _project_for(db, ctx, project_id, VIEWER, "project.read")
    proj = _project_for(db, ctx, project_id, OWNER, "project.auth_methods")
    require_production_scope(db, ctx, proj, "project.auth_methods")
    return proj


@manage.get("/projects/{project_id}/auth/methods")
def get_methods(project_id: str, request: Request, db: DB, ctx: CTX):
    proj = _owned(db, ctx, project_id, "viewer")
    return view(request, db, proj, methods_for(db, proj))


@manage.patch("/projects/{project_id}/auth/methods")
def update_methods(project_id: str, body: MethodsIn, request: Request, db: DB, ctx: CTX):
    from ..authz import audit
    from ..crypto import put_secret, rotate_secret, secret_ref
    from ..models import Secret
    from . import sms
    from .endusers import settings_for

    proj = _owned(db, ctx, project_id)
    row = db.get(StrataAuthMethods, proj.id)
    if row is None:
        row = StrataAuthMethods(project_id=proj.id, tenant_id=proj.tenant_id, passkeys_enabled=False,
                                phone_enabled=False, phone_config={}, phone_countries=[], saml_idp_initiated=False)
        db.add(row)
    changed: dict = {}
    if body.passkeys is not None:
        st = settings_for(db, proj)
        if body.passkeys.rp_id is not None:
            row.passkey_rp_id = check_rp_id(st, body.passkeys.rp_id) if body.passkeys.rp_id.strip() else None
            changed["passkey_rp_id"] = row.passkey_rp_id
        if body.passkeys.enabled is not None:
            if body.passkeys.enabled and not row.passkey_rp_id:
                raise errors.InvalidRequest("choose the passkey domain (RP ID) first",
                                            next_step="Usually your site's domain, such as example.com.")
            row.passkeys_enabled = body.passkeys.enabled
            changed["passkeys_enabled"] = row.passkeys_enabled
    if body.phone is not None:
        ph = body.phone
        settings = request.app.state.platform.settings
        if ph.provider is not None or ph.config is not None or ph.credentials is not None:
            kind = ph.provider if ph.provider is not None else row.phone_provider
            if not kind:
                raise errors.InvalidRequest("choose an SMS provider")
            same = kind == row.phone_provider
            cfg = ph.config if ph.config is not None else (dict(row.phone_config or {}) if same else {})
            creds = {k: v for k, v in (ph.credentials or {}).items() if isinstance(v, str) and v.strip()}
            config, secrets_ = sms.configure(settings, kind, cfg, creds, has_stored=bool(row.phone_secret_ref) and same)
            row.phone_provider, row.phone_config = kind, config
            if secrets_:
                import json

                value = json.dumps(secrets_)
                sec = db.get(Secret, row.phone_secret_ref.split("/")[-1].split("#")[0]) if row.phone_secret_ref else None
                if sec is not None and sec.tenant_id == proj.tenant_id and sec.deleted_at is None:
                    rotate_secret(db, request.app.state.platform.vault, sec, value)
                else:
                    sec = put_secret(db, request.app.state.platform.vault, tenant_id=proj.tenant_id, project_id=proj.id,
                                     region=proj.region, name=f"strata-sms-{proj.id}", value=value)
                row.phone_secret_ref = secret_ref(sec)
            elif not sms.PROVIDERS[kind].secret_fields:
                row.phone_secret_ref = None  # this provider takes none (AWS SNS, test)
            changed.update(phone_provider=kind, phone_config=config, phone_credentials_changed=bool(secrets_))
        if ph.countries is not None:
            cleaned = []
            for c in ph.countries:
                c = re.sub(r"[\s-]", "", str(c))
                if c and not c.startswith("+"):
                    c = "+" + c
                if not CALLING_PREFIX.match(c):
                    raise errors.InvalidRequest(f"{str(c)[:20]!r} isn't a calling code",
                                                next_step="Use prefixes such as +1, +44 or +49.")
                if c not in cleaned:
                    cleaned.append(c)
            row.phone_countries = cleaned
            changed["phone_countries"] = cleaned
        if ph.enabled is not None:
            if ph.enabled and not row.phone_provider:
                raise errors.InvalidRequest("choose an SMS provider first")
            row.phone_enabled = ph.enabled
            changed["phone_enabled"] = ph.enabled
    if body.saml is not None and body.saml.idp_initiated is not None:
        row.saml_idp_initiated = body.saml.idp_initiated
        changed["saml_idp_initiated"] = row.saml_idp_initiated
    row.updated_by = ctx.principal_id
    audit(db, ctx, "project.auth_methods", tenant_id=proj.tenant_id, project_id=proj.id, result="ok", **changed)
    db.commit()
    return view(request, db, proj, row)
