"""Sign-in endpoints (TEN-02): tenant SSO configuration and login, and Git-provider sign-up/sign-in."""
from __future__ import annotations

import json
from typing import Literal

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy import select

from .. import errors
from ..authz import Ctx, audit, require_tenant_admin
from ..models import IdentityProvider, Principal, Tenant
from .common import get_tenant
from .deps import CTX, DB

router = APIRouter(prefix="/v1")


def _p(request: Request):
    return request.app.state.platform


def _check_redirect(redirect_uri: str, settings) -> None:
    from ..notify import validate_target

    validate_target("webhook", redirect_uri, settings)  # absolute https, like any outbound URL


class SsoIn(BaseModel):
    issuer: str
    client_id: str
    client_secret: str = Field(min_length=1)
    allowed_domains: list[str] = []
    default_role: Literal["member", "billing", "admin"] = "member"
    jit: bool = True


@router.put("/tenants/{tenant_id}/sso", tags=["identity"])
def configure_sso(tenant_id: str, body: SsoIn, request: Request, db: DB, ctx: CTX):
    """Connect the tenant's OIDC identity provider. Endpoints come from its discovery document."""
    from ..crypto import put_secret, rotate_secret, secret_ref
    from ..models import Secret
    from ..notify import validate_target
    from ..sso import discover, idp_view

    p = _p(request)
    t = get_tenant(db, tenant_id)
    require_tenant_admin(db, ctx, tenant_id, "sso.configure")
    from ..authz import refuse_operator

    # An identity provider the operator controls would sign them in as a member (jit, default_role).
    refuse_operator(db, ctx, tenant_id, "sso.configure")
    validate_target("webhook", body.issuer, p.settings)
    doc = discover(body.issuer, allow_private=p.settings.allow_private_webhooks)
    idp = db.scalars(select(IdentityProvider).where(IdentityProvider.tenant_id == t.id)).first()
    if idp is None:
        sec = put_secret(db, p.vault, tenant_id=t.id, project_id=None, region=t.home_region, name="sso-client-secret",
                         value=body.client_secret)
        idp = IdentityProvider(tenant_id=t.id, client_secret_ref=secret_ref(sec))
        db.add(idp)
    else:
        sec = db.get(Secret, idp.client_secret_ref.split("/")[-1].split("#")[0])
        idp.client_secret_ref = secret_ref(rotate_secret(db, p.vault, sec, body.client_secret))
    idp.issuer, idp.client_id = doc["issuer"], body.client_id
    idp.authorization_endpoint, idp.token_endpoint, idp.jwks_uri = (doc["authorization_endpoint"],
                                                                    doc["token_endpoint"], doc["jwks_uri"])
    idp.allowed_domains, idp.default_role, idp.jit, idp.enabled = (body.allowed_domains, body.default_role, body.jit,
                                                                   True)
    db.flush()
    audit(db, ctx, "sso.configure", tenant_id=t.id, resource_id=idp.id, result="ok", issuer=idp.issuer)
    db.commit()
    return idp_view(idp)


@router.get("/tenants/{tenant_id}/sso", tags=["identity"])
def get_sso(tenant_id: str, db: DB, ctx: CTX):
    from ..sso import idp_view

    get_tenant(db, tenant_id)
    require_tenant_admin(db, ctx, tenant_id, "sso.read")
    idp = db.scalars(select(IdentityProvider).where(IdentityProvider.tenant_id == tenant_id)).first()
    if idp is None:
        raise errors.NotFound("SSO is not configured")
    return idp_view(idp)


@router.get("/auth/sso/{tenant}/start", tags=["identity"])
def sso_start(tenant: str, redirect_uri: str, request: Request, db: DB, redirect: bool = False):
    """Begin SSO for a tenant (ID or slug). Returns the provider's authorization URL, or redirects to it."""
    from ..sso import sso_start as start

    t = db.get(Tenant, tenant) or db.scalars(select(Tenant).where(Tenant.slug == tenant)).first()
    idp = db.scalars(select(IdentityProvider).where(IdentityProvider.tenant_id == t.id,
                                                    IdentityProvider.enabled.is_(True))).first() if t else None
    if idp is None:
        raise errors.NotFound("SSO is not configured for that tenant")
    _check_redirect(redirect_uri, _p(request).settings)
    out = start(db, idp, redirect_uri)
    db.commit()
    return RedirectResponse(out["authorization_url"], status_code=302) if redirect else out


class CallbackIn(BaseModel):
    state: str
    code: str


@router.post("/auth/sso/callback", tags=["identity"])
def sso_callback(body: CallbackIn, request: Request, db: DB):
    """Finish SSO: the code is exchanged and the ID token verified here, then a session token is issued."""
    from ..sso import sso_finish

    try:
        user, token = sso_finish(db, _p(request), state=body.state, code=body.code)
    except errors.ControlPlaneError:
        db.commit()  # the state stays consumed: a stolen code can't be replayed
        raise
    ctx = Ctx(principal_id=user.id, kind="user", tenant_id=user.tenant_id, person_id=user.id)
    audit(db, ctx, "auth.sso.sign_in", tenant_id=user.tenant_id, resource_id=user.id, result="ok")
    db.commit()
    return {"token": token, "expires_in": _p(request).settings.session_token_ttl_s,
            "user": {"id": user.id, "email": user.email, "tenant_id": user.tenant_id}}


@router.get("/auth/git/start", tags=["identity"])
def git_start(redirect_uri: str, request: Request, db: DB, region: str | None = None):
    from ..sso import git_start as start

    p = _p(request)
    _check_redirect(redirect_uri, p.settings)
    out = start(db, p.settings, redirect_uri, region)
    db.commit()
    return out


@router.post("/auth/git/callback", tags=["identity"])
def git_callback(body: CallbackIn, request: Request, db: DB):
    """Finish Git sign-in. A first sign-in signs up: a free tenant, as with email sign-up."""
    from ..sso import GIT_CREDENTIAL, consume_state, git_identity, issue_token
    from .tenancy import _new_tenant

    p = _p(request)
    st = consume_state(db, body.state, "git")
    db.commit()
    who = git_identity(p.settings, st, body.code)
    ext = f"github|{who['id']}"
    user = db.scalars(select(Principal).where(Principal.external_id == ext)).first()
    if user is not None:
        if user.status != "active":
            raise errors.Unauthorized("this account is disabled")
        token = issue_token(db, user, GIT_CREDENTIAL, p.settings.session_token_ttl_s)
        audit(db, Ctx(principal_id=user.id, kind="user", tenant_id=user.tenant_id, person_id=user.id),
              "auth.git.sign_in", tenant_id=user.tenant_id, resource_id=user.id, result="ok")
        db.commit()
        return {"token": token, "signed_up": False,
                "user": {"id": user.id, "email": user.email, "tenant_id": user.tenant_id}}
    from ..crypto import sha256
    from .common import check_name

    slug = ("".join(ch if ch.isalnum() else "-" for ch in (who["login"] or "dev").lower())[:40].strip("-") or "dev") \
        + "-" + sha256(ext)[:6]
    check_name(slug, "tenant name")
    ctx = Ctx(principal_id=None, kind="system", tenant_id=None, client="api", request_id=request.state.request_id)
    resp = _new_tenant(db, request, ctx, slug=slug, name=f"{who['name']}'s tenant", region=st.region or p.settings.region,
                       plan="free", admin_email=who["email"], admin_name=who["name"], billing_ref=None,
                       auth_source="git", key=None, created_by_email=who["email"])  # capped per address
    body_ = json.loads(resp.body)
    user = db.get(Principal, body_["user"]["id"])
    user.external_id = ext
    t = db.get(Tenant, user.tenant_id)
    t.verified = True  # GitHub verified the email (FIN-03: verified accounts are not egress-restricted)
    db.commit()
    body_["signed_up"] = True
    return JSONResponse(body_, status_code=202, headers={"Operation-Id": resp.headers["Operation-Id"]})


# ---- email verification (FIN-03) -------------------------------------------------------------------------

class VerifyIn(BaseModel):
    token: str


@router.post("/auth/verify-email", tags=["identity"])
def verify_email(body: VerifyIn, db: DB):
    from ..verification import verify

    p = verify(db, body.token)
    t = db.get(Tenant, p.tenant_id) if p.tenant_id else None
    audit(db, Ctx(principal_id=p.id, kind="user", tenant_id=p.tenant_id, person_id=p.id), "auth.email.verified",
          tenant_id=p.tenant_id, resource_id=p.id, result="ok")
    db.commit()
    return {"verified": True, "email": p.email, "tenant_verified": bool(t and t.verified)}


@router.get("/auth/verify-email", tags=["identity"])
def verify_email_link(token: str, db: DB):
    """The link in the email."""
    return verify_email(VerifyIn(token=token), db)


@router.post("/me/verification", tags=["identity"])
def resend_verification(request: Request, db: DB, ctx: CTX):
    from ..verification import send

    if ctx.kind != "user":
        raise errors.Forbidden("only people verify an email")
    p = db.get(Principal, ctx.principal_id)
    settings = _p(request).settings
    out = send(db, settings, p, base_url=settings.public_url or str(request.base_url).rstrip("/"))
    db.commit()
    return out


class EgressIn(BaseModel):
    resource_id: str
    bytes: int = Field(gt=0)


@router.post("/dataplane/egress", tags=["data-path"])
def admit_egress(body: EgressIn, request: Request, db: DB):
    """The data plane asks before serving bytes out (FIN-03). Unverified accounts get the smaller
    allowance; what is allowed is metered."""
    from .. import clock
    from ..metering import period_of
    from ..models import Resource
    from ..verification import egress_cap, egress_used

    p = _p(request)
    from ..crypto import dataplane_caller

    if not dataplane_caller(request):
        raise errors.Unauthorized("data-plane credential required")
    res = db.get(Resource, body.resource_id)
    if res is None or res.deleted_at is not None:
        raise errors.NotFound("not found")
    t = db.get(Tenant, res.tenant_id)
    period = period_of(clock.now())
    cap, used = egress_cap(t), egress_used(db, t.id, period)
    if cap is not None and used + body.bytes > cap:
        raise errors.AdmissionDenied(
            f"egress allowance for {period} is used up ({int(used)} of {cap} bytes)",
            scope=f"tenant:{t.id}/egress", cap_bytes=cap, used_bytes=int(used), verified=t.verified,
            next_step=("Verify your email to raise the allowance." if not t.verified
                       else "Upgrade to pay-as-you-go for uncapped egress.") +
            " Exporting your own data (backup downloads) is not affected.")
    now = clock.now()
    unit = "storage.egress_bytes" if res.service == "storage" else "egress_bytes"
    p.ledger.record(db, event_id=f"egress:{res.id}:{now.timestamp():.6f}:{body.bytes}", tenant_id=t.id,
                    workspace_id=res.workspace_id, project_id=res.project_id, service=res.service, resource_id=res.id,
                    unit=unit, quantity=float(body.bytes), region=res.region, isolation=res.isolation, occurred_at=now)
    db.commit()
    return {"allowed": True, "cap_bytes": cap, "used_bytes": int(used + body.bytes),
            "remaining_bytes": None if cap is None else int(cap - used - body.bytes), "verified": t.verified}
