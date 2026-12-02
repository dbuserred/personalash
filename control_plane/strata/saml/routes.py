"""SAML SSO's API (Pro plan).

Data plane, under /p/{project}/auth/v1:
  * GET  /sso/saml/metadata   the SP's metadata (entity ID = this URL; ACS below)
  * POST /sso                 {"domain": "acme.com"} or {"provider_id": ...}, "redirect_to"?: an allowed
                              URL. Answers {"url": ...}: send the browser there (supabase-js'
                              signInWithSSO does). It goes through /sso/saml/start, which binds the
                              sign-in to the browser with a cookie, then to the IdP with an AuthnRequest.
  * GET  /sso/saml/start      sets that cookie and redirects to the IdP (HTTP-Redirect binding)
  * POST /sso/saml/acs        the IdP posts the Response here (HTTP-POST binding); a valid one signs the
                              user in and redirects to `redirect_to` (or the site URL) with the session in
                              the URL fragment, as Supabase's implicit flow does

Console, /strata/v1/projects/{id}/auth/sso/providers (owners change, viewers read): add an IdP by
metadata URL (https, public, fetched through outbound) or metadata XML, the email domains routed to
it (unique within the project), an attribute mapping; refresh its metadata (certificate rotation).

Users are found and created only by (provider, NameID), never matched to an existing user by email:
an IdP can't take over a password user's account, and the email it asserts must be in one of its own
domains. A user whose email already belongs to another user is refused with a clear message.
"""
from __future__ import annotations

import hashlib
import html
import json
import logging
import re
import secrets
import time
from urllib.parse import parse_qs, urlencode

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy import select

from ... import errors, outbound
from ...api.deps import CTX, DB
from ...models import Project, StrataSamlDomain, StrataSamlProvider
from . import core

router = APIRouter(prefix="/p/{ref}", tags=["strata data plane"])
manage = APIRouter(prefix="/strata/v1", tags=["strata"])
log = logging.getLogger("control_plane.strata")

REQUEST_TTL_S = 600
MAX_PROVIDERS = 20
MAX_DOMAINS = 50
NO_PASSWORD = "sso$"


def _sha(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def _plan_ok(db, proj: Project) -> None:
    from ...metering import tenant_plan
    from ...models import Tenant

    if not tenant_plan(db.get(Tenant, proj.tenant_id)).enterprise_sso:
        raise errors.Forbidden("enterprise SSO (SAML) is part of the Pro plan",
                               next_step="Upgrade the organization to Pro to sign users in with Okta, Entra ID, "
                                         "Google Workspace or another SAML identity provider.",
                               upgrade_required=True)


def sp_urls(request: Request, proj: Project) -> dict:
    from ..authmethods import public_base

    base = f"{public_base(request)}/p/{proj.id}/auth/v1/sso/saml"
    return {"entity_id": f"{base}/metadata", "metadata_url": f"{base}/metadata", "acs_url": f"{base}/acs"}


def _cookie(proj_id: str) -> str:
    return f"strata-saml-{proj_id}"


# ---- the SP's metadata and SP-initiated sign-in ------------------------------------------------------------

@router.get("/auth/v1/sso/saml/metadata")
def sp_metadata(ref: str, request: Request, db: DB):
    from ..dataplane import live_project

    proj = live_project(db, ref)
    u = sp_urls(request, proj)
    return Response(core.sp_metadata(u["entity_id"], u["acs_url"]), media_type="application/samlmetadata+xml",
                    headers={"Cache-Control": "public, max-age=300"})


def _provider_for(db, proj: Project, body: dict) -> StrataSamlProvider:
    pid, domain = str(body.get("provider_id") or "")[:40], str(body.get("domain") or "").strip().lower()[:253]
    if pid:
        p = db.get(StrataSamlProvider, pid)
        if p is None or p.project_id != proj.id:
            p = None
    elif domain:
        d = db.scalars(select(StrataSamlDomain).where(StrataSamlDomain.project_id == proj.id,
                                                      StrataSamlDomain.domain == domain)).first()
        p = db.get(StrataSamlProvider, d.provider_id) if d else None
    else:
        raise errors.InvalidRequest("send domain or provider_id", next_step='{"domain": "acme.com"}')
    if p is None or not p.enabled:
        raise errors.NotFound("no SSO identity provider for this domain",
                              next_step="Sign in another way, or ask the app's administrator to set up SSO.")
    return p


@router.post("/auth/v1/sso")
async def sso(ref: str, request: Request, db: DB):
    from ..dataplane import _anon_limit_async, _body_json, _owner, _run, caller, project_db
    from ..endusers import check_redirect, settings_for

    await _anon_limit_async(request)
    pdb = project_db(request, db, ref)
    caller(pdb, request.headers.get("apikey"), request.headers.get("authorization"))
    _plan_ok(db, pdb.project)
    body = await _body_json(request)
    if not isinstance(body, dict):
        raise errors.InvalidRequest("send domain or provider_id")
    p = _provider_for(db, pdb.project, body)
    opts = body.get("options") if isinstance(body.get("options"), dict) else {}
    redirect_to = check_redirect(settings_for(db, pdb.project), body.get("redirect_to") or opts.get("redirectTo"))
    rid, relay = core.new_request_id(), secrets.token_urlsafe(32)

    def go(conn):
        conn.execute("DELETE FROM auth.saml_requests WHERE expires_at < now() - interval '1 day'")
        conn.execute("INSERT INTO auth.saml_requests (id, provider_id, relay_hash, redirect_to, expires_at) VALUES "
                     "(%s, %s, %s, %s, now() + make_interval(secs => %s))",
                     (rid, p.id, _sha(relay), redirect_to, REQUEST_TTL_S))

    _run(pdb, _owner(pdb), go)
    from ..authmethods import public_base

    url = f"{public_base(request)}/p/{pdb.project.id}/auth/v1/sso/saml/start?{urlencode({'state': relay})}"
    return {"url": url, "provider_id": p.id}


@router.get("/auth/v1/sso/saml/start")
def sso_start(ref: str, request: Request, db: DB, state: str = ""):
    """Bind the sign-in to this browser (an HttpOnly cookie holding the RelayState, checked at the
    ACS: a response obtained by someone else can't be posted into this browser), then go to the IdP."""
    from ..dataplane import _owner, _run, project_db

    pdb = project_db(request, db, ref)
    state = state[:100]
    row = _run(pdb, _owner(pdb), lambda conn: conn.execute(
        "SELECT id, provider_id FROM auth.saml_requests WHERE relay_hash = %s AND used_at IS NULL AND expires_at > now()",
        (_sha(state),)).fetchone()) if state else None
    if row is None:
        return _page("This sign-in link has expired", "<p>Go back to the app and sign in again.</p>", 400)
    p = db.get(StrataSamlProvider, row[1])
    if p is None or p.project_id != pdb.project.id or not p.enabled:
        return _page("Single sign-on isn't available", "<p>Go back to the app and sign in another way.</p>", 400)
    u = sp_urls(request, pdb.project)
    xml = core.authn_request(row[0], u["entity_id"], u["acs_url"], p.sso_url)
    if p.sso_binding == "post":
        import base64

        page = (f"<form method=post action=\"{html.escape(p.sso_url, quote=True)}\">"
                f"<input type=hidden name=SAMLRequest value=\"{base64.b64encode(xml.encode()).decode()}\">"
                f"<input type=hidden name=RelayState value=\"{html.escape(state)}\">"
                "<p>Continue to your organization's sign-in page.</p><button type=submit>Continue</button></form>")
        resp = _page("Continue to sign in", page, 200, form_action=p.sso_url)
    else:
        resp = RedirectResponse(core.redirect_url(p.sso_url, xml, state), status_code=302,
                                headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})
    secure = str(request.url).startswith("https://") or u["acs_url"].startswith("https://")
    resp.set_cookie(_cookie(pdb.project.id), state, max_age=REQUEST_TTL_S, httponly=True, secure=secure,
                    samesite="none" if secure else "lax", path=f"/p/{pdb.project.id}/auth/v1/sso/saml")
    return resp


_PAGE_HEADERS = {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; "
                                            "base-uri 'none'; form-action 'self'",
                 "X-Frame-Options": "DENY", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}


def _page(title: str, body: str, status: int = 200, form_action: str | None = None):
    from ..endusers import _page as page

    resp = page(title, body, status)
    if form_action:
        from ..endusers import origin

        resp.headers["Content-Security-Policy"] = _PAGE_HEADERS["Content-Security-Policy"].replace(
            "form-action 'self'", f"form-action {origin(form_action) or 'none'}")
    return resp


# ---- the ACS ---------------------------------------------------------------------------------------------

@router.post("/auth/v1/sso/saml/acs")
async def acs(ref: str, request: Request, db: DB):
    from ..authmethods import methods_for
    from ..dataplane import _anon_limit_async, _fetch_user, _owner, _run, _session, project_db
    from ..endusers import allowed_origins, origin, settings_for

    await _anon_limit_async(request)
    pdb = project_db(request, db, ref)
    proj = pdb.project
    raw = await request.body()
    if len(raw) > 2 * core.MAX_XML:
        return _fail(core.reject("SAMLResponse is too large"))
    form = {k: v[0] for k, v in parse_qs(raw.decode(errors="replace")).items()}
    relay = str(form.get("RelayState") or "")[:200]
    try:
        _plan_ok(db, proj)
        xml = core.decode_post(form.get("SAMLResponse", ""))
        root = core.parse(xml, "SAML response")
        issuer = core.text(core._one(root, "saml:Assertion/saml:Issuer")) or core.text(core._one(root, "saml:Issuer"))
        p = db.scalars(select(StrataSamlProvider).where(StrataSamlProvider.project_id == proj.id,
                                                        StrataSamlProvider.entity_id == issuer)).first()
        if p is None or not p.enabled:
            raise core.reject("it comes from an identity provider this project doesn't know (Issuer)")
        u = sp_urls(request, proj)
        a = core.validate(xml, idp_entity_id=p.entity_id, certs=list(p.certs or []), sp_entity_id=u["entity_id"],
                          acs_url=u["acs_url"])
        info = core.mapped(a, p.attribute_mapping)
        domains = {d.domain for d in db.scalars(select(StrataSamlDomain).where(StrataSamlDomain.provider_id == p.id))}
        if core.email_domain(info["email"]) not in domains:
            raise core.reject("the email's domain isn't one of this identity provider's domains")
    except errors.ControlPlaneError as exc:
        return _fail(exc if isinstance(exc, core.SamlRejected) else core.reject(exc.message))
    idp_initiated_ok = bool(methods_for(db, proj).saml_idp_initiated)
    cookie = request.cookies.get(_cookie(proj.id)) or ""
    st = settings_for(db, proj)

    def go(conn):
        redirect_to = None
        if a.in_response_to:
            row = conn.execute("UPDATE auth.saml_requests SET used_at = now() WHERE id = %s AND provider_id = %s "
                               "AND used_at IS NULL AND expires_at > now() RETURNING relay_hash, redirect_to",
                               (a.in_response_to, p.id)).fetchone()
            if row is None:
                return core.reject("it doesn't answer a sign-in this project started, or that sign-in was used "
                                   "or has expired (InResponseTo)")
            if not relay or not cookie or not secrets.compare_digest(cookie, relay) or row[0] != _sha(relay):
                return core.reject("it doesn't belong to a sign-in started in this browser (RelayState)")
            redirect_to = row[1]
        elif not idp_initiated_ok:
            return core.reject("sign-in started at the identity provider is off for this project (no InResponseTo)")
        elif relay and origin(relay) in allowed_origins(st):
            redirect_to = relay  # IdP-initiated: RelayState may name an allowed URL
        conn.execute("DELETE FROM auth.saml_assertions WHERE expires_at < now()")
        fresh = conn.execute("INSERT INTO auth.saml_assertions (provider_id, assertion_id, expires_at) VALUES "
                             "(%s, %s, %s) ON CONFLICT DO NOTHING RETURNING 1",
                             (p.id, a.assertion_id, a.not_on_or_after + _skew())).fetchone()
        if fresh is None:
            return core.reject("this response was already used (replay)")
        ident = conn.execute("SELECT user_id FROM auth.saml_identities WHERE provider_id = %s AND name_id = %s",
                             (p.id, a.name_id)).fetchone()
        meta = {"name": info["name"], "sso_provider_id": p.id} if info["name"] else {"sso_provider_id": p.id}
        if ident is None:
            if _fetch_user(conn, "email = %s", info["email"]) is not None:
                return errors.Conflict("a user with this email already exists in this app and isn't linked to this "
                                       "identity provider",
                                       next_step="Sign in the way you did before, or ask the app's administrator.")
            conn.execute("INSERT INTO auth.users (email, encrypted_password, raw_user_meta_data, email_confirmed_at, "
                         "last_sign_in_at) VALUES (%s, %s, %s, now(), now())",
                         (info["email"], NO_PASSWORD, json.dumps(meta)))
            user = _fetch_user(conn, "email = %s", info["email"])
            conn.execute("INSERT INTO auth.saml_identities (provider_id, name_id, user_id, email, last_sign_in_at) "
                         "VALUES (%s, %s, %s, %s, now())", (p.id, a.name_id, user["id"], info["email"]))
        else:
            user = _fetch_user(conn, "id = %s", ident[0])
            if user is None:
                return core.reject("the user was deleted")
            conn.execute("UPDATE auth.saml_identities SET last_sign_in_at = now(), email = %s WHERE provider_id = %s "
                         "AND name_id = %s", (info["email"], p.id, a.name_id))
            conn.execute("UPDATE auth.users SET last_sign_in_at = now(), raw_user_meta_data = raw_user_meta_data || "
                         "%s::jsonb WHERE id = %s", (json.dumps(meta), user["id"]))
        session = _session(pdb, conn, user, aal="aal1",
                           amr=[{"method": "sso/saml", "provider": p.id, "timestamp": int(time.time())}])
        return session, redirect_to

    out = _run(pdb, _owner(pdb), go)
    if isinstance(out, errors.ControlPlaneError):
        return _fail(out)
    session, redirect_to = out
    target = redirect_to if redirect_to and origin(redirect_to) in allowed_origins(st) else (
        st.site_url if st.site_url and origin(st.site_url) else None)
    if not target:
        resp = _page("You're signed in", "<p>But this app has no site URL to return to. Its owner sets one on the "
                                         "project's Authentication page.</p>")
    else:
        frag = urlencode({"access_token": session["access_token"], "expires_in": session["expires_in"],
                          "expires_at": session["expires_at"], "refresh_token": session["refresh_token"],
                          "token_type": "bearer", "type": "sso", "provider_type": "saml"})
        resp = RedirectResponse(f"{target.split('#', 1)[0]}#{frag}", status_code=303,
                                headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})
    resp.delete_cookie(_cookie(proj.id), path=f"/p/{proj.id}/auth/v1/sso/saml")
    return resp


def _skew():
    import datetime as dt

    return dt.timedelta(seconds=core.SKEW_S)


def _fail(exc: errors.ControlPlaneError):
    log.info("SAML response refused: %s", exc.message[:200])
    return _page("Single sign-on didn't work", f"<p>{html.escape(exc.message)}.</p>"
                 + (f"<p>{html.escape(exc.next_step)}</p>" if exc.next_step else ""), exc.status_code)


# ---- the console: identity providers and domains -----------------------------------------------------------

class ProviderIn(BaseModel):
    name: str | None = Field(default=None, max_length=100)
    metadata_url: str | None = Field(default=None, max_length=1000)
    metadata_xml: str | None = Field(default=None, max_length=core.MAX_XML)
    domains: list[str] | None = Field(default=None, max_length=MAX_DOMAINS)
    attribute_mapping: dict | None = None
    enabled: bool | None = None
    refresh_metadata: bool = False


def fetch_metadata(url: str) -> bytes:
    core.https_url(url, "metadata URL")
    try:
        r = outbound.request("GET", url, headers={"Accept": "application/samlmetadata+xml, application/xml, text/xml",
                                                  "User-Agent": "strata-saml/1"}, timeout=10.0, max_bytes=core.MAX_XML)
    except outbound.OutboundRefused as exc:
        raise errors.InvalidRequest(f"the metadata URL was refused: {exc}") from None
    except outbound.OutboundFailed as exc:
        raise errors.InvalidRequest(f"the metadata couldn't be fetched: {exc}") from None
    if r.status_code != 200:
        raise errors.InvalidRequest(f"the metadata URL answered {r.status_code}")
    return r.content


DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def _domains(values: list[str]) -> list[str]:
    out = []
    for d in values:
        d = str(d).strip().lower().lstrip("@").rstrip(".")
        if not DOMAIN.match(d):
            raise errors.InvalidRequest(f"{d[:80]!r} isn't a domain", next_step="Enter domains such as acme.com.")
        if d not in out:
            out.append(d)
    return out


def _mapping(m: dict | None) -> dict:
    out = {}
    for k in ("email", "name"):
        v = (m or {}).get(k)
        if v:
            if not isinstance(v, str) or len(v) > 300:
                raise errors.InvalidRequest(f"the {k} attribute name isn't valid")
            out[k] = v.strip()
    return out


def provider_view(db, request: Request, p: StrataSamlProvider) -> dict:
    from cryptography import x509
    from cryptography.hazmat.primitives.hashes import SHA256

    certs = []
    for pem in p.certs or []:
        try:
            c = x509.load_pem_x509_certificate(pem.encode())
            certs.append({"subject": c.subject.rfc4514_string()[:200], "not_after": c.not_valid_after_utc.isoformat(),
                          "sha256": c.fingerprint(SHA256()).hex()})
        except ValueError:
            continue
    doms = [d.domain for d in db.scalars(select(StrataSamlDomain).where(StrataSamlDomain.provider_id == p.id)
                                         .order_by(StrataSamlDomain.domain))]
    return {"id": p.id, "name": p.name, "entity_id": p.entity_id, "sso_url": p.sso_url, "binding": p.sso_binding,
            "metadata_url": p.metadata_url, "domains": doms, "attribute_mapping": dict(p.attribute_mapping or {}),
            "enabled": p.enabled, "certificates": certs, "created_at": p.created_at.isoformat(),
            "updated_at": p.updated_at.isoformat()}


def _set_domains(db, proj: Project, p: StrataSamlProvider, domains: list[str]) -> None:
    taken = db.scalars(select(StrataSamlDomain).where(StrataSamlDomain.project_id == proj.id,
                                                      StrataSamlDomain.domain.in_(domains),
                                                      StrataSamlDomain.provider_id != p.id)).first()
    if taken is not None:
        raise errors.Conflict(f"{taken.domain} is already routed to another identity provider of this project",
                              next_step="Remove it from that provider first.")
    for d in db.scalars(select(StrataSamlDomain).where(StrataSamlDomain.provider_id == p.id)):
        if d.domain not in domains:
            db.delete(d)
    have = {d.domain for d in db.scalars(select(StrataSamlDomain).where(StrataSamlDomain.provider_id == p.id))}
    for d in domains:
        if d not in have:
            db.add(StrataSamlDomain(tenant_id=proj.tenant_id, project_id=proj.id, provider_id=p.id, domain=d))


def _apply_metadata(p: StrataSamlProvider, md: core.IdpMetadata, xml: bytes) -> None:
    p.entity_id, p.sso_url, p.sso_binding, p.certs = md.entity_id, md.sso_url, md.binding, md.certs
    p.metadata_xml = xml.decode("utf-8", errors="replace")


@manage.get("/projects/{project_id}/auth/sso/providers")
def list_providers(project_id: str, request: Request, db: DB, ctx: CTX):
    from ...metering import tenant_plan
    from ...models import Tenant
    from ..authmethods import _owned

    proj = _owned(db, ctx, project_id, "viewer")
    rows = db.scalars(select(StrataSamlProvider).where(StrataSamlProvider.project_id == proj.id)
                      .order_by(StrataSamlProvider.created_at)).all()
    plan = tenant_plan(db.get(Tenant, proj.tenant_id))
    return {"providers": [provider_view(db, request, p) for p in rows], "sp": sp_urls(request, proj),
            "available": bool(plan.enterprise_sso), "plan": plan.name}


@manage.post("/projects/{project_id}/auth/sso/providers", status_code=201)
def add_provider(project_id: str, body: ProviderIn, request: Request, db: DB, ctx: CTX):
    from ...authz import audit
    from ..authmethods import _owned

    proj = _owned(db, ctx, project_id)
    _plan_ok(db, proj)
    if bool(body.metadata_url) == bool(body.metadata_xml):
        raise errors.InvalidRequest("give the metadata URL or the metadata XML (one of them)")
    if len(db.scalars(select(StrataSamlProvider).where(StrataSamlProvider.project_id == proj.id)).all()) >= MAX_PROVIDERS:
        raise errors.Conflict(f"a project can have at most {MAX_PROVIDERS} identity providers")
    xml = fetch_metadata(body.metadata_url) if body.metadata_url else body.metadata_xml.encode()
    md = core.parse_metadata(xml)
    if db.scalars(select(StrataSamlProvider).where(StrataSamlProvider.project_id == proj.id,
                                                   StrataSamlProvider.entity_id == md.entity_id)).first():
        raise errors.Conflict("this identity provider (entity ID) is already added")
    p = StrataSamlProvider(tenant_id=proj.tenant_id, project_id=proj.id,
                           name=(body.name or "").strip()[:100] or md.entity_id[:100], entity_id=md.entity_id,
                           sso_url=md.sso_url, metadata_url=body.metadata_url or None,
                           attribute_mapping=_mapping(body.attribute_mapping), enabled=True, created_by=ctx.principal_id)
    _apply_metadata(p, md, xml)
    db.add(p)
    db.flush()
    _set_domains(db, proj, p, _domains(body.domains or []))
    audit(db, ctx, "project.sso_provider_add", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
          provider_id=p.id, entity_id=p.entity_id, domains=body.domains or [])
    db.commit()
    return provider_view(db, request, p)


def _provider(db, proj: Project, provider_id: str) -> StrataSamlProvider:
    p = db.get(StrataSamlProvider, provider_id)
    if p is None or p.project_id != proj.id:
        raise errors.NotFound("identity provider not found")
    return p


@manage.patch("/projects/{project_id}/auth/sso/providers/{provider_id}")
def update_provider(project_id: str, provider_id: str, body: ProviderIn, request: Request, db: DB, ctx: CTX):
    from ...authz import audit
    from ..authmethods import _owned

    proj = _owned(db, ctx, project_id)
    _plan_ok(db, proj)
    p = _provider(db, proj, provider_id)
    changed = {}
    if body.metadata_xml or body.metadata_url or body.refresh_metadata:
        url = body.metadata_url or (p.metadata_url if body.refresh_metadata and not body.metadata_xml else None)
        if body.metadata_xml:
            xml = body.metadata_xml.encode()
        elif url:
            xml = fetch_metadata(url)
        else:
            raise errors.InvalidRequest("this provider was added from XML: upload the new metadata XML")
        md = core.parse_metadata(xml)
        if md.entity_id != p.entity_id:
            raise errors.InvalidRequest("the new metadata is for another identity provider (its entity ID differs)",
                                        next_step="Add it as a new identity provider instead.")
        _apply_metadata(p, md, xml)
        p.metadata_url = body.metadata_url or (None if body.metadata_xml else p.metadata_url)
        changed["metadata"] = True
    if body.name is not None:
        p.name = body.name.strip()[:100] or p.name
    if body.attribute_mapping is not None:
        p.attribute_mapping = _mapping(body.attribute_mapping)
    if body.enabled is not None:
        p.enabled = body.enabled
        changed["enabled"] = body.enabled
    if body.domains is not None:
        _set_domains(db, proj, p, _domains(body.domains))
        changed["domains"] = body.domains
    audit(db, ctx, "project.sso_provider_update", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
          provider_id=p.id, **changed)
    db.commit()
    return provider_view(db, request, p)


@manage.delete("/projects/{project_id}/auth/sso/providers/{provider_id}")
def delete_provider(project_id: str, provider_id: str, request: Request, db: DB, ctx: CTX):
    from ...authz import audit
    from ..authmethods import _owned

    proj = _owned(db, ctx, project_id)
    p = _provider(db, proj, provider_id)
    for d in db.scalars(select(StrataSamlDomain).where(StrataSamlDomain.provider_id == p.id)):
        db.delete(d)
    db.delete(p)
    audit(db, ctx, "project.sso_provider_delete", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
          provider_id=provider_id)
    db.commit()
    return {"id": provider_id, "deleted": True}
