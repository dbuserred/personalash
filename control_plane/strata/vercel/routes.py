"""/strata/v1: the Vercel integration's API.

  GET    /strata/v1/vercel/config                                   is it set up on this server
  POST   /strata/v1/vercel/callback                                 back from Vercel (account session)
  POST   /strata/v1/vercel/webhook                                  Vercel's webhook (signed)

  GET    /strata/v1/orgs/{org}/vercel                               members: the installations
  POST   /strata/v1/orgs/{org}/vercel:install                       owners: Vercel's install URL
  POST   /strata/v1/orgs/{org}/vercel/installations/{id}:confirm    owners: "yes, that's our team"
  DELETE /strata/v1/orgs/{org}/vercel/installations/{id}            owners: uninstall
  GET    /strata/v1/orgs/{org}/vercel/installations/{id}/projects   owners: Vercel projects (?search=)

  GET    /strata/v1/projects/{id}/vercel                            the project's links
  POST   /strata/v1/projects/{id}/vercel/links                      owners: link Vercel project(s)
  POST   /strata/v1/projects/{id}/vercel/links/{link}:sync          owners: sync now
  DELETE /strata/v1/projects/{id}/vercel/links/{link}               owners: unlink (removes Strata's vars)

Installing is a round trip through Vercel: the owner opens Vercel's install URL with a state
bound to the organization and to them (single use, ten minutes); Vercel sends them back to
/dashboard/vercel/callback with a code, which is exchanged for the installation's token. Vercel
does not always send the state back: the dashboard then sends the one it kept, and the
installation waits until the owner confirms the Vercel team by name (TM-VERCEL-1).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import secrets
from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Header, Request
from pydantic import BaseModel, Field
from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError

from ... import clock, errors
from ...api.deps import CTX, DB
from ...crypto import sha256
from ...models import (
    Project,
    Secret,
    StrataMembership,
    StrataVercelDelivery,
    StrataVercelInstallation,
    StrataVercelLink,
    StrataVercelState,
)
from . import client as vc
from . import sync

router = APIRouter(prefix="/strata/v1", tags=["strata vercel"])
log = logging.getLogger("control_plane.strata.vercel")

STATE_TTL = timedelta(minutes=10)
MAX_WEBHOOK_BYTES = 1024 ** 2
DELIVERY_RETENTION = timedelta(days=30)
MAX_LINKS = 20  # Vercel projects linked to one Strata project
EVENT_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
BRANCH = re.compile(r"[A-Za-z0-9._/-]{1,200}")
STRATA_BRANCH = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")

Auth = Annotated[str | None, Header()]


def _settings(request: Request):
    return request.app.state.platform.settings


def _call(fn, *a, **kw):
    """A Vercel call made while answering a request."""
    try:
        return fn(*a, **kw)
    except vc.VercelError as exc:
        if exc.retryable:
            raise errors.Unavailable(str(exc), retry_after=5, next_step="Try again in a moment.") from None
        raise errors.InvalidRequest(str(exc), next_step="Check the integration's installation on Vercel, then "
                                                        "try again.") from None


def _require(s) -> None:
    if not vc.configured(s):
        raise errors.Unsupported("the Vercel integration isn't set up on this server",
                                 next_step="An operator sets CP_VERCEL_CLIENT_ID, CP_VERCEL_CLIENT_SECRET and "
                                           "CP_VERCEL_INTEGRATION_SLUG (docs/strata.md, \"Vercel\").")


def _callback_url(request: Request) -> str:
    """The integration's Redirect URL. Vercel only redirects to the one registered in its
    console, so a forged Host header can't send a code elsewhere; CP_PUBLIC_URL is used when set."""
    base = _settings(request).public_url.rstrip("/") or str(request.base_url).rstrip("/")
    return f"{base}/dashboard/vercel/callback"


@router.get("/vercel/config")
def vercel_config(request: Request):
    s = _settings(request)
    return {"configured": vc.configured(s), "slug": s.vercel_integration_slug or None}


# ---- who may ---------------------------------------------------------------------------------------------------

def _member(db, ctx, tenant_id: str) -> None:
    from ...authz import has_tenant_role

    if not has_tenant_role(db, ctx, tenant_id):
        raise errors.NotFound("organization not found")


def _owner(db, ctx, tenant_id: str, action: str) -> StrataMembership:
    """A signed-in owner of the organization, acting from the dashboard (TM-VERCEL-2): not an
    identity bound to an environment (refused by has_tenant_role), not a /v1 service token."""
    from ...authz import deny, has_tenant_role

    if ctx.tenant_id != tenant_id:
        raise errors.NotFound("organization not found")
    m = db.scalars(select(StrataMembership).where(StrataMembership.principal_id == ctx.principal_id,
                                                  StrataMembership.tenant_id == tenant_id)).first()
    if m is None or m.role != "owner" or not has_tenant_role(db, ctx, tenant_id, ("owner",)):
        deny(db, ctx, action, "owner-required", tenant_id, None, None)
        raise errors.Forbidden("only an organization owner can manage the Vercel integration",
                               next_step="Ask an owner, signed in to the Strata dashboard.")
    return m


def _project(db, ctx, project_id: str, action: str) -> Project:
    from ...api.projects import _project_for
    from ...authz import OWNER
    from ..dataplane import require_production_scope

    proj = _project_for(db, ctx, project_id, OWNER, action)
    require_production_scope(db, ctx, proj, action)  # the keys are production's (TM-VERCEL-2)
    _owner(db, ctx, proj.tenant_id, action)
    return proj


def _installation(db, tenant_id: str, inst_id: str) -> StrataVercelInstallation:
    inst = db.get(StrataVercelInstallation, inst_id)
    if inst is None or inst.tenant_id != tenant_id:
        raise errors.NotFound("Vercel installation not found")
    return inst


def _token(request: Request, db, inst: StrataVercelInstallation) -> str:
    from ...crypto import read_secret

    if inst.status != "active" or not inst.secret_ref:
        raise errors.Conflict(f"this Vercel installation is {inst.status}",
                              next_step="Install the Vercel integration again.")
    return read_secret(db, request.app.state.platform.vault, inst.secret_ref, tenant_id=inst.tenant_id)


def installation_view(db, inst: StrataVercelInstallation) -> dict:
    links = db.scalars(select(StrataVercelLink).where(StrataVercelLink.installation_id == inst.id,
                                                      StrataVercelLink.tenant_id == inst.tenant_id)).all()
    return {"id": inst.id, "configuration_id": inst.configuration_id, "status": inst.status,
            "scope": "team" if inst.team_id else "personal", "team_id": inst.team_id,
            "team_name": inst.team_name or (None if inst.team_id else "Personal account"),
            "team_slug": inst.team_slug, "links": len(links),
            "created_at": inst.created_at.isoformat() if inst.created_at else None,
            "removed_at": inst.removed_at.isoformat() if inst.removed_at else None}


def link_view(db, link: StrataVercelLink) -> dict:
    inst = db.get(StrataVercelInstallation, link.installation_id)
    opts = link.options or {}
    return {"id": link.id, "installation_id": link.installation_id,
            "team_name": (inst.team_name or ("Personal account" if not inst.team_id else None)) if inst else None,
            "vercel_project_id": link.vercel_project_id, "vercel_project_name": link.vercel_project_name,
            "vercel_url": (f"https://vercel.com/{inst.team_slug}/{link.vercel_project_name}"
                           if inst and inst.team_slug and link.vercel_project_name else None),
            "targets": sync._targets(link), "git_branch": link.git_branch or None, "strata_branch": link.strata_branch,
            "names": opts.get("names") or ["strata"], "service_role": bool(opts.get("service_role")),
            "database_url": bool(opts.get("database_url")),
            "keys": sync.keys_for({**opts, "strata_branch": link.strata_branch}),
            "status": link.status, "last_error": link.last_error, "operation_id": link.operation_id,
            "synced_at": link.synced_at.isoformat() if link.synced_at else None,
            "created_at": link.created_at.isoformat() if link.created_at else None}


# ---- installing --------------------------------------------------------------------------------------------------

@router.get("/orgs/{tenant_id}/vercel")
def org_vercel(tenant_id: str, request: Request, db: DB, ctx: CTX):
    _member(db, ctx, tenant_id)
    s = _settings(request)
    rows = db.scalars(select(StrataVercelInstallation).where(StrataVercelInstallation.tenant_id == tenant_id)
                      .order_by(StrataVercelInstallation.created_at)).all()
    return {"configured": vc.configured(s), "slug": s.vercel_integration_slug or None,
            "installations": [installation_view(db, i) for i in rows if i.status != "removed"],
            "removed": [installation_view(db, i) for i in rows if i.status == "removed"][-10:]}


@router.post("/orgs/{tenant_id}/vercel:install")
def install_start(tenant_id: str, request: Request, db: DB, ctx: CTX):
    """Owners: Vercel's install URL, with a state bound to this organization and to them."""
    s = _settings(request)
    m = _owner(db, ctx, tenant_id, "strata.vercel.install")
    _require(s)
    state = secrets.token_urlsafe(32)
    now = clock.now()
    db.execute(delete(StrataVercelState).where(StrataVercelState.expires_at < now - STATE_TTL))
    db.add(StrataVercelState(state_hash=sha256(state), tenant_id=tenant_id, account_id=m.account_id,
                             principal_id=ctx.principal_id, expires_at=now + STATE_TTL))
    db.commit()
    return {"install_url": vc.install_url(s, state), "state": state, "redirect_url": _callback_url(request),
            "expires_in": int(STATE_TTL.total_seconds())}


class CallbackIn(BaseModel):
    state: str = Field(min_length=20, max_length=200)
    # True when the state came back in Vercel's redirect; False when the dashboard kept it.
    state_from_redirect: bool = False
    code: str = Field(min_length=4, max_length=400)
    configuration_id: str = Field(min_length=1, max_length=64)
    team_id: str | None = Field(default=None, max_length=64)
    next: str | None = Field(default=None, max_length=2000)


def _safe_next(url: str | None) -> str | None:
    """Vercel's `next` (where to send the person once setup is done): only a vercel.com page."""
    from urllib.parse import urlsplit

    if not url:
        return None
    u = urlsplit(url)
    host = (u.hostname or "").lower()
    if u.scheme == "https" and (host == "vercel.com" or host.endswith(".vercel.com")) and not u.username:
        return url
    return None


@router.post("/vercel/callback")
def callback(body: CallbackIn, request: Request, db: DB, authorization: Auth = None):
    """Back from Vercel. The state must be one this signed-in account started, unused and under
    ten minutes old; the owner role is checked again; the code is exchanged (once) and the token
    stored write-only."""
    from ...authz import Ctx, audit
    from ...crypto import put_secret, secret_ref
    from ..accounts import current_account, require_member_mfa

    s = _settings(request)
    _require(s)
    acc = current_account(db, authorization)
    pend = db.get(StrataVercelState, sha256(body.state))
    if pend is None or pend.account_id != acc.id or pend.consumed_at is not None or pend.expires_at < clock.now():
        raise errors.Unauthorized("this Vercel link is unknown, used, expired or was started by someone else",
                                  next_step="Start again from Organization settings, Integrations.")
    res = db.execute(update(StrataVercelState).where(StrataVercelState.state_hash == pend.state_hash,
                                                     StrataVercelState.consumed_at.is_(None))
                     .values(consumed_at=clock.now()).execution_options(synchronize_session=False))
    if res.rowcount != 1:
        db.rollback()
        raise errors.Unauthorized("this Vercel link was already used", next_step="Start again.")
    db.commit()  # the state is used up whatever happens next
    cfg = vc.check_id(body.configuration_id, "configuration")
    if body.team_id is not None:
        vc.check_id(body.team_id, "team")
    ctx = Ctx(principal_id=pend.principal_id, kind="user", tenant_id=pend.tenant_id, client="strata")
    require_member_mfa(db, pend.tenant_id, pend.principal_id)
    _owner(db, ctx, pend.tenant_id, "strata.vercel.install")  # still an owner (TM-VERCEL-2)
    out = _call(vc.exchange_code, s, code=body.code, redirect_uri=_callback_url(request))
    # What Vercel says it installed must be what the redirect said (TM-VERCEL-1).
    if (out["installation_id"] and out["installation_id"] != cfg) or (out["team_id"] or None) != (body.team_id or None):
        raise errors.Unauthorized("Vercel's answer doesn't match this installation", next_step="Install again.")
    token = out["access_token"]
    team = _call(vc.team, token, out["team_id"]) if out["team_id"] else {"name": None, "slug": None}
    inst = db.scalars(select(StrataVercelInstallation).where(StrataVercelInstallation.configuration_id == cfg)).first()
    if inst is not None and inst.tenant_id != pend.tenant_id and inst.status != "removed":
        # TM-VERCEL-7: one Vercel installation belongs to one organization.
        raise errors.Conflict("this Vercel installation is connected to another Strata organization",
                              next_step="Uninstall it there first.")
    sec = put_secret(db, request.app.state.platform.vault, tenant_id=pend.tenant_id, project_id=None,
                     region=s.region, name="vercel-access-token", value=token)
    if inst is not None and inst.tenant_id != pend.tenant_id:
        # A removed installation installed again for another organization: it moves there without
        # the previous organization's links (dead since the uninstall; Vercel removed their
        # variables with the integration), which would otherwise count, and block, in the new one.
        _release_links(db, inst, pend.tenant_id)
    if inst is None:
        inst = StrataVercelInstallation(tenant_id=pend.tenant_id, configuration_id=cfg)
        db.add(inst)
    elif inst.secret_ref:
        old = db.get(Secret, inst.secret_ref.split("/")[-1].split("#")[0])
        if old is not None and old.deleted_at is None:
            old.deleted_at = clock.now()
    inst.tenant_id, inst.team_id, inst.user_id = pend.tenant_id, out["team_id"], out["user_id"]
    inst.team_name, inst.team_slug = team["name"], team["slug"]
    inst.secret_ref, inst.installed_by, inst.account_id = secret_ref(sec), pend.principal_id, acc.id
    inst.status = "active" if body.state_from_redirect else "confirm"
    inst.removed_at = None
    audit(db, ctx, "strata.vercel.install", tenant_id=pend.tenant_id, result="ok", configuration_id=cfg,
          team_id=out["team_id"], team_name=team["name"], status=inst.status)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise errors.Conflict("this Vercel installation was just connected", next_step="Reload the page.") from None
    return {"status": "installed" if inst.status == "active" else "confirm", "organization_id": pend.tenant_id,
            "installation": installation_view(db, inst), "next": _safe_next(body.next)}


@router.post("/orgs/{tenant_id}/vercel/installations/{inst_id}:confirm")
def confirm(tenant_id: str, inst_id: str, db: DB, ctx: CTX):
    """Owners: the Vercel team named is ours (needed when Vercel didn't send the state back). Only
    the account that installed it may confirm it."""
    from ...authz import audit

    m = _owner(db, ctx, tenant_id, "strata.vercel.install")
    inst = _installation(db, tenant_id, inst_id)
    if inst.status != "confirm":
        raise errors.Conflict(f"this installation is {inst.status}")
    if inst.account_id != m.account_id:
        raise errors.Forbidden("only the person who installed it can confirm it")
    inst.status = "active"
    audit(db, ctx, "strata.vercel.confirm", tenant_id=tenant_id, result="ok", configuration_id=inst.configuration_id)
    db.commit()
    return installation_view(db, inst)


def _release_links(db, inst: StrataVercelInstallation, new_tenant: str) -> int:
    """Drop the links other organizations than `new_tenant` hold on this installation (audited in
    their own log). Returns how many."""
    from ...authz import SYSTEM, audit

    gone = db.scalars(select(StrataVercelLink).where(StrataVercelLink.installation_id == inst.id,
                                                     StrataVercelLink.tenant_id != new_tenant)).all()
    for link in gone:
        audit(db, SYSTEM, "strata.vercel.unlink", tenant_id=link.tenant_id, project_id=link.project_id,
              result="ok", vercel_project=link.vercel_project_id, reason="installation connected to another "
                                                                         "organization")
        db.delete(link)
    db.flush()
    return len(gone)


def _remove_installation(db, platform, inst: StrataVercelInstallation, why: str) -> int:
    """Stop: the installation is removed, its token's secret retired, its links stop syncing
    (Vercel removes the variables of an uninstalled integration itself). Returns links touched."""
    inst.status, inst.removed_at = "removed", clock.now()
    if inst.secret_ref:
        sec = db.get(Secret, inst.secret_ref.split("/")[-1].split("#")[0])
        if sec is not None and sec.deleted_at is None:
            sec.deleted_at = clock.now()
    inst.secret_ref = None
    n = 0
    for link in db.scalars(select(StrataVercelLink).where(StrataVercelLink.installation_id == inst.id)):
        link.status, link.last_error, n = "removed", why, n + 1
    return n


@router.delete("/orgs/{tenant_id}/vercel/installations/{inst_id}")
def uninstall(tenant_id: str, inst_id: str, request: Request, db: DB, ctx: CTX):
    """Owners: uninstall. Vercel is asked to delete the configuration (which removes its
    variables, webhooks and log drains); the token is forgotten here whatever Vercel answers."""
    from ...authz import audit
    from ...crypto import read_secret

    _owner(db, ctx, tenant_id, "strata.vercel.uninstall")
    inst = _installation(db, tenant_id, inst_id)
    remote, problem = False, None
    if inst.secret_ref:
        try:
            token = read_secret(db, request.app.state.platform.vault, inst.secret_ref, tenant_id=tenant_id)
            remote = vc.delete_configuration(token, inst.configuration_id, inst.team_id)
        except vc.VercelError as exc:
            problem = str(exc)
        except errors.NotFound:
            pass
    n = _remove_installation(db, request.app.state.platform, inst, "the Vercel integration was uninstalled")
    audit(db, ctx, "strata.vercel.uninstall", tenant_id=tenant_id, result="ok", configuration_id=inst.configuration_id,
          removed_on_vercel=remote, links=n)
    db.commit()
    return {"installation": installation_view(db, inst), "removed_on_vercel": remote,
            "warning": (f"Vercel didn't confirm the uninstall ({problem}): remove the integration in Vercel's "
                        "dashboard, Integrations.") if problem else None}


@router.get("/orgs/{tenant_id}/vercel/installations/{inst_id}/projects")
def vercel_projects(tenant_id: str, inst_id: str, request: Request, db: DB, ctx: CTX, search: str | None = None):
    _owner(db, ctx, tenant_id, "strata.vercel.link")
    inst = _installation(db, tenant_id, inst_id)
    token = _token(request, db, inst)
    q = (search or "").strip()[:100] or None
    rows = _call(vc.projects, token, inst.team_id, q)
    return {"items": rows[:100]}


# ---- linking projects ---------------------------------------------------------------------------------------------

@router.get("/projects/{project_id}/vercel")
def project_vercel(project_id: str, request: Request, db: DB, ctx: CTX):
    from ...api.projects import _project_for
    from ...authz import VIEWER

    proj = _project_for(db, ctx, project_id, VIEWER, "project.read")
    s = _settings(request)
    links = db.scalars(select(StrataVercelLink).where(StrataVercelLink.project_id == proj.id)
                       .order_by(StrataVercelLink.created_at)).all()
    insts = db.scalars(select(StrataVercelInstallation).where(StrataVercelInstallation.tenant_id == proj.tenant_id,
                                                              StrataVercelInstallation.status == "active")).all()
    return {"configured": vc.configured(s), "public_url": bool(s.public_url),
            "installations": [installation_view(db, i) for i in insts],
            "links": [link_view(db, l) for l in links]}


class VercelProjectIn(BaseModel):
    id: str = Field(min_length=1, max_length=64)


class LinkIn(BaseModel):
    installation_id: str = Field(min_length=1, max_length=32)
    projects: list[VercelProjectIn] = Field(min_length=1, max_length=10)
    targets: list[str] = Field(default_factory=lambda: ["production", "preview", "development"], max_length=3)
    names: list[str] = Field(default_factory=lambda: ["strata"], min_length=1, max_length=2)
    service_role: bool = False
    database_url: bool = False
    git_branch: str | None = Field(default=None, max_length=200)
    strata_branch: str | None = Field(default=None, max_length=63)


@router.post("/projects/{project_id}/vercel/links", status_code=202)
def create_links(project_id: str, body: LinkIn, request: Request, db: DB, ctx: CTX):
    """Owners: link Vercel projects (ones this installation can see) and queue their first sync.
    The service_role key and the database URL go only if the owner opts in (sensitive variables,
    production and preview only, never NEXT_PUBLIC_), and that is audited (TM-VERCEL-4)."""
    from ...authz import audit
    from ...keys import require_key

    s = _settings(request)
    _require(s)
    proj = _project(db, ctx, project_id, "strata.vercel.link")
    if body.service_role or body.database_url:
        from ...api.projects import _project_for
        from ...authz import EDITOR

        _project_for(db, ctx, project_id, EDITOR, "credentials.reveal")
        require_key(db, proj.tenant_id)
    inst = _installation(db, proj.tenant_id, body.installation_id)
    token = _token(request, db, inst)
    targets = [t for t in vc.TARGETS if t in body.targets]
    if len(targets) != len(set(body.targets)) or not targets:
        raise errors.InvalidRequest("targets are production, preview and development")
    names = [n for n in sync.NAMES if n in body.names]
    if len(names) != len(set(body.names)) or not names:
        raise errors.InvalidRequest("names are strata and supabase")
    branch = (body.git_branch or "").strip()
    if branch and (not BRANCH.fullmatch(branch) or ".." in branch or branch.startswith(("/", "-"))):
        raise errors.InvalidRequest("not a git branch name")
    sb = (body.strata_branch or "").strip() or None
    if sb is not None:
        if not branch:
            raise errors.InvalidRequest("a Strata branch is mapped to a git branch's preview deployments",
                                        next_step="Give the git branch too.")
        if not STRATA_BRANCH.fullmatch(sb) or sync._endpoint(db, proj, sb) is None:
            raise errors.NotFound(f"this project has no branch {sb!r} with a read-write endpoint")
    if (body.service_role or body.database_url) and branch == "" and targets == ["development"]:
        raise errors.InvalidRequest("secret values are only sent to production and preview",
                                    next_step="Add production or preview to the targets.")
    existing = db.scalars(select(StrataVercelLink).where(StrataVercelLink.project_id == proj.id)).all()
    if len(existing) + len(body.projects) > MAX_LINKS:
        raise errors.QuotaExceeded(f"a project can be linked to {MAX_LINKS} Vercel projects at most")
    made = []
    for vp in body.projects:
        info = _call(vc.project, token, inst.team_id, vc.check_id(vp.id, "project"))
        if info is None:
            raise errors.NotFound(f"the installation can't see Vercel project {vp.id}",
                                  next_step="Give the integration access to it on Vercel.")
        taken = db.scalars(select(StrataVercelLink).where(StrataVercelLink.installation_id == inst.id,
                                                          StrataVercelLink.vercel_project_id == info["id"],
                                                          StrataVercelLink.git_branch == branch)).first()
        if taken is not None and taken.tenant_id != proj.tenant_id:
            # Left by the organization this installation belonged to before (a reclaim recorded
            # before links were released on reclaim): never this organization's to report or keep.
            _release_links(db, inst, proj.tenant_id)
            taken = None
        if taken is not None:
            raise errors.Conflict(f"{info['name']} is already linked" + (" to this project" if
                                  taken.project_id == proj.id else " to another Strata project"),
                                  next_step="Unlink it there first." if taken.project_id != proj.id else None)
        link = StrataVercelLink(tenant_id=proj.tenant_id, project_id=proj.id, installation_id=inst.id,
                                vercel_project_id=info["id"], vercel_project_name=info["name"], git_branch=branch,
                                strata_branch=sb, targets=targets, created_by=ctx.principal_id, status="pending",
                                options={"names": names, "service_role": body.service_role,
                                         "database_url": body.database_url,
                                         "base_url": s.public_url.rstrip("/") or str(request.base_url).rstrip("/")},
                                env=[])
        db.add(link)
        made.append(link)
    db.flush()
    for link in made:
        audit(db, ctx, "strata.vercel.link", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
              vercel_project=link.vercel_project_id, targets=sync._targets(link), names=names,
              service_role=body.service_role, database_url=body.database_url, git_branch=branch or None)
    if body.service_role or body.database_url:
        audit(db, ctx, "credentials.reveal", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
              what=("service-role-key " if body.service_role else "") + ("database-url " if body.database_url else "")
              + "to Vercel", vercel_projects=[l.vercel_project_id for l in made])
    op = sync.submit_sync(db, request.app.state.platform, proj, made, reason="linked", ctx=ctx)
    db.commit()
    return {"links": [link_view(db, l) for l in made], "operation_id": op.id if op else None}


def _link(db, proj: Project, link_id: str) -> StrataVercelLink:
    link = db.get(StrataVercelLink, link_id)
    if link is None or link.project_id != proj.id:
        raise errors.NotFound("link not found")
    return link


@router.post("/projects/{project_id}/vercel/links/{link_id}:sync", status_code=202)
def sync_now(project_id: str, link_id: str, request: Request, db: DB, ctx: CTX):
    proj = _project(db, ctx, project_id, "strata.vercel.link")
    link = _link(db, proj, link_id)
    if link.status in ("removing", "removed"):
        raise errors.Conflict(f"this link is {link.status}", next_step="Link the Vercel project again.")
    op = sync.submit_sync(db, request.app.state.platform, proj, [link], reason="manual", ctx=ctx)
    db.commit()
    return {"link": link_view(db, link), "operation_id": op.id if op else None}


@router.delete("/projects/{project_id}/vercel/links/{link_id}", status_code=202)
def unlink(project_id: str, link_id: str, request: Request, db: DB, ctx: CTX):
    """Owners: unlink. An operation removes the variables Strata created in the Vercel project
    (only those: by the IDs Vercel gave them), then the link."""
    from ...authz import audit

    proj = _project(db, ctx, project_id, "strata.vercel.unlink")
    link = _link(db, proj, link_id)
    inst = db.get(StrataVercelInstallation, link.installation_id)
    audit(db, ctx, "strata.vercel.unlink.requested", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
          vercel_project=link.vercel_project_id)
    if link.status == "removed" or inst is None or inst.status != "active" or not link.env:
        db.delete(link)
        db.commit()
        return {"link": None, "operation_id": None}
    op = sync.submit_unlink(db, request.app.state.platform, proj, link, ctx=ctx)
    db.commit()
    return {"link": link_view(db, link), "operation_id": op.id}


# ---- the webhook ------------------------------------------------------------------------------------------------

def verify_signature(secret: str, body: bytes, header: str | None) -> bool:
    """x-vercel-signature: hex HMAC-SHA1 of the raw body with the integration's client secret,
    compared in constant time (TM-VERCEL-1)."""
    if not secret or not header:
        return False
    want = hmac.new(secret.encode(), body, hashlib.sha1).hexdigest()
    return hmac.compare_digest(want.encode(), header.strip().lower().encode())


async def _read_capped(request: Request) -> bytes:
    try:
        declared = int(request.headers.get("content-length") or 0)
    except ValueError:
        declared = 0
    if declared > MAX_WEBHOOK_BYTES:
        raise errors.PayloadTooLarge("webhook payloads are limited to 1 MB")
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > MAX_WEBHOOK_BYTES:
            raise errors.PayloadTooLarge("webhook payloads are limited to 1 MB")
    return bytes(body)


@router.post("/vercel/webhook")
async def webhook(request: Request, db: DB):
    """Vercel's events. The signature is checked before the body is parsed; each event `id` is
    handled once; only integration-configuration.removed and project.removed do anything."""
    s = _settings(request)
    if not vc.configured(s):
        raise errors.NotFound("not found")
    raw = await _read_capped(request)
    if not verify_signature(s.vercel_client_secret, raw, request.headers.get("x-vercel-signature")):
        log.warning("Vercel webhook refused: bad or missing signature")
        raise errors.Unauthorized("the signature doesn't match")
    try:
        event = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        raise errors.InvalidRequest("the body isn't JSON") from None
    if not isinstance(event, dict):
        raise errors.InvalidRequest("the body isn't a JSON object")
    eid, etype = str(event.get("id") or ""), str(event.get("type") or "")[:64]
    payload = event.get("payload") if isinstance(event.get("payload"), dict) else {}
    if not EVENT_ID.fullmatch(eid) or not etype:
        raise errors.InvalidRequest("not a Vercel event (no id or type)")
    if etype not in ("integration-configuration.removed", "project.removed"):
        return {"ok": True, "ignored": etype}
    cfg = str((payload.get("configuration") or {}).get("id") or "") or None
    try:
        db.add(StrataVercelDelivery(event_id=eid, type=etype, configuration_id=cfg and cfg[:64], outcome="received"))
        db.flush()
    except IntegrityError:
        db.rollback()
        return {"ok": True, "duplicate": True}
    outcome = _dispatch(db, request.app.state.platform, etype, payload)
    row = db.get(StrataVercelDelivery, eid)
    row.outcome = outcome[:200]
    db.execute(delete(StrataVercelDelivery).where(StrataVercelDelivery.received_at < clock.now() - DELIVERY_RETENTION))
    db.commit()
    return {"ok": True, "outcome": outcome}


def _dispatch(db, platform, etype: str, payload: dict) -> str:
    from ...authz import SYSTEM, audit

    if etype == "integration-configuration.removed":
        cfg = str((payload.get("configuration") or {}).get("id") or "")
        inst = db.scalars(select(StrataVercelInstallation).where(
            StrataVercelInstallation.configuration_id == cfg)).first() if cfg else None
        if inst is None or inst.status == "removed":
            return "configuration removed: not one of ours, or already removed"
        n = _remove_installation(db, platform, inst, "the Vercel integration was uninstalled on Vercel")
        audit(db, SYSTEM, "strata.vercel.uninstall", tenant_id=inst.tenant_id, result="ok",
              configuration_id=cfg, via="webhook", links=n)
        return f"configuration removed: {n} link(s) stopped"
    pid = str((payload.get("project") or {}).get("id") or "")
    if not vc.ID.fullmatch(pid):
        return "project removed: no project id"
    team = str((payload.get("team") or {}).get("id") or "") or None
    n = 0
    for link in db.scalars(select(StrataVercelLink).where(StrataVercelLink.vercel_project_id == pid)):
        inst = db.get(StrataVercelInstallation, link.installation_id)
        if inst is None or (team and inst.team_id and inst.team_id != team):
            continue
        audit(db, SYSTEM, "strata.vercel.unlink", tenant_id=link.tenant_id, project_id=link.project_id,
              result="ok", vercel_project=pid, via="webhook")
        db.delete(link)
        n += 1
    return f"project removed: {n} link(s) dropped"
