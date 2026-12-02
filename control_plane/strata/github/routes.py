"""/strata/v1/github: sign in with GitHub, connect a project to a repository, and the webhook.

  GET  /strata/v1/github/config                      what is set up (the sign-in button, connecting)
  POST /strata/v1/github/signin                      start signing in: GitHub's authorize URL
  POST /strata/v1/github/callback                    back from GitHub: finishes a sign-in, or a connect
  POST /strata/v1/github/webhook                     the GitHub App's webhook

  GET    /strata/v1/projects/{id}/github             the connection, recent runs, deliveries and PRs
  POST   /strata/v1/projects/{id}/github:connect     owners: start installing the App / authorizing
  PUT    /strata/v1/projects/{id}/github             owners: repository, directory, branch, forks
  DELETE /strata/v1/projects/{id}/github             owners: disconnect

Connecting is a round trip through GitHub. The owner installs the App (or changes which
repositories it can reach) and authorizes it; Strata then lists, with the owner's own user token,
the installations and repositories that person can reach, and only those can be connected. An
installation ID alone, from a link or a guess, connects nothing (TM-GITHUB-2).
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

from fastapi import APIRouter, Header, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError

from ... import clock, errors
from ...api.deps import CTX, DB
from ...crypto import sha256
from ...models import (Project, StrataAccount, StrataEmailToken, StrataGithubConnection, StrataGithubDelivery,
                       StrataGithubIdentity, StrataGithubPull, StrataGithubRun, StrataGithubState,
                       StrataMembership)
from . import client as gh
from . import sync

router = APIRouter(prefix="/strata/v1", tags=["strata github"])
log = logging.getLogger("control_plane.strata.github")

SIGNIN_KIND = "strata-github"     # LoginState.kind of a sign-in (the OAuth web flow, sso.py's states)
STATE_TTL = timedelta(minutes=10)
MAX_WEBHOOK_BYTES = 2 * 1024 ** 2  # GitHub caps payloads at 25 MB; ours never need more than this
DELIVERY_RETENTION = timedelta(days=30)
RUN_RETENTION = timedelta(days=90)
UNUSABLE_PASSWORD = "github$"     # never matches: tokens.check_password refuses unknown formats
DELIVERY_ID = re.compile(r"[A-Za-z0-9-]{1,64}")
PR_ACTIONS = {"opened": "preview", "reopened": "preview", "synchronize": "preview", "ready_for_review": "preview",
              "closed": "close"}

Auth = Annotated[str | None, Header()]


def _settings(request: Request):
    return request.app.state.platform.settings


def _call(fn, *a, **kw):
    """A GitHub call made while answering a request."""
    try:
        return fn(*a, **kw)
    except gh.GitHubError as exc:
        if exc.retryable:
            raise errors.Unavailable(str(exc), retry_after=5, next_step="Try again in a moment.") from None
        raise errors.InvalidRequest(str(exc), next_step="Check the GitHub App's installation, then try again.") \
            from None


def _callback_url(request: Request) -> str:
    """Where GitHub sends people back. GitHub only redirects to the App's registered callback URL,
    so a forged Host header can't send a code elsewhere; CP_PUBLIC_URL is used when set."""
    base = _settings(request).public_url.rstrip("/") or str(request.base_url).rstrip("/")
    return f"{base}/dashboard/github/callback"


@router.get("/github/config")
def github_config(request: Request):
    s = _settings(request)
    return {"signin": gh.signin_configured(s), "connect": gh.signin_configured(s) and gh.app_configured(s),
            "app_slug": s.github_app_slug or None,
            "host": (s.github_oauth_url.rstrip("/").split("://", 1)[-1]) or "github.com"}


# ---- signing in with GitHub ---------------------------------------------------------------------------

@router.post("/github/signin")
def signin_start(request: Request, response: Response, db: DB):
    from ...sso import STATE_TTL_S, _new_state
    from ..accounts import bind_signin

    s = _settings(request)
    if not gh.signin_configured(s):
        raise errors.Unsupported("signing in with GitHub isn't set up on this server",
                                 next_step="Sign in with your email and password.")
    st, challenge = _new_state(db, kind=SIGNIN_KIND, tenant_id=None, redirect_uri=_callback_url(request))
    db.commit()
    bind_signin(request, response, "github", st.state, STATE_TTL_S)
    return {"authorization_url": gh.authorize_url(s, state=st.state, challenge=challenge,
                                                  redirect_uri=st.redirect_uri, scope="read:user user:email"),
            "expires_in": STATE_TTL_S}


class CallbackIn(BaseModel):
    state: str = Field(min_length=10, max_length=200)
    code: str | None = Field(default=None, max_length=200)
    installation_id: str | None = Field(default=None, max_length=32)
    setup_action: str | None = Field(default=None, max_length=32)


def mfa_gate(db, acc: StrataAccount) -> dict | None:
    """GitHub is only a first factor. A locked account stays locked, and an account with two-factor
    sign-in gets the same second-step challenge as a password sign-in (accounts.mfa_challenge),
    not a session."""
    from .. import accounts

    if accounts._locked(acc):
        raise errors.Unauthorized("this account is locked for a while after too many failed sign-ins",
                                  next_step="Try again later.")
    return accounts.mfa_challenge(db, acc)


def _github_account(db, settings, token: str) -> tuple[StrataAccount, dict]:
    """The Strata account of this GitHub user: the one already linked, or the one with GitHub's
    verified primary email (linked now), or a new one."""
    user = _call(gh.user, settings, token)
    gid = str(user.get("id") or "")
    if not gid.isdigit():
        raise errors.Unauthorized("GitHub didn't say who you are", next_step="Start again.")
    login = str(user.get("login") or "")[:100] or None
    ident = db.get(StrataGithubIdentity, gid)
    acc = db.get(StrataAccount, ident.account_id) if ident is not None else None
    if acc is None:
        email = _call(gh.primary_email, settings, token)
        if not email or len(email) > 320 or "@" not in email:
            raise errors.Forbidden("your GitHub account has no verified primary email",
                                   next_step="Verify an email on GitHub and make it primary, then sign in again.")
        acc = db.scalars(select(StrataAccount).where(StrataAccount.email == email)).first()
        if acc is None:
            acc = StrataAccount(email=email, password_hash=UNUSABLE_PASSWORD, verified_at=clock.now())
            db.add(acc)
            db.flush()
        else:
            other = db.scalars(select(StrataGithubIdentity).where(StrataGithubIdentity.account_id == acc.id)).first()
            if other is not None:
                raise errors.Forbidden("this Strata account is linked to a different GitHub account",
                                       next_step="Sign in with that GitHub account, or with your email and password.")
            if acc.verified_at is None:
                # TM-GITHUB-8: an unconfirmed sign-up's password was chosen by whoever typed the address,
                # who may not own it. GitHub has just confirmed that this person does: the account is
                # theirs, without that password, and its outstanding confirmation links stop working.
                acc.password_hash, acc.verified_at = UNUSABLE_PASSWORD, clock.now()
                acc.failed_signins, acc.locked_until = 0, None
                db.execute(update(StrataEmailToken).where(StrataEmailToken.account_id == acc.id,
                                                          StrataEmailToken.used_at.is_(None))
                           .values(used_at=clock.now()).execution_options(synchronize_session=False))
        if ident is not None:  # linked to an account that no longer exists
            db.delete(ident)
            db.flush()
        ident = StrataGithubIdentity(github_user_id=gid, account_id=acc.id, login=login)
        db.add(ident)
    else:
        ident.login = login
    return acc, user


def _signin_finish(db, request: Request, response: Response, body: CallbackIn) -> dict:
    from ...sso import consume_state
    from ..accounts import _account_view, _new_session, check_signin_binding

    s = _settings(request)
    if not gh.signin_configured(s):
        raise errors.Unsupported("signing in with GitHub isn't set up on this server")
    check_signin_binding(request, response, "github", body.state)  # TM-IDENTITY-2: no login CSRF
    st = consume_state(db, body.state, SIGNIN_KIND)
    db.commit()  # the state is used up whatever happens next
    if not body.code:
        raise errors.Unauthorized("GitHub didn't send an authorization code", next_step="Start again.")
    token = gh.exchange_code(s, code=body.code, verifier=st.code_verifier, redirect_uri=st.redirect_uri)
    acc, _ = _github_account(db, s, token)
    challenge = mfa_gate(db, acc)
    if challenge is not None:
        db.commit()
        return challenge
    session = _new_session(db, acc)
    db.commit()
    return {"session": session, "account": _account_view(db, acc), "via": "github"}


@router.post("/github/callback")
def github_callback(body: CallbackIn, request: Request, response: Response, db: DB,
                    authorization: Auth = None):
    """Back from GitHub. A connect state (made by github:connect) needs the session that started
    it; anything else is a sign-in, which needs the browser that started it."""
    pend = db.get(StrataGithubState, sha256(body.state))
    if pend is None:
        return _signin_finish(db, request, response, body)
    return _connect_callback(db, request, pend, body, authorization)


# ---- connecting a project ---------------------------------------------------------------------------------

def _project(db, ctx, project_id: str, level: int, action: str):
    from ...api.projects import _project_for
    from ..dataplane import require_production_scope

    proj = _project_for(db, ctx, project_id, level, action)
    require_production_scope(db, ctx, proj, action)  # migrations reach production (TM-AI-2)
    return proj


def _require_connect(s) -> None:
    if not (gh.app_configured(s) and gh.signin_configured(s)):
        raise errors.Unsupported("the GitHub integration isn't set up on this server",
                                 next_step="An operator sets CP_GITHUB_APP_ID, CP_GITHUB_APP_SLUG, "
                                           "CP_GITHUB_APP_PRIVATE_KEY, CP_GITHUB_WEBHOOK_SECRET and the App's "
                                           "CP_GITHUB_CLIENT_ID/SECRET (docs/strata.md).")


def _new_pending(db, *, purpose: str, account_id: str, principal_id: str, tenant_id: str, project_id: str,
                 redirect_uri: str, installation_id: str | None = None) -> tuple[str, str]:
    from ...sso import _pkce

    verifier, challenge = _pkce()
    state = secrets.token_urlsafe(32)
    db.add(StrataGithubState(state_hash=sha256(state), purpose=purpose, account_id=account_id,
                             principal_id=principal_id, tenant_id=tenant_id, project_id=project_id,
                             installation_id=installation_id, code_verifier=verifier, redirect_uri=redirect_uri,
                             expires_at=clock.now() + STATE_TTL))
    db.execute(delete(StrataGithubState).where(StrataGithubState.expires_at < clock.now() - STATE_TTL))
    return state, challenge


@router.post("/projects/{project_id}/github:connect")
def connect_start(project_id: str, request: Request, db: DB, ctx: CTX):
    """Owners: where to install the GitHub App (or, if it is installed already, authorize it)."""
    from ...authz import OWNER

    s = _settings(request)
    proj = _project(db, ctx, project_id, OWNER, "project.update")
    _require_connect(s)
    m = db.scalars(select(StrataMembership).where(StrataMembership.principal_id == ctx.principal_id,
                                                  StrataMembership.tenant_id == proj.tenant_id)).first()
    if m is None:
        raise errors.Forbidden("connect GitHub from the Strata dashboard, signed in to your account")
    common = dict(account_id=m.account_id, principal_id=ctx.principal_id, tenant_id=proj.tenant_id,
                  project_id=proj.id, redirect_uri=_callback_url(request))
    install_state, _ = _new_pending(db, purpose="install", **common)
    auth_state, challenge = _new_pending(db, purpose="authorize", **common)
    db.commit()
    return {"install_url": gh.install_url(s, install_state),
            "authorize_url": gh.authorize_url(s, state=auth_state, challenge=challenge,
                                              redirect_uri=common["redirect_uri"]),
            "expires_in": int(STATE_TTL.total_seconds())}


def _consume(db, pend: StrataGithubState) -> None:
    res = db.execute(update(StrataGithubState).where(StrataGithubState.state_hash == pend.state_hash,
                                                     StrataGithubState.consumed_at.is_(None))
                     .values(consumed_at=clock.now()).execution_options(synchronize_session=False))
    if res.rowcount != 1:
        db.rollback()
        raise errors.Unauthorized("this GitHub link was already used", next_step="Start connecting again.")
    db.commit()


def _connect_callback(db, request: Request, pend: StrataGithubState, body: CallbackIn, authorization) -> dict:
    from ..accounts import current_account

    s = _settings(request)
    _require_connect(s)
    acc = current_account(db, authorization)
    if pend.account_id != acc.id or pend.consumed_at is not None or pend.expires_at < clock.now():
        raise errors.Unauthorized("this GitHub link is unknown, used, expired or was started by someone else",
                                  next_step="Start connecting again from the project's Settings.")
    inst = body.installation_id or pend.installation_id
    if inst is not None and not str(inst).isdigit():
        raise errors.InvalidRequest("not a GitHub App installation")
    if not body.code:
        if body.setup_action == "request" or (pend.purpose == "install" and not inst):
            _consume(db, pend)
            return {"status": "requested", "organization_id": pend.tenant_id, "project_id": pend.project_id,
                    "message": "GitHub asked an owner of the account to approve installing the app. Connect again "
                               "once they have."}
        # Installed (the App doesn't ask for authorization while installing): authorize it next.
        _consume(db, pend)
        state, challenge = _new_pending(db, purpose="authorize", account_id=pend.account_id,
                                        principal_id=pend.principal_id, tenant_id=pend.tenant_id,
                                        project_id=pend.project_id, redirect_uri=pend.redirect_uri,
                                        installation_id=inst)
        db.commit()
        return {"status": "authorize", "authorize_url": gh.authorize_url(s, state=state, challenge=challenge,
                                                                         redirect_uri=pend.redirect_uri)}
    _consume(db, pend)
    # A code from authorizing during installation carries no PKCE challenge of ours.
    token = gh.exchange_code(s, code=body.code, verifier=pend.code_verifier if pend.purpose == "authorize" else None,
                             redirect_uri=pend.redirect_uri)
    return _finish_connect(db, request, pend, token, inst)


def _finish_connect(db, request: Request, pend: StrataGithubState, token: str, installation_id: str | None) -> dict:
    from ...api.projects import _project_for
    from ...authz import OWNER, Ctx, audit

    s = _settings(request)
    user = _call(gh.user, s, token)
    reachable = _call(gh.user_installation_ids, s, token)
    if installation_id is not None:
        if str(installation_id) not in reachable:
            # TM-GITHUB-2: an installation the person can't reach (someone else's, a guess) isn't theirs to connect.
            raise errors.Forbidden("your GitHub account can't reach that installation of the app",
                                   next_step="Install the app on an account or organization you belong to.")
        chosen = [str(installation_id)]
    else:
        chosen = sorted(reachable)[:10]
    if not chosen:
        raise errors.NotFound("the app isn't installed on any account you can reach",
                              next_step="Install it first: choose Connect GitHub again and pick an account.")
    repos, accounts = [], {}
    for i in chosen:
        info = _call(gh.installation, s, i)
        if info.get("suspended_at"):
            continue
        accounts[i] = str((info.get("account") or {}).get("login") or "")[:100] or None
        for r in _call(gh.user_installation_repos, s, token, i):
            repos.append({**r, "installation_id": i, "account": accounts[i]})
    # Still an owner of the project (the round trip took a while).
    ctx = Ctx(principal_id=pend.principal_id, kind="user", tenant_id=pend.tenant_id, client="strata")
    proj = _project_for(db, ctx, pend.project_id, OWNER, "project.update")
    conn = db.scalars(select(StrataGithubConnection).where(StrataGithubConnection.project_id == proj.id)).first()
    if conn is None:
        conn = StrataGithubConnection(tenant_id=proj.tenant_id, project_id=proj.id, installation_id=chosen[0])
        db.add(conn)
    keep = conn.repository_id and any(r["id"] == conn.repository_id and r["installation_id"] == conn.installation_id
                                      for r in repos)
    if not keep:
        conn.repository_id = conn.repository = None
        conn.installation_id = chosen[0]
        conn.account_login = accounts.get(chosen[0])
    conn.authorized_repos = repos[:1000]
    conn.github_login = str(user.get("login") or "")[:100] or None
    conn.connected_by = pend.principal_id
    conn.status = "active" if keep else "choose_repo"
    audit(db, ctx, "strata.github.authorize", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
          installations=chosen, repositories=len(repos), github_login=conn.github_login)
    db.commit()
    return {"status": "connected", "organization_id": proj.tenant_id, "project_id": proj.id,
            "github": connection_view(s, conn)}


def connection_view(s, c: StrataGithubConnection | None) -> dict | None:
    if c is None:
        return None
    web = s.github_oauth_url.rstrip("/")
    return {"id": c.id, "status": c.status, "installation_id": c.installation_id, "account": c.account_login,
            "repository": c.repository, "repository_id": c.repository_id,
            "repository_url": f"{web}/{c.repository}" if c.repository else None,
            "directory": c.directory, "production_branch": c.production_branch, "allow_forks": c.allow_forks,
            "authorized_by": c.github_login,
            "repositories": [{k: r.get(k) for k in ("id", "full_name", "private", "default_branch", "account")}
                             for r in c.authorized_repos or []],
            "created_at": c.created_at.isoformat() if c.created_at else None,
            "updated_at": c.updated_at.isoformat() if c.updated_at else None}


def run_view(r: StrataGithubRun) -> dict:
    return {"id": r.id, "kind": r.kind, "pr_number": r.pr_number, "ref": r.ref, "commit": r.head_sha,
            "status": r.status, "summary": r.summary, "operation_id": r.operation_id,
            "results": [{k: x.get(k) for k in ("file", "version", "status", "error", "ms")}
                        for x in (r.details or {}).get("results") or []],
            "created_at": r.created_at.isoformat(), "finished_at": r.finished_at.isoformat() if r.finished_at else None}


@router.get("/projects/{project_id}/github")
def get_github(project_id: str, request: Request, db: DB, ctx: CTX):
    from ...api.projects import _project_for
    from ...authz import VIEWER

    s = _settings(request)
    proj = _project_for(db, ctx, project_id, VIEWER, "project.read")
    conn = db.scalars(select(StrataGithubConnection).where(StrataGithubConnection.project_id == proj.id)).first()
    runs = db.scalars(select(StrataGithubRun).where(StrataGithubRun.project_id == proj.id)
                      .order_by(StrataGithubRun.created_at.desc()).limit(20)).all()
    deliveries = db.scalars(select(StrataGithubDelivery).where(StrataGithubDelivery.project_id == proj.id)
                            .order_by(StrataGithubDelivery.received_at.desc()).limit(20)).all()
    pulls = db.scalars(select(StrataGithubPull).where(StrataGithubPull.project_id == proj.id)
                       .order_by(StrataGithubPull.number.desc()).limit(100)).all()
    return {"configured": {"signin": gh.signin_configured(s), "connect": gh.signin_configured(s) and
                           gh.app_configured(s), "app_slug": s.github_app_slug or None},
            "connection": connection_view(s, conn), "runs": [run_view(r) for r in runs],
            "deliveries": [{"id": d.delivery_id, "event": d.event, "outcome": d.outcome,
                            "received_at": d.received_at.isoformat()} for d in deliveries],
            "pulls": [{"number": p.number, "title": p.title, "url": p.url, "state": p.state, "branch": p.branch_name,
                       "status": p.status, "commit": p.head_sha} for p in pulls]}


class GithubIn(BaseModel):
    repository_id: str | None = Field(default=None, max_length=32)
    directory: str = Field(default="strata", max_length=200)
    production_branch: str = Field(default="main", max_length=200)
    allow_forks: bool = False


@router.put("/projects/{project_id}/github")
def put_github(project_id: str, body: GithubIn, request: Request, db: DB, ctx: CTX):
    """Owners: which repository (one the connecting person could reach), the directory holding
    migrations/ and seed.sql, the production branch, and whether forks get preview branches."""
    from ...authz import OWNER, audit

    s = _settings(request)
    proj = _project(db, ctx, project_id, OWNER, "project.update")
    conn = db.scalars(select(StrataGithubConnection).where(StrataGithubConnection.project_id == proj.id)).first()
    if conn is None:
        raise errors.NotFound("this project isn't connected to GitHub", next_step="Choose Connect GitHub first.")
    if conn.status in ("removed", "suspended"):
        raise errors.Conflict(f"the GitHub installation is {conn.status}", next_step="Connect GitHub again.")
    directory = gh.check_directory(body.directory)
    branch = gh.check_branch(body.production_branch.strip())
    rid = body.repository_id or conn.repository_id
    if not rid:
        raise errors.InvalidRequest("choose a repository")
    pick = next((r for r in conn.authorized_repos or [] if r.get("id") == str(rid)), None)
    if pick is None:
        raise errors.Forbidden("that repository isn't one you authorized for this project",
                               next_step="Choose Connect GitHub again and give the app access to it.")
    taken = db.scalars(select(StrataGithubConnection).where(StrataGithubConnection.repository_id == str(rid),
                                                            StrataGithubConnection.project_id != proj.id,
                                                            StrataGithubConnection.status == "active")).first()
    if taken is not None:
        raise errors.Conflict("that repository is already connected to another Strata project",
                              next_step="Disconnect it there first, or choose another repository.")
    conn.repository_id, conn.repository = str(rid), gh.check_repo(pick["full_name"])
    conn.installation_id, conn.account_login = str(pick["installation_id"]), pick.get("account")
    conn.directory, conn.production_branch, conn.allow_forks = directory, branch, bool(body.allow_forks)
    conn.status = "active"
    audit(db, ctx, "strata.github.configure", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
          repository=conn.repository, directory=directory, production_branch=branch, allow_forks=conn.allow_forks)
    db.commit()
    return connection_view(s, conn)


@router.delete("/projects/{project_id}/github")
def delete_github(project_id: str, request: Request, db: DB, ctx: CTX):
    """Owners: stop. The App stays installed on GitHub (uninstall it there); preview branches stay
    until they expire or are deleted."""
    from ...authz import OWNER, audit

    proj = _project(db, ctx, project_id, OWNER, "project.update")
    conn = db.scalars(select(StrataGithubConnection).where(StrataGithubConnection.project_id == proj.id)).first()
    if conn is None:
        raise errors.NotFound("this project isn't connected to GitHub")
    db.execute(delete(StrataGithubPull).where(StrataGithubPull.connection_id == conn.id))
    db.delete(conn)
    audit(db, ctx, "strata.github.disconnect", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
          repository=conn.repository)
    db.commit()
    return {"connection": None}


# ---- the webhook ----------------------------------------------------------------------------------------------

def verify_signature(secret: str, body: bytes, header: str | None) -> bool:
    """X-Hub-Signature-256: HMAC-SHA256 of the raw body with the webhook secret, compared in
    constant time (TM-GITHUB-1)."""
    if not secret or not header or not header.startswith("sha256="):
        return False
    want = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(want.encode(), header.strip().encode())


async def _read_capped(request: Request) -> bytes:
    try:
        declared = int(request.headers.get("content-length") or 0)
    except ValueError:
        declared = 0
    if declared > MAX_WEBHOOK_BYTES:
        raise errors.PayloadTooLarge(f"webhook payloads are limited to {MAX_WEBHOOK_BYTES // 1024 ** 2} MB")
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > MAX_WEBHOOK_BYTES:
            raise errors.PayloadTooLarge(f"webhook payloads are limited to {MAX_WEBHOOK_BYTES // 1024 ** 2} MB")
    return bytes(body)


@router.post("/github/webhook")
async def webhook(request: Request, db: DB):
    """GitHub's deliveries. The signature is checked before the body is parsed; a delivery is
    accepted once (X-GitHub-Delivery); work is queued as an operation and the reply is immediate."""
    s = _settings(request)
    if not gh.app_configured(s):
        raise errors.NotFound("not found")
    raw = await _read_capped(request)
    if not verify_signature(s.github_webhook_secret, raw, request.headers.get("x-hub-signature-256")):
        log.warning("GitHub webhook refused: bad or missing signature")
        raise errors.Unauthorized("the signature doesn't match")
    event = (request.headers.get("x-github-event") or "")[:40]
    delivery = request.headers.get("x-github-delivery") or ""
    if not DELIVERY_ID.fullmatch(delivery) or not re.fullmatch(r"[a-z_]{1,40}", event):
        raise errors.InvalidRequest("missing X-GitHub-Delivery or X-GitHub-Event")
    try:
        payload = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        raise errors.InvalidRequest("the body isn't JSON") from None
    if not isinstance(payload, dict):
        raise errors.InvalidRequest("the body isn't a JSON object")
    if event == "ping":
        return {"ok": True}
    inst = str((payload.get("installation") or {}).get("id") or "")
    conns = list(db.scalars(select(StrataGithubConnection).where(StrataGithubConnection.installation_id == inst))) \
        if inst.isdigit() else []
    if not conns:
        if event in ("installation", "installation_repositories", "github_app_authorization"):
            return JSONResponse({"ok": True, "ignored": "no project uses this installation"}, status_code=202)
        # TM-GITHUB-1: only installations a project connected; nothing is recorded for others.
        raise errors.NotFound("unknown installation")
    try:
        db.add(StrataGithubDelivery(delivery_id=delivery, event=event, installation_id=inst,
                                    project_id=_delivery_project(event, payload, conns), outcome="received"))
        db.flush()
    except IntegrityError:
        db.rollback()
        return {"ok": True, "duplicate": True}  # a replay, or GitHub's redelivery: done once already
    outcome = _dispatch(db, request.app.state.platform, event, payload, delivery, conns)
    row = db.get(StrataGithubDelivery, delivery)
    row.outcome = outcome[:200]
    now = clock.now()
    db.execute(delete(StrataGithubDelivery).where(StrataGithubDelivery.received_at < now - DELIVERY_RETENTION))
    db.execute(delete(StrataGithubRun).where(StrataGithubRun.created_at < now - RUN_RETENTION))
    db.commit()
    return JSONResponse({"ok": True, "outcome": outcome}, status_code=202)


def _delivery_project(event: str, payload: dict, conns: list) -> str | None:
    """The project a delivery is listed under: the one project it is about, or none. One GitHub App
    installation can serve several Strata organizations (repositories of one GitHub organization
    connected to different projects), so a delivery about one repository is never shown on
    another repository's project, whoever connected first."""
    if event == "installation":
        about = conns
    elif event == "installation_repositories":
        ids = {str(r.get("id")) for key in ("repositories_added", "repositories_removed")
               for r in payload.get(key) or [] if isinstance(r, dict)}
        about = [c for c in conns if c.repository_id and c.repository_id in ids]
    else:
        rid = str((payload.get("repository") or {}).get("id") or "")
        about = [c for c in conns if rid and c.repository_id == rid]
    projects = {c.project_id for c in about}
    return projects.pop() if len(projects) == 1 else None


def _dispatch(db, platform, event: str, payload: dict, delivery: str, conns: list) -> str:
    repo = payload.get("repository") or {}
    rid = str(repo.get("id") or "")
    if event == "installation":
        action = payload.get("action")
        new = {"deleted": "removed", "suspend": "suspended"}.get(action)
        for c in conns:
            if new:
                c.status = new
            elif action == "unsuspend" and c.status == "suspended":
                c.status = "active" if c.repository_id else "choose_repo"
        gh.forget_installation(conns[0].installation_id)
        return f"installation {action}: {len(conns)} project(s) updated" if new or action == "unsuspend" \
            else f"installation {action}: nothing to do"
    if event == "installation_repositories":
        removed = {str(r.get("id")) for r in payload.get("repositories_removed") or [] if isinstance(r, dict)}
        n = 0
        for c in conns:
            if c.repository_id in removed:
                c.status, n = "removed", n + 1
        gh.forget_installation(conns[0].installation_id)
        return f"repositories changed: {n} project(s) lost their repository"
    targets = [c for c in conns if c.repository_id == rid and rid and c.status == "active"]
    if not targets:
        return "no project is connected to this repository"
    name = repo.get("full_name")
    for c in targets:
        if isinstance(name, str) and gh.REPO.fullmatch(name):
            c.repository = name  # renamed or transferred: the same repository by ID
    if event == "push":
        ref = str(payload.get("ref") or "")
        made = 0
        for c in targets:
            if ref != f"refs/heads/{c.production_branch}" or payload.get("deleted"):
                continue
            _queue(db, platform, c, delivery, kind="push", ref=c.production_branch)
            made += 1
        return f"push: {made} migration run(s) queued" if made else "push to another branch: nothing to do"
    if event == "pull_request":
        kind = PR_ACTIONS.get(str(payload.get("action") or ""))
        number = payload.get("number") or (payload.get("pull_request") or {}).get("number")
        if kind is None or not isinstance(number, int) or number <= 0:
            return f"pull_request {str(payload.get('action'))[:30]}: nothing to do"
        for c in targets:
            _queue(db, platform, c, delivery, kind=kind, pr=number)
        return f"pull request #{number}: {kind} run queued"
    return f"{event}: nothing to do"


def _queue(db, platform, conn: StrataGithubConnection, delivery: str, *, kind: str, ref: str | None = None,
           pr: int | None = None) -> None:
    proj = db.get(Project, conn.project_id)
    if proj is None or proj.deleted_at is not None:
        return
    run = StrataGithubRun(tenant_id=conn.tenant_id, project_id=conn.project_id, connection_id=conn.id,
                          delivery_id=delivery, kind=kind, pr_number=pr, ref=ref, status="queued", details={})
    db.add(run)
    db.flush()
    sync.submit_run(db, platform, run, proj, f"github:{delivery}:{conn.id}")
