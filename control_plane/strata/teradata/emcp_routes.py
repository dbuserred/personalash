"""Teradata Enterprise MCP under the project's Elastic Compute (strata/teradata/emcp.py):

  GET    /strata/v1/projects/{id}/ec/emcp                     the connection (never its token): viewers
  PUT    .../ec/emcp          connect or change it: owners; Strata initializes and lists the tools
                              before it saves (and creates the connection in Enterprise MCP first,
                              with `create_connection`, on 4.0.0)
  DELETE .../ec/emcp          forget it: owners
  POST   .../ec/emcp:check    "Test connection": initialize, list the tools, show the server: editors
  GET    .../ec/emcp/tools    the tools as Strata offers them (?refresh=1 lists them again): editors
  POST   .../ec/emcp/tools/{name}:call  {arguments, write}: editors; a tool that isn't read-only needs
                              write: true, and is audited
  GET    .../ec/emcp/prompts  the server's prompts: editors
  POST   .../ec/emcp/prompts/{name}:get  {arguments}: editors

Every route but the GET calls require_production_scope (the server reaches production data, TM-EC-4).
"""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

from ... import errors
from ...api.deps import CTX, DB
from . import HOSTNAME
from . import emcp as E

router = APIRouter()
BASE = "/projects/{project_id}/ec/emcp"


def _project(db, ctx, project_id: str, level: int, action: str, *, production: bool = True):
    from ...api.projects import _project_for
    from ..dataplane import require_production_scope

    proj = _project_for(db, ctx, project_id, level, action)
    if production:
        require_production_scope(db, ctx, proj, action)
    return proj


class ConnectionIn(BaseModel):
    """A connection to create in Enterprise MCP (4.0.0's Connections API). The password is sent
    to Enterprise MCP once and never kept by Strata."""
    connection_name: str = Field(min_length=1, max_length=100)
    system_hostname: str = Field(min_length=1, max_length=253)
    log_mech: Literal["td2", "ldap"] = "td2"
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=1024)
    allowed_tool_patterns: list[str] = Field(default_factory=list, max_length=50)
    admin_token: str | None = Field(default=None, max_length=E.MAX_TOKEN)   # a JWT with admin access, if needed

    def __repr__(self) -> str:
        return f"ConnectionIn(connection_name={self.connection_name!r}, system_hostname={self.system_hostname!r})"

    __str__ = __repr__

    def payload(self) -> dict:
        import re

        name = self.connection_name.strip()
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _.-]{0,99}", name):
            raise errors.InvalidRequest("connection_name: letters, digits, spaces, _ . and -")
        host = self.system_hostname.strip().rstrip(".").lower()
        if not HOSTNAME.match(host):
            raise errors.InvalidRequest("system_hostname must be the Teradata system's host name (no scheme or port)")
        user = self.username.strip()
        if any(ord(c) < 32 for c in user):
            raise errors.InvalidRequest("username has control characters")
        pats = []
        for p in self.allowed_tool_patterns:
            p = str(p).strip()
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.*-]{0,63}", p):
                raise errors.InvalidRequest("allowed_tool_patterns are tool group names or patterns (like "
                                            "teradata-base)")
            pats.append(p)
        return {"connection_name": name, "system_hostname": host, "log_mech": self.log_mech, "username": user,
                "password": self.password, "allowed_tool_patterns": pats}


class EmcpIn(BaseModel):
    base_url: str = Field(min_length=1, max_length=300)
    version: Literal["4.0.0", "3.0.0", "detect"] = "4.0.0"
    token: str | None = Field(default=None, max_length=E.MAX_TOKEN)   # omitted on a change: the stored one is kept
    namespace: str | None = Field(default=None, max_length=64)
    connection_id: str | None = Field(default=None, max_length=128)
    create_connection: ConnectionIn | None = None
    read_only_tools: list[str] = Field(default_factory=list, max_length=E.MAX_ALLOW)
    app_users: bool = False

    def __repr__(self) -> str:  # never the token or a password, whatever prints this
        return f"EmcpIn(base_url={self.base_url!r}, version={self.version!r})"

    __str__ = __repr__


class CallIn(BaseModel):
    arguments: dict = Field(default_factory=dict)
    write: bool = False


class PromptIn(BaseModel):
    arguments: dict[str, str] = Field(default_factory=dict)


def _state(db, proj) -> dict:
    from ...models import StrataTeradataEmcp

    return {"emcp": E.view(db.get(StrataTeradataEmcp, proj.id)), "available": E.available(db, proj.id),
            "versions": list(E.VERSIONS)}


def _detect(base_url: str, token: str, allow_private: bool) -> str:
    """The version, from the server's own serverInfo.version on the standard /mcp endpoint (the
    same path on both versions). Teradata doesn't document a version endpoint, so a server that
    doesn't say 3.x or 4.x is not guessed at."""
    cfg = E.Config(base_url=base_url, version="3.0.0").validated()
    c = E.Client(cfg, token, allow_private=allow_private)
    try:
        c.initialize()
    finally:
        c.close()
    v = (c.server.get("version") or "").strip()
    if v.startswith("4."):
        return "4.0.0"
    if v.startswith("3."):
        return "3.0.0"
    raise errors.InvalidRequest("Strata couldn't tell this server's version" + (f" (it says {v[:20]})" if v else ""),
                                next_step="Choose 4.0.0 (Teradata AI Studio 1.4) or 3.0.0 (Enterprise MCP Software, "
                                          "Enterprise MCP on TMS).")


@router.get(BASE)
def get_emcp(project_id: str, db: DB, ctx: CTX):
    from ...authz import VIEWER

    proj = _project(db, ctx, project_id, VIEWER, "project.read", production=False)
    return _state(db, proj)


@router.put(BASE)
def put_emcp(project_id: str, body: EmcpIn, request: Request, db: DB, ctx: CTX):
    """Connect (or change) the project's Enterprise MCP server: it must initialize and list its
    tools before anything is saved."""
    from ...authz import OWNER, audit
    from ...keys import require_key
    from ...models import StrataTeradataEmcp

    proj = _project(db, ctx, project_id, OWNER, "project.update")
    require_key(db, proj.tenant_id)
    platform = request.app.state.platform
    allow = platform.settings.allow_private_webhooks
    ep = E.parse_base_url(body.base_url)
    old = db.get(StrataTeradataEmcp, proj.id)
    token = E.check_token(body.token) if body.token else None
    if token is None:
        # The stored token is kept only for the same server: it is never sent somewhere new.
        if old is None or E.parse_base_url(old.base_url).origin != ep.origin:
            raise errors.InvalidRequest("token is required" + (" (the server's address changed)" if old else ""))
        _, stored = E.load(db, platform, proj.id)
    else:
        stored = token
    db.commit()  # nothing held open while Enterprise MCP answers
    version = body.version
    created = None
    try:
        if version == "detect":
            version = _detect(ep.base_url, stored, allow)
        cfg = E.Config(base_url=ep.base_url, version=version, namespace=body.namespace,
                       connection_id=body.connection_id, read_only_tools=tuple(body.read_only_tools),
                       app_users=body.app_users,
                       connection_name=(old.params or {}).get("connection_name") if old is not None
                       and old.connection_id == (body.connection_id or None) else None).validated()
        if body.create_connection is not None:
            if cfg.version != "4.0.0":
                raise errors.InvalidRequest("creating a connection needs Enterprise MCP 4.0.0 (its Connections API)")
            if cfg.connection_id or cfg.namespace:
                raise errors.InvalidRequest("create a connection, or give an existing connection_id, not both")
            spec = body.create_connection
            payload = spec.payload()
            admin = E.check_token(spec.admin_token) if spec.admin_token else stored
            c = E.Client(cfg, admin, allow_private=allow)
            created = c.create_connection(payload)
            try:
                c.test_connection(created)
            except errors.ControlPlaneError as exc:
                raise type(exc)(f"{exc.message} The connection {created} was created in Enterprise MCP: fix it "
                                "there, or delete it, then connect again with its connection ID.",
                                next_step=exc.next_step, retry_after=exc.retry_after,
                                connection_id=created) from None
            cfg = E.Config(base_url=cfg.base_url, version=cfg.version, connection_id=created,
                           read_only_tools=cfg.read_only_tools, app_users=cfg.app_users,
                           connection_name=payload["connection_name"]).validated()
        cat = E.fetch(cfg, stored, allow_private=allow)
    except errors.ControlPlaneError as exc:
        audit(db, ctx, "ec.emcp.attach", tenant_id=proj.tenant_id, project_id=proj.id, result="error",
              host=ep.host, version=version, reason=exc.message[:300],
              **({"created_connection_id": created} if created else {}))
        db.commit()
        raise
    row = E.save(db, platform, proj, cfg, token, ctx.principal_id)
    E.record(row, None, cat.summary())
    audit(db, ctx, "ec.emcp.attach", tenant_id=proj.tenant_id, project_id=proj.id, result="ok", host=ep.host,
          version=cfg.version, namespace=cfg.namespace, connection_id=cfg.connection_id,
          created_connection=bool(created), token_changed=bool(token), tools=len(cat.tools),
          read_only_tools=list(cfg.read_only_tools), app_users=cfg.app_users)
    db.commit()
    E.remember(proj.id, row, cat)
    return {**_state(db, proj), "summary": cat.summary()}


@router.delete(BASE)
def delete_emcp(project_id: str, db: DB, ctx: CTX):
    from ...authz import OWNER, audit

    proj = _project(db, ctx, project_id, OWNER, "project.update")
    if not E.remove(db, proj.id):
        raise errors.NotFound("no Enterprise MCP server is connected to this project")
    audit(db, ctx, "ec.emcp.detach", tenant_id=proj.tenant_id, project_id=proj.id, result="ok")
    db.commit()
    return _state(db, proj)


@router.post(BASE + ":check")
def check_emcp(project_id: str, request: Request, db: DB, ctx: CTX):
    """Test connection: initialize, ping and list the tools now (no cache)."""
    from ...authz import EDITOR
    from ...models import StrataTeradataEmcp

    proj = _project(db, ctx, project_id, EDITOR, "project.read")
    platform = request.app.state.platform
    row, _ = E.load(db, platform, proj.id)
    if row is None:
        raise errors.NotFound("no Enterprise MCP server is connected to this project",
                              next_step="An owner connects one on the Engines page.")
    err, summary = None, None
    try:
        cat = E.catalog(platform, db, proj.id, refresh=True)
        summary = cat.summary()
    except errors.ControlPlaneError as exc:
        err = exc.message
    row = db.get(StrataTeradataEmcp, proj.id)
    if row is not None:
        E.record(row, err, summary)
        db.commit()
    return {**_state(db, proj), "ok": err is None, "error": err, "summary": summary}


def _tool_view(t: E.Tool) -> dict:
    return {"name": t.name, "remote": t.remote, "title": t.title, "description": t.description,
            "read_only": t.read_only, "why": t.why, "input_schema": t.schema}


@router.get(BASE + "/tools")
def list_tools(project_id: str, request: Request, db: DB, ctx: CTX, refresh: bool = False):
    from ...authz import EDITOR

    proj = _project(db, ctx, project_id, EDITOR, "project.read")
    cat = E.catalog(request.app.state.platform, db, proj.id, refresh=refresh)
    if cat is None:
        raise errors.NotFound("no Enterprise MCP server is connected to this project",
                              next_step="An owner connects one on the Engines page.")
    return {"items": [_tool_view(t) for t in cat.tools], **cat.summary()}


@router.post(BASE + "/tools/{name}:call")
def call_tool(project_id: str, name: str, body: CallIn, request: Request, db: DB, ctx: CTX):
    """One tool, as the person (the dashboard, the terminal's `tdmcp call`). A tool that isn't
    read-only runs only with write: true, and is audited before and after."""
    from ...authz import EDITOR, audit

    proj = _project(db, ctx, project_id, EDITOR, "project.read")
    from ...iam.enforce import check as iam_check

    # As for tdmcp_* at the MCP server and in the assistant (strata:InvokeEnterpriseMcpTool): TM-OAUTHAI-2.
    iam_check(db, ctx, "ec.emcp.tool", tenant_id=proj.tenant_id, project_id=proj.id)
    name = name if name.startswith(E.PREFIX) else E.PREFIX + name
    args_sha = E.args_digest(body.arguments)
    if body.write:
        audit(db, ctx, "ec.emcp.call", tenant_id=proj.tenant_id, project_id=proj.id, result="submitted",
              tool=name[:80], args_sha256=args_sha)
        db.commit()
    try:
        # A tool that isn't read-only also needs strata:InvokeEnterpriseMcpWriteTool (TM-IAM-12).
        out = E.call(request, db, proj, name, body.arguments, write=body.write, role="dashboard",
                     iam=(ctx, EDITOR, "ec.emcp.write_tool"))
    except errors.ControlPlaneError as exc:
        if body.write:
            audit(db, ctx, "ec.emcp.call", tenant_id=proj.tenant_id, project_id=proj.id, result="error",
                  tool=name[:80], args_sha256=args_sha, reason=exc.message[:300])
            db.commit()
        raise
    if body.write:
        audit(db, ctx, "ec.emcp.call", tenant_id=proj.tenant_id, project_id=proj.id, result="ok", tool=name[:80],
              args_sha256=args_sha, is_error=out.get("isError"))
        db.commit()
    return out


@router.get(BASE + "/prompts")
def list_prompts(project_id: str, request: Request, db: DB, ctx: CTX):
    from ...authz import EDITOR

    proj = _project(db, ctx, project_id, EDITOR, "project.read")
    return {"items": E.prompts(request, db, proj)}


@router.post(BASE + "/prompts/{name}:get")
def get_prompt(project_id: str, name: str, body: PromptIn, request: Request, db: DB, ctx: CTX):
    from ...authz import EDITOR

    proj = _project(db, ctx, project_id, EDITOR, "project.read")
    return E.get_prompt(request, db, proj, name, body.arguments)
