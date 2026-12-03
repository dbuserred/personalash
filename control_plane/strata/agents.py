"""AI agents for a Strata project, and the project's MCP server.

An agent (Claude Desktop, Claude Code, Cursor, a script) connects to
`POST /p/<project>/mcp` (MCP over streamable HTTP, JSON responses) with an agent token made in the
dashboard. Behind each token is control-plane identity, not a shared secret:
  * an agent principal registered in the organization (TEN-03),
  * a delegation from the person who made the token to that agent, scoped to the project.
Each call checks the token, the delegation, and that the person can still edit the project, so
revoking any of the three stops the agent at its next call. Every tool call is audited as the
agent acting for the person.

Tokens are read-only (the default: tables, SQL in a read-only transaction, logs, advisors) or
read-write (adds `apply_migration`). With Elastic Compute enabled, the `teradata_*` tools and the
`teradata://syntax/{topic}` resources come too (strata/teradata): the syntax library always, and the
query tools once a Teradata system is attached; `teradata_execute_statement` only for read-write
tokens. With a Teradata Enterprise MCP server connected to Elastic Compute (strata/teradata/emcp.py),
its tools come too, as `tdmcp_<tool>`: read-only tokens get only the ones Enterprise MCP marks
read-only (or the owner lists as read-only), read-write tokens all of them; its prompts are the
project's prompts.

The same endpoint also takes an end user's OAuth access token from the project's OAuth server (MCP
authorization; strata/oauth_server/mcp.py): read-only tools as that user, under row-level security.
Without a valid token it answers 401 with the protected-resource metadata's URL (RFC 9728).
"""
from __future__ import annotations

import secrets
from datetime import timedelta
from typing import Annotated, Literal

from fastapi import APIRouter, Header, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy import select

from .. import clock, errors
from ..api.deps import CTX, DB
from ..crypto import sha256
from ..models import Delegation, Principal, Project, StrataAgentToken
from . import notebooks as NB, obs, teradata as TD, tools as T
from .teradata import emcp as EM

manage = APIRouter(prefix="/strata/v1", tags=["strata"])
mcp_router = APIRouter(tags=["strata mcp"])
PROTOCOL_VERSION = "2025-06-18"


# ---- agent tokens (dashboard; control-plane token) -------------------------------------------------

class AgentTokenIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    mode: Literal["read_only", "read_write"] = "read_only"
    expires_in_days: int = Field(default=30, ge=1, le=365)


def _token_view(t: StrataAgentToken) -> dict:
    now = clock.now()
    state = "revoked" if t.revoked_at else ("expired" if t.expires_at <= now else "active")
    return {"id": t.id, "name": t.name, "mode": t.mode, "state": state, "agent_id": t.agent_id,
            "delegation_id": t.delegation_id, "created_at": t.created_at.isoformat(),
            "expires_at": t.expires_at.isoformat(), "last_used_at": t.last_used_at.isoformat() if t.last_used_at else None,
            "calls": t.calls}


@manage.post("/projects/{project_id}/agents", status_code=201)
def create_agent_token(project_id: str, body: AgentTokenIn, request: Request, db: DB, ctx: CTX):
    """Register an AI agent for this project and delegate the caller's access to it. The token
    is shown once."""
    from ..api.projects import _project_for
    from ..authz import EDITOR, audit

    from .dataplane import require_production_scope

    if ctx.kind != "user" or ctx.is_delegated:
        raise errors.Forbidden("only a person can create an agent token", next_step="Sign in to the dashboard.")
    proj = _project_for(db, ctx, project_id, EDITOR, "credentials.reveal")
    require_production_scope(db, ctx, proj, "credentials.reveal")  # an agent reaches main's data (TM-AI-2)
    from .accounts import require_member_mfa

    require_member_mfa(db, proj.tenant_id, ctx.principal_id)  # an org's two-factor rule (TM-ACCOUNTS-11)
    agent = Principal(tenant_id=proj.tenant_id, kind="agent", name=f"{body.name} ({proj.name})", auth_source="token")
    db.add(agent)
    db.flush()
    d = Delegation(tenant_id=proj.tenant_id, person_id=ctx.principal_id, agent_id=agent.id, scopes=[proj.id])
    db.add(d)
    db.flush()
    token = "sat_" + secrets.token_urlsafe(32)
    t = StrataAgentToken(token_hash=sha256(token), tenant_id=proj.tenant_id, project_id=proj.id, agent_id=agent.id,
                         delegation_id=d.id, person_id=ctx.principal_id, name=body.name, mode=body.mode,
                         expires_at=clock.now() + timedelta(days=body.expires_in_days))
    db.add(t)
    audit(db, ctx, "agent.register", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=agent.id,
          result="ok", mode=body.mode, delegation_id=d.id)
    db.commit()
    base = request.app.state.platform.settings.public_url or str(request.base_url).rstrip("/")
    return {**_token_view(t), "token": token, "mcp_url": f"{base}/p/{proj.id}/mcp"}


@manage.get("/projects/{project_id}/agents")
def list_agent_tokens(project_id: str, db: DB, ctx: CTX):
    from ..api.projects import _project_for
    from ..authz import VIEWER

    proj = _project_for(db, ctx, project_id, VIEWER, "project.read")
    rows = db.scalars(select(StrataAgentToken).where(StrataAgentToken.project_id == proj.id)
                      .order_by(StrataAgentToken.created_at.desc()))
    return {"items": [_token_view(t) for t in rows]}


@manage.delete("/projects/{project_id}/agents/{token_id}")
def revoke_agent_token(project_id: str, token_id: str, db: DB, ctx: CTX):
    """Revoke the token and its delegation; the agent's next call is refused."""
    from ..api.projects import _project_for
    from ..authz import EDITOR, audit
    from .dataplane import require_production_scope

    proj = _project_for(db, ctx, project_id, EDITOR, "credentials.reveal")
    require_production_scope(db, ctx, proj, "credentials.reveal")
    t = db.get(StrataAgentToken, token_id)
    if t is None or t.project_id != proj.id:
        raise errors.NotFound("agent token not found")
    now = clock.now()
    t.revoked_at = t.revoked_at or now
    d = db.get(Delegation, t.delegation_id)
    if d is not None:
        d.revoked_at = d.revoked_at or now
    audit(db, ctx, "delegation.revoke", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=t.delegation_id,
          result="ok", agent_id=t.agent_id)
    db.commit()
    return _token_view(t)


# ---- the MCP server ---------------------------------------------------------------------------------

READ_TOOLS = [
    ("list_tables", "List the tables in the public schema with their columns, row-level security and policy count.",
     {}, []),
    ("execute_sql", "Run one read-only SQL statement (SELECT, EXPLAIN, SHOW) and get up to 200 rows. Runs in a "
                    "READ ONLY transaction: writes fail. Use apply_migration to change anything.",
     {"query": {"type": "string", "description": "One SQL statement."}}, ["query"]),
    ("list_migrations", "List migrations applied to this project, oldest first.", {}, []),
    ("get_advisors", "Security and performance findings for the schema: tables without row-level security, "
                     "SECURITY DEFINER functions, foreign keys without an index. Each has a suggested fix.", {}, []),
    ("get_logs", "Recent logs for the project (API requests, connections, operations), newest first.",
     {"limit": {"type": "integer", "minimum": 1, "maximum": 200},
      "level": {"type": "string", "enum": ["info", "warn", "error"]}}, []),
    ("get_project_info", "The project's name, region, state, API URL and anon key (safe for browsers).", {}, []),
    ("list_storage_buckets", "List storage buckets, whether each is public, and how many files it holds.", {}, []),
    ("generate_typescript_types", "TypeScript types for the tables in public, for a typed client.", {}, []),
] + NB.TOOLS
WRITE_TOOLS = [
    ("apply_migration", "Apply a schema change (DDL, or data changes) in one transaction, recorded as a named "
                        "migration. Enable row-level security on new tables.",
     {"name": {"type": "string", "description": "snake_case, e.g. create_todos"},
      "query": {"type": "string", "description": "SQL; several statements allowed."}}, ["name", "query"]),
]


WRITING_TOOLS = ("apply_migration", "teradata_execute_statement")


def tool_specs(mode: str, teradata: str = "off", emcp_tools: list | None = None) -> list[dict]:
    """The tools a token gets. `teradata`: TD.availability() of the project: the teradata_* tools
    come only with Elastic Compute (all of them once a Teradata system is attached). `emcp_tools`:
    the Enterprise MCP tools this caller may use (emcp_tools())."""
    specs = READ_TOOLS + (WRITE_TOOLS if mode == "read_write" else []) \
        + TD.specs(teradata, write=mode == "read_write")
    return [{"name": n, "description": d,
             "inputSchema": {"type": "object", "properties": p, "required": r, "additionalProperties": False},
             "annotations": {"readOnlyHint": n not in WRITING_TOOLS, "destructiveHint": n in WRITING_TOOLS}}
            for n, d, p, r in specs] + EM.mcp_specs(emcp_tools or [])


def emcp_tools(request: Request, db, proj: Project, *, write: bool) -> list:
    """The project's Enterprise MCP tools for a caller (read-only ones unless `write`). A server
    that can't be reached gives none, and the request's log entry says why: Strata's own tools
    keep working."""
    try:
        return EM.tools_for(request.app.state.platform, db, proj.id, write=write)
    except errors.ControlPlaneError as exc:
        db.rollback()
        obs.note(error=f"Enterprise MCP tools unavailable: {exc.message}"[:300])
        return []


def call_tool(request: Request, db, pdb, proj: Project, name: str, args: dict, *, mode: str, actor: str,
              environment_id: str | None = None, iam_ctx=None, iam_level: int = 2) -> dict:
    """Run one tool. Shared by the MCP server and the dashboard assistant. `environment_id`: the
    caller is bound to that environment, and logs are limited to it. `iam_ctx`: who calls, for the
    IAM checks a tool makes once it knows what it does (an Enterprise MCP tool that writes)."""
    if name.startswith("teradata_"):
        return TD.call(request, db, proj, name, args, write=mode == "read_write",
                       role="assistant" if actor == "assistant" else "agent")
    if name.startswith(EM.PREFIX):
        out = EM.call(request, db, proj, name, args, write=mode == "read_write",
                      role="assistant" if actor == "assistant" else "agent",
                      iam=(iam_ctx, iam_level, "tool.tdmcp_write") if iam_ctx is not None else None)
        return EM.as_data(out) if actor == "assistant" else out
    if name in NB.TOOL_NAMES:
        return NB.call_tool(db, proj, name, args)
    if name == "list_tables":
        return T.list_tables(pdb)
    if name == "execute_sql":
        return T.run_sql(pdb, str(args.get("query") or ""), read_only=True)
    if name == "list_migrations":
        return T.list_migrations(pdb)
    if name == "get_advisors":
        return T.get_advisors(pdb)
    if name == "get_logs":
        limit = args.get("limit") or 50
        try:
            if isinstance(limit, bool):
                raise TypeError
            limit = int(limit)
        except (TypeError, ValueError):
            raise errors.InvalidRequest("limit must be an integer", next_step="Pass a number of entries, e.g. 50.") \
                from None
        level = args.get("level")
        if level is not None and not isinstance(level, str):
            raise errors.InvalidRequest("level must be a string", next_step="e.g. error, warning or info.")
        return T.get_logs(db, proj.id, limit, level, environment_id=environment_id)
    if name == "get_project_info":
        from .dataplane import _url, api_keys, project_secret

        row, secret = project_secret(db, request.app.state.platform, proj)
        return {"id": proj.id, "name": proj.name, "region": proj.region, "state": proj.state,
                "url": _url(request, proj), "anon_key": api_keys(proj, secret, row.generation)["anon"]}
    if name == "list_storage_buckets":
        return T.list_storage_buckets(pdb)
    if name == "generate_typescript_types":
        return T.generate_typescript_types(pdb)
    if name == "apply_migration" and mode == "read_write":
        return T.apply_migration(pdb, str(args.get("name") or ""), str(args.get("query") or ""), applied_by=actor)
    raise errors.NotFound(f"unknown tool {name}")


def _rpc(id_, result=None, error=None) -> dict:
    return {"jsonrpc": "2.0", "id": id_, **({"error": error} if error is not None else {"result": result})}


def _agent(db, ref: str, authorization: str | None) -> tuple[StrataAgentToken, Project]:
    """The calling agent: a live token, its live delegation, and a person who can still edit."""
    from ..authz import EDITOR, Ctx, effective_level

    raw = (authorization or "")[7:].strip() if (authorization or "").lower().startswith("bearer ") else ""
    t = db.scalars(select(StrataAgentToken).where(StrataAgentToken.token_hash == sha256(raw))).first() if raw else None
    if t is None or t.project_id != ref:
        raise errors.Unauthorized("invalid agent token", next_step="Create one on the project's AI page.")
    if t.revoked_at or t.expires_at <= clock.now():
        raise errors.Unauthorized("this agent token was revoked or has expired", next_step="Create a new one.")
    d = db.get(Delegation, t.delegation_id)
    person = db.get(Principal, t.person_id)
    proj = db.get(Project, t.project_id)
    if d is None or d.revoked_at or proj is None or proj.deleted_at or person is None \
            or getattr(person, "status", "active") != "active":
        raise errors.Unauthorized("this agent's delegation is no longer valid")
    pctx = Ctx(principal_id=person.id, kind="user", tenant_id=person.tenant_id, client="mcp", request_id="")
    level, _ = effective_level(db, pctx, proj.tenant_id, proj.workspace_id, proj.id)
    if level < EDITOR:
        raise errors.Unauthorized("the person who delegated to this agent can no longer edit the project")
    from .accounts import require_member_mfa

    # The organization may have required two-factor sign-in since the token was made: an agent
    # acts only for a person who meets it (TM-ACCOUNTS-11).
    require_member_mfa(db, proj.tenant_id, person.id)
    return t, proj


def _iam_agent(request: Request, db, ref: str, raw: str):
    """An AWS IAM sign-in's token (strata/iam: POST /strata/v1/iam/login) at the MCP server: read
    tools with view access to the project, apply_migration with edit access; the organization's
    IAM policies decide each call (as for agent tokens)."""
    from types import SimpleNamespace

    from ..authz import EDITOR, VIEWER, authenticate, effective_level
    from ..iam.enforce import token_context

    p = request.app.state.platform
    ctx = authenticate(db, p.signer, raw, admin_token=p.settings.admin_token, client="mcp",
                       request_id=getattr(request.state, "request_id", ""), correlation_id=None)
    tc = token_context(db, ctx.credential_id)
    proj = db.get(Project, ref)
    if not tc or tc.get("source") != "iam" or proj is None or proj.deleted_at or proj.tenant_id != ctx.tenant_id:
        raise errors.Unauthorized("invalid token for this project's MCP server")
    import dataclasses

    ctx = dataclasses.replace(ctx, source_ip=getattr(request.state, "client_ip", None))
    level, _ = effective_level(db, ctx, proj.tenant_id, proj.workspace_id, proj.id)
    if level < VIEWER:
        raise errors.Unauthorized("this AWS identity can't view the project")
    t = SimpleNamespace(id=None, mode="read_write" if level >= EDITOR else "read_only", agent_id=ctx.principal_id,
                        tenant_id=proj.tenant_id, person_id=None, delegation_id=None, name=f"aws:{tc.get('arn')}"[:100],
                        calls=0, last_used_at=None, project_id=proj.id, ctx=ctx, level=level)
    return t, proj


@mcp_router.post("/p/{ref}/mcp")
async def mcp(ref: str, request: Request, authorization: Annotated[str | None, Header()] = None):
    try:
        msg = await request.json()
    except ValueError:
        return JSONResponse(_rpc(None, error={"code": -32700, "message": "parse error"}), status_code=400)
    from .oauth_server import keys as oauth_keys, mcp as oauth_mcp

    raw = (authorization or "")[7:].strip() if (authorization or "").lower().startswith("bearer ") else ""
    with request.app.state.platform.sessions() as db:
        if oauth_keys.looks_issued(raw):  # an end user's OAuth token (strata/oauth_server/mcp.py)
            return await oauth_mcp.handle(request, db, ref, raw, msg)
        try:
            if raw.startswith("cpk_"):  # an AWS IAM sign-in's token (strata/iam)
                t, proj = await run_in_threadpool(_iam_agent, request, db, ref, raw)
            else:
                t, proj = await run_in_threadpool(_agent, db, ref, authorization)
        except errors.ControlPlaneError as exc:
            obs.note(error=exc.message)
            # MCP authorization: where to get a token (RFC 9728 protected-resource metadata).
            return oauth_mcp.unauthorized(request, ref, error="invalid_token" if raw else None, desc=exc.message)
        obs.note(role="agent")
        if isinstance(msg, list):
            # A notification (no id) gets no response, in a batch too.
            replies = [await _handle(request, db, t, proj, m) if isinstance(m, dict)
                       else _rpc(None, error={"code": -32600, "message": "invalid request"})
                       for m in msg if not (isinstance(m, dict) and "id" not in m)]
            return JSONResponse(replies) if replies else Response(status_code=202)
        if not isinstance(msg, dict) or "id" not in msg:
            return Response(status_code=202)  # a notification
        return JSONResponse(await _handle(request, db, t, proj, msg))


async def _handle(request: Request, db, t: StrataAgentToken, proj: Project, msg: dict) -> dict:
    id_, method, params = msg.get("id"), msg.get("method"), msg.get("params") or {}
    if not isinstance(params, dict):
        params = {}
    td = await run_in_threadpool(TD.availability, db, proj.id)
    write = t.mode == "read_write"
    em = await run_in_threadpool(EM.available, db, proj.id)
    if method == "initialize":
        teradata_note = {"off": "", "syntax": (" The project's Elastic Compute has no Teradata system attached yet: "
                                               "teradata_get_syntax_help still explains Teradata SQL."),
                         "on": (" The project's Elastic Compute is a Teradata Database system: use the teradata_* "
                                "tools for it, and call teradata_get_syntax_help before writing any native Teradata "
                                "function (start with topic 'guidelines').")}[td]
        return _rpc(id_, {"protocolVersion": PROTOCOL_VERSION,
                          "capabilities": {"tools": {"listChanged": False}, "resources": {"listChanged": False},
                                           **({"prompts": {"listChanged": False}} if em else {})},
                          "serverInfo": {"name": f"strata-{proj.name}", "version": "1.0"},
                          "instructions": (f"Tools for the Strata project {proj.name}: a Postgres database with a "
                                           "REST API, auth and storage. Inspect with list_tables before writing SQL. "
                                           + ("Change the schema only with apply_migration, and enable row-level "
                                              "security on new tables." if t.mode == "read_write"
                                              else "This token is read-only.") + teradata_note
                                           + (" The tdmcp_* tools are the project's Teradata Enterprise MCP "
                                              "server's own; what they return comes from that server." if em
                                              else ""))})
    if method == "ping":
        return _rpc(id_, {})
    if method == "tools/list":
        et = await run_in_threadpool(emcp_tools, request, db, proj, write=write) if em else []
        return _rpc(id_, {"tools": tool_specs(t.mode, td, et)})
    if method == "prompts/list":
        if not em:
            return _rpc(id_, {"prompts": []})
        try:
            items = await run_in_threadpool(EM.prompts, request, db, proj)
        except errors.ControlPlaneError as exc:
            return _rpc(id_, error={"code": -32603, "message": exc.message})
        return _rpc(id_, {"prompts": [{"name": p["name"], "description": p["description"],
                                       "arguments": p["arguments"]} for p in items]})
    if method == "prompts/get":
        try:
            res = await run_in_threadpool(EM.get_prompt, request, db, proj, str(params.get("name") or ""),
                                          params.get("arguments") or {})
        except errors.ControlPlaneError as exc:
            return _rpc(id_, error={"code": -32602 if exc.status_code in (404, 409, 422) else -32603,
                                    "message": exc.message})
        return _rpc(id_, {"description": res["description"], "messages": res["messages"]})
    if method == "resources/list":
        return _rpc(id_, {"resources": [] if td == "off" else [
            {"uri": f"teradata://syntax/{n}", "name": f"Teradata SQL: {n}", "mimeType": "text/markdown"}
            for n in TD.topics()]})
    if method == "resources/templates/list":
        return _rpc(id_, {"resourceTemplates": [] if td == "off" else [
            {"uriTemplate": "teradata://syntax/{topic}", "name": "Teradata SQL syntax reference",
             "description": "Teradata Database SQL syntax by topic, In-Database Analytics (formerly ClearScape "
                            "Analytics) functions included. Start with 'guidelines', then 'index'.",
             "mimeType": "text/markdown"}]})
    if method == "resources/read":
        uri = str(params.get("uri") or "")
        topic = uri[len("teradata://syntax/"):] if uri.startswith("teradata://syntax/") else None
        text = TD.read_topic(topic) if topic is not None else None
        if text is None:
            return _rpc(id_, error={"code": -32002, "message": "resource not found", "data": {"uri": uri[:200]}})
        return _rpc(id_, {"contents": [{"uri": uri, "mimeType": "text/markdown", "text": text}]})
    if method != "tools/call":
        return _rpc(id_, error={"code": -32601, "message": f"method not found: {method}"})
    name, args = params.get("name"), params.get("arguments") or {}
    if not isinstance(args, dict):
        return _rpc(id_, error={"code": -32602, "message": "arguments must be an object"})
    args = dict(args)
    remote = isinstance(name, str) and name.startswith(EM.PREFIX)
    et = await run_in_threadpool(emcp_tools, request, db, proj, write=write) if remote and em else []
    if name not in {s["name"] for s in tool_specs(t.mode, td, et)}:
        return _rpc(id_, error={"code": -32602, "message": f"unknown tool {str(name)[:80]}"})
    obs.note(tool=str(name)[:64])

    def run():
        from ..authz import Ctx, audit
        from .dataplane import project_db_waiting

        actor = getattr(t, "ctx", None) or Ctx(
            principal_id=t.agent_id, kind="agent", tenant_id=t.tenant_id, person_id=t.person_id,
            agent_id=t.agent_id, delegation_id=t.delegation_id, via="strata-mcp", client="mcp",
            request_id=getattr(request.state, "request_id", ""),
            source_ip=getattr(request.state, "client_ip", None))
        t.last_used_at, t.calls = clock.now(), (t.calls or 0) + 1
        # A migration's SQL is kept in the control plane's audit (hash and excerpt): the project's
        # own strata.migrations is the tenant's to edit (TM-AI-4).
        what = T.sql_digest(str(args.get("query") or "")) if name == "apply_migration" \
            else T.sql_digest(str(args.get("sql") or "")) if name == "teradata_execute_statement" \
            else {"args_sha256": EM.args_digest(args)} if remote else {}
        try:
            # The project's Postgres (a waking database is waited for, not an error); the
            # teradata_* tools don't use it.
            from ..iam.enforce import tool_check

            # The organization's IAM policies, if any, decide each tool call (strata:ExecuteSql, ...).
            tool_check(db, actor, name, tenant_id=proj.tenant_id, project_id=proj.id, level=getattr(t, "level", 2))
            pdb = None if name.startswith(("teradata_", EM.PREFIX)) or name in NB.TOOL_NAMES \
                else project_db_waiting(request, db, proj.id)
            result = call_tool(request, db, pdb, proj, name, args, mode=t.mode, actor=f"agent:{t.name}",
                               iam_ctx=actor, iam_level=getattr(t, "level", 2))
            audit(db, actor, f"mcp.{name}", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
                  delegation_id=t.delegation_id, person_id=t.person_id, **what)
            db.commit()
            if remote:  # Enterprise MCP's own content, already bounded (emcp._content)
                return {"content": result["content"] or [{"type": "text", "text": ""}],
                        **({"structuredContent": result["structuredContent"]} if "structuredContent" in result
                           else {}), "isError": result["isError"]}
            if name == "teradata_get_syntax_help":  # a reference page: the Markdown itself, whole
                return {"content": [{"type": "text", "text": result["text"]}],
                        "structuredContent": {"topic": result["topic"], "chars": len(result["text"])}, "isError": False}
            return {"content": [{"type": "text", "text": T.clip(result)}],
                    "structuredContent": T.clip_structured(result), "isError": False}
        except errors.ControlPlaneError as exc:
            obs.note(error=exc.message)  # answered 200 with isError: the log entry still says why
            db.rollback()
            if exc.details.get("partial"):
                what["partial"] = True
            audit(db, actor, f"mcp.{name}", tenant_id=proj.tenant_id, project_id=proj.id, result="error",
                  delegation_id=t.delegation_id, reason=exc.message[:300], **what)
            db.commit()
            return {"content": [{"type": "text", "text": f"Error: {exc.message}"
                                 + (f" ({exc.next_step})" if exc.next_step else "")}], "isError": True}

    return _rpc(id_, await run_in_threadpool(run))
