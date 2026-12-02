"""Management MCP server (API-05).

Streamable-HTTP JSON-RPC endpoint at /mcp. Follows the MCP authorization model: it accepts only
tokens issued for it (audience `cp-mcp`), never passes a client's token through, and calls the
published management API with a credential of its own that names both the person and the agent
(TEN-03). It advertises only the tools the caller may use, and enforces grants and approvals
itself through the API: clients treat tool hints as advice.
"""
from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass, field
from urllib.parse import quote

import httpx
from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, Response
from sqlalchemy import select

from . import errors
from .authz import AUD_MANAGEMENT, AUD_MCP, VIEWER, EDITOR, OWNER, _ctx_from_claims, effective_level
from .models import Project, RoleBinding, Workspace

PROTOCOL_VERSION = "2025-06-18"
router = APIRouter()


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    method: str
    path: str
    level: int
    input: dict
    read_only: bool = False
    destructive: bool = False
    idempotent: bool = True
    side_effects: str = "none"
    approval: str = "per project policy (require_approval)"
    meter: str | None = None
    profiles: frozenset[str] = frozenset({"regional-saas-shared", "regional-saas-dedicated"})
    body_from: tuple[str, ...] = ()
    query_from: tuple[str, ...] = ()
    extra: dict = field(default_factory=dict)


def _obj(props: dict, required: list[str]) -> dict:
    props = {**props, "idempotency_key": {"type": "string", "description": "Reuse to retry safely from any client"}}
    return {"type": "object", "properties": props, "required": required, "additionalProperties": False}


S = {"type": "string"}
TOOLS = [
    Tool("list_projects", "List projects you can see, oldest first, up to `limit` (default 100, at most 500) at a time. "
         "Pass the returned next_cursor as `cursor` for the next page; it is null on the last.", "GET", "/v1/projects",
         VIEWER, _obj({"limit": {"type": "integer", "minimum": 1, "maximum": 500}, "cursor": S}, []), read_only=True,
         query_from=("limit", "cursor")),
    Tool("get_project", "Describe a project, including suspension state.", "GET", "/v1/projects/{project_id}",
         VIEWER, _obj({"project_id": S}, ["project_id"]), read_only=True),
    Tool("create_project", "Create a project with a query-ready Postgres database. dry_run=true shows the "
         "estimate and admission outcome without creating anything.", "POST", "/v1/projects", EDITOR,
         _obj({"workspace_id": S, "name": S, "region": S, "dry_run": {"type": "boolean"}}, ["workspace_id", "name"]),
         idempotent=True,
         side_effects="creates a project, a Postgres database, branch and endpoint", meter="compute.cu_s",
         body_from=("workspace_id", "name", "region")),
    Tool("resume_project", "Resume a suspended project (checked against limits and budget first). dry_run=true "
         "shows the estimate and admission outcome only.", "POST",
         "/v1/projects/{project_id}:resume", EDITOR, _obj({"project_id": S, "dry_run": {"type": "boolean"}},
                                                          ["project_id"]),
         side_effects="allocates compute", meter="compute.cu_s"),
    Tool("suspend_project", "Suspend a project's compute; data is kept.", "POST", "/v1/projects/{project_id}:suspend",
         EDITOR, _obj({"project_id": S}, ["project_id"]), side_effects="releases compute"),
    Tool("delete_project", "Delete a project and everything in it.", "DELETE", "/v1/projects/{project_id}", OWNER,
         _obj({"project_id": S}, ["project_id"]), destructive=True, side_effects="deletes all project resources"),
    Tool("list_resources", "List a project's services, databases, branches and endpoints.", "GET",
         "/v1/projects/{project_id}/resources", VIEWER, _obj({"project_id": S}, ["project_id"]), read_only=True),
    Tool("create_branch", "Create a branch of a database, optionally from another branch, with an expiry.", "POST",
         "/v1/projects/{project_id}/resources", EDITOR,
         _obj({"project_id": S, "database_id": S, "name": S, "from_branch": S, "ttl_s": {"type": "integer"}},
              ["project_id", "database_id", "name"]), side_effects="creates a branch"),
    Tool("enable_service", "Enable a service (auth, data_api, storage, analytics) on a project.", "POST",
         "/v1/projects/{project_id}/services", EDITOR, _obj({"project_id": S, "service": S}, ["project_id", "service"]),
         side_effects="enables a service", body_from=("service",)),
    Tool("get_operation", "Read an operation's state, progress and failure reason.", "GET", "/v1/operations/{operation_id}",
         VIEWER, _obj({"operation_id": S}, ["operation_id"]), read_only=True),
    Tool("query_database", "Run read-only SQL as a read-only endpoint's database principal. Needs a data grant "
         "on that endpoint, separate from management access.", "SQL", "", VIEWER,
         _obj({"project_id": S, "endpoint_id": S, "sql": S}, ["project_id", "endpoint_id", "sql"]), read_only=True,
         side_effects="none; runs under the endpoint's own read-only database role",
         profiles=frozenset({"regional-saas-shared"})),
]
TOOL_BY_NAME = {t.name: t for t in TOOLS}


def _rpc(id_, result=None, error=None):
    body = {"jsonrpc": "2.0", "id": id_}
    if error is not None:
        body["error"] = error
    else:
        body["result"] = result
    return body


def _unauthorized(msg: str) -> JSONResponse:
    return JSONResponse({"error": "invalid_token", "error_description": msg}, status_code=401,
                        headers={"WWW-Authenticate": 'Bearer resource_metadata="/.well-known/oauth-protected-resource"'})


def _caller(request: Request):
    """Authenticate, then the same tenant network policy as every management request (get_ctx):
    a tenant with management_access=private_only is answered only through its private endpoint."""
    from dataclasses import replace

    from .api.deps import _where, tenant_gate

    p = request.app.state.platform
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        raise errors.Unauthorized("missing bearer token")
    token = auth[7:].strip()
    with p.sessions() as db:
        if not token.startswith("cpt."):
            raise errors.Unauthorized("this server accepts only tokens issued for it (audience cp-mcp)")
        claims = p.signer.verify(db, token, AUD_MCP)
        ctx = _ctx_from_claims(db, claims, {"client": "mcp", "request_id": uuid.uuid4().hex, "correlation_id": None})
        ctx = replace(ctx, network=request.state.network, **_where(request))
        tenant_gate(request, db, ctx, None)
        return claims, ctx


def _request_id(request: Request) -> str | None:
    return getattr(request.state, "request_id", None)


def _answers_itself(m) -> bool:
    """A request this server answers without calling the management API (which applies the
    tenant's rate limit to the calls it makes): everything but a tools/call of an API tool."""
    if not isinstance(m, dict) or "id" not in m:
        return False  # a notification gets no answer; a malformed entry is refused unread
    params = m.get("params")
    name = params.get("name") if m.get("method") == "tools/call" and isinstance(params, dict) else None
    tool = TOOL_BY_NAME.get(name) if isinstance(name, str) else None
    return tool is None or tool.method == "SQL"


def _rate_limit(request: Request, ctx, n: int) -> None:
    """The tenant's read rate limit, one token per request the server answers itself."""
    from .api.deps import tenant_gate

    with request.app.state.platform.sessions() as db:
        for _ in range(n):
            tenant_gate(request, db, ctx, "read")


def _visible_tools(request: Request, ctx) -> list[Tool]:
    """Advertise only what the caller may perform: its best level anywhere in the tenant."""
    p = request.app.state.platform
    profile = p.settings.extra.get("deployment_profile", "regional-saas-shared")
    with p.sessions() as db:
        best = 0
        scopes = [(None, None)]
        scopes += [(w.id, None) for w in db.scalars(select(Workspace).where(Workspace.tenant_id == ctx.tenant_id))]
        scopes += [(pr.workspace_id, pr.id) for pr in db.scalars(select(Project).where(
            Project.tenant_id == ctx.tenant_id, Project.deleted_at.is_(None)))]
        for ws, pr in scopes:
            best = max(best, effective_level(db, ctx, ctx.tenant_id, ws, pr)[0])
            if best >= OWNER:
                break
    return [t for t in TOOLS if t.level <= best and profile in t.profiles]


def _tool_json(t: Tool) -> dict:
    return {"name": t.name, "description": t.description, "inputSchema": t.input,
            "annotations": {"readOnlyHint": t.read_only, "destructiveHint": t.destructive,
                            "idempotentHint": t.idempotent, "openWorldHint": False},
            "_meta": {"owner": "control-plane", "required_grant": {VIEWER: "viewer", EDITOR: "editor", OWNER: "owner"}[t.level],
                      "side_effects": t.side_effects, "approval": t.approval, "meter": t.meter}}


@router.get("/.well-known/oauth-protected-resource")
def resource_metadata(request: Request):
    return {"resource": str(request.base_url).rstrip("/") + "/mcp", "authorization_servers": [str(request.base_url).rstrip("/")],
            "bearer_methods_supported": ["header"], "audience": AUD_MCP,
            "token_endpoint": "/v1/oauth/token"}


@router.post("/mcp")
async def mcp(request: Request):
    try:
        claims, ctx = await run_in_threadpool(_caller, request)
    except errors.Unauthorized as exc:
        return _unauthorized(exc.message)
    except errors.ControlPlaneError as exc:  # the tenant's network policy
        return JSONResponse(exc.body(_request_id(request)), status_code=exc.status_code)
    try:
        msg = json.loads(await request.body())
    except ValueError:  # malformed JSON or not UTF-8
        return JSONResponse(_rpc(None, error={"code": -32700, "message": "parse error"}), status_code=400)
    own = sum(1 for m in (msg if isinstance(msg, list) else [msg]) if _answers_itself(m))
    if own:
        try:
            await run_in_threadpool(_rate_limit, request, ctx, own)
        except errors.ControlPlaneError as exc:  # throttled
            headers = {"Retry-After": str(max(1, round(exc.retry_after)))} if exc.retry_after else None
            return JSONResponse(exc.body(_request_id(request)), status_code=exc.status_code, headers=headers)
    if isinstance(msg, list):
        if not msg:
            return JSONResponse(_rpc(None, error={"code": -32600, "message": "empty batch"}), status_code=400)
        # A notification (no id) gets no response, in a batch too.
        replies = [await _handle(request, claims, ctx, m) if isinstance(m, dict)
                   else _rpc(None, error={"code": -32600, "message": "invalid request"})
                   for m in msg if not (isinstance(m, dict) and "id" not in m)]
        return JSONResponse(replies) if replies else Response(status_code=202)
    if not isinstance(msg, dict):
        return JSONResponse(_rpc(None, error={"code": -32600, "message": "invalid request"}), status_code=400)
    if "id" not in msg:
        return Response(status_code=202)  # notification
    return JSONResponse(await _handle(request, claims, ctx, msg))


def _invalid_arguments(tool: Tool, args: dict) -> str | None:
    """Why `args` doesn't satisfy the tool's input schema (required arguments and their types), or None."""
    missing = [k for k in tool.input.get("required", []) if args.get(k) is None]
    if missing:
        return f"missing required argument(s): {', '.join(missing)}"
    types = {"string": str, "integer": int, "boolean": bool}
    for k, v in args.items():
        want = types.get(tool.input["properties"].get(k, {}).get("type"))
        if want is not None and v is not None and \
                (not isinstance(v, want) or (want is int and isinstance(v, bool))):
            return f"argument {k} must be a {tool.input['properties'][k]['type']}"
    return None


def _invalid_ids(tool: Tool, args: dict) -> str | None:
    """An ID goes into a path segment (or names an entity in a body): only an ID's characters, so
    "P/environments/production/secrets/NAME" can't reach another route once the ASGI server
    decodes %2F. Answered as a failed tool call (isError), like any refusal the API gives."""
    for k in sorted((ID_ARGS | set(_PLACEHOLDER.findall(tool.path))) & args.keys()):
        if args[k] is not None and not _ID.fullmatch(str(args[k])):
            return f"argument {k} must be an ID (letters, digits, '_' and '-')"
    return None


ID_ARGS = frozenset({"project_id", "operation_id", "workspace_id", "database_id", "endpoint_id", "from_branch"})
_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
_PLACEHOLDER = re.compile(r"{(\w+)}")


async def _handle(request: Request, claims: dict, ctx, msg: dict) -> dict:
    method, id_, params = msg.get("method"), msg.get("id"), msg.get("params") or {}
    if method == "initialize":
        return _rpc(id_, {"protocolVersion": PROTOCOL_VERSION, "capabilities": {"tools": {"listChanged": False}},
                          "serverInfo": {"name": "control-plane-management", "version": "1.0"},
                          "instructions": "Management actions for projects. Every call returns the API's operation."})
    if method == "ping":
        return _rpc(id_, {})
    if method == "tools/list":
        tools = await run_in_threadpool(_visible_tools, request, ctx)
        return _rpc(id_, {"tools": [_tool_json(t) for t in tools]})
    if method == "tools/call":
        if not isinstance(params, dict):
            return _rpc(id_, error={"code": -32602, "message": "params must be an object"})
        name, args = params.get("name"), params.get("arguments") or {}
        tool = TOOL_BY_NAME.get(name) if isinstance(name, str) else None
        if tool is None:
            return _rpc(id_, error={"code": -32602, "message": f"unknown tool {str(name)[:80]}"})
        if not isinstance(args, dict):
            return _rpc(id_, error={"code": -32602, "message": "arguments must be an object"})
        args = dict(args)
        problem = _invalid_arguments(tool, args)
        if problem:
            return _rpc(id_, error={"code": -32602, "message": problem})
        bad_id = _invalid_ids(tool, args)
        if bad_id:
            return _rpc(id_, _tool_error(bad_id))
        if tool.method == "SQL":
            return _rpc(id_, await run_in_threadpool(_query, request, claims, ctx, args))
        return _rpc(id_, await _call_api(request, claims, tool, args))
    return _rpc(id_, error={"code": -32601, "message": f"method not found: {method}"})


def _management_token(request: Request, claims: dict) -> str:
    """The server's own credential for the API: names the person (sub) and the agent (act),
    issued for the management API, never the client's token."""
    p = request.app.state.platform
    out = {"sub": claims["sub"], "aud": AUD_MANAGEMENT, "tid": claims.get("tid"), "azp": "mcp-server"}
    if claims.get("cid"):
        out["cid"] = claims["cid"]  # still bound to the credential the client's token was exchanged for
    if claims.get("act"):
        out["act"], out["dlg"] = claims["act"], claims.get("dlg")
    with p.sessions() as db:
        token = p.signer.sign(db, out, 60)
        db.commit()
    return token


async def _call_api(request: Request, claims: dict, tool: Tool, args: dict) -> dict:
    key = args.pop("idempotency_key", None)
    params = {"dry_run": "true"} if args.pop("dry_run", False) else {}
    for k in tool.query_from:
        if args.get(k) is not None:
            params[k] = args.pop(k)
    params = params or None
    path = tool.path.format(**{k: quote(str(v), safe="") for k, v in args.items()})  # one path segment each
    body = None
    if tool.method == "POST":
        if tool.name == "create_branch":
            spec = {k: args[k] for k in ("from_branch", "ttl_s") if args.get(k)}
            body = {"service": "mercury", "kind": "branch", "name": args["name"], "parent_id": args["database_id"],
                    "spec": spec}
        else:
            body = {k: args[k] for k in tool.body_from if k in args} or {}
    token = await run_in_threadpool(_management_token, request, claims)
    headers = {"Authorization": f"Bearer {token}", "X-Client": "mcp"}
    if key:
        headers["Idempotency-Key"] = key
    transport = httpx.ASGITransport(app=request.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://cp.internal") as client:
        resp = await client.request(tool.method, path, json=body, headers=headers, params=params)
    try:
        data = resp.json()
    except json.JSONDecodeError:
        data = {"raw": resp.text}
    return {"content": [{"type": "text", "text": json.dumps(data, default=str)}], "structuredContent": data,
            "isError": resp.status_code >= 400, "_meta": {"http_status": resp.status_code}}


def _query(request: Request, claims: dict, ctx, args: dict) -> dict:
    """Data access is granted separately from management access (TEN-02): the caller (and, for a
    delegated call, both person and agent) needs a data grant on this endpoint. The SQL runs as the
    endpoint's database principal, so Postgres decides which rows come back."""
    from .crypto import read_secret
    from .models import Resource

    p = request.app.state.platform
    with p.sessions() as db:
        ep = db.get(Resource, args["endpoint_id"])
        if ep is None or ep.project_id != args["project_id"] or ep.kind != "endpoint" or ep.deleted_at:
            return _tool_error("not found")
        # Management scope first: a delegation limited to other projects reaches nothing here.
        from . import errors as _errors
        from .authz import VIEWER, authorize
        from .models import Project

        proj = db.get(Project, ep.project_id)
        try:
            authorize(db, ctx, "data.query", VIEWER, tenant_id=proj.tenant_id, workspace_id=proj.workspace_id,
                      project_id=proj.id)
        except _errors.ControlPlaneError:
            return _tool_error("not found")
        needed = [ctx.person_id, ctx.agent_id] if ctx.is_delegated else [ctx.principal_id]
        for pid in needed:
            if not db.scalars(select(RoleBinding).where(RoleBinding.principal_id == pid,
                                                        RoleBinding.scope_type == "data_endpoint",
                                                        RoleBinding.scope_id == ep.id)).first():
                return _tool_error("no data grant on this endpoint: management access does not include data reads")
        if ep.spec.get("mode") != "read_only":
            return _tool_error("data grants apply to read-only endpoints")
        password = read_secret(db, p.vault, ep.outputs["secret_refs"]["password"], tenant_id=ep.tenant_id)
        conn = ep.outputs["connect"]
    mercury = p.registry.get("mercury")
    if conn.get("driver") != "postgres":
        return _tool_error("SQL needs the Postgres backend")
    import psycopg

    backend = mercury.backend  # the server's own route to Postgres, not the address customers are given
    try:
        with psycopg.connect(host=backend.host, port=backend.port, dbname=conn["database"], user=conn["user"],
                             password=password, **backend._tls()) as c:
            cur = c.execute(args["sql"])
            cols = [d.name for d in cur.description] if cur.description else []
            rows = [dict(zip(cols, r)) for r in cur.fetchall()] if cols else []
    except psycopg.Error as exc:
        return _tool_error(f"database refused: {str(exc).splitlines()[0]}")
    data = {"rows": rows, "row_count": len(rows)}
    return {"content": [{"type": "text", "text": json.dumps(data, default=str)}], "structuredContent": data,
            "isError": False}


def _tool_error(msg: str) -> dict:
    return {"content": [{"type": "text", "text": msg}], "isError": True, "structuredContent": {"error": msg}}

