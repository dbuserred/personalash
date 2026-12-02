"""The project's MCP server (/p/<ref>/mcp) for an end user's OAuth access token (MCP authorization).

An MCP client finds the authorization server from the 401's `WWW-Authenticate: Bearer
resource_metadata="…/p/<ref>/.well-known/oauth-protected-resource"` (RFC 9728), registers (dynamic
registration, when the project allows it) or uses a registered client ID, runs the code + PKCE flow
with `resource=<base>/p/<ref>/mcp` (RFC 8707) and the `mcp` scope, and sends the access token.

The token must be this project's, for the MCP resource (its `aud`), with the `mcp` scope, for a user
(client_credentials tokens have no user and are refused). The user gets what they could do through
the REST API, read-only: every tool runs as `authenticated` with the token's claims, so row-level
security decides what they see, inside a READ ONLY transaction, one query (SELECT, WITH, EXPLAIN,
TABLE, VALUES, SHOW: never SET or DO), bounded results (TM-OAUTHSRV-15); the claims can't be
rewritten from SQL (TM-DATAPLANE-11). Never the read-only tools' role (which reads past RLS) and
never service_role: the agent-token tools (migrations, logs, advisors, keys) are for the project's
own people only. Agent tokens (`sat_…`) keep working as before (strata/agents.py).

The project's Teradata Enterprise MCP tools (strata/teradata/emcp.py) are offered here only when the
owner turned on "app users" for them, and then only the read-only ones: they run with the project's
own Enterprise MCP token, not as the user, so Enterprise MCP's RBAC (not row-level security) decides
what they reach.
"""
from __future__ import annotations

from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, Response

from ... import errors
from .. import obs
from .common import base_url, split_scope
from .metadata import prm_url
from .verify import check

TOOLS = [
    ("whoami", "Who you are signed in as in this app: your user ID, the app (client) and its scopes.", {}, []),
    ("list_tables", "The tables in the public schema you can read, with their columns. What rows you see in them is "
                    "decided by the app's row-level security policies.", {}, []),
    ("execute_sql", "Run one read-only SQL statement (SELECT, WITH, EXPLAIN) as you, the signed-in user: row-level "
                    "security applies, writes fail, up to 200 rows.",
     {"query": {"type": "string", "description": "One SQL statement."}}, ["query"]),
]
LOCK_TIMEOUT = "2s"
# What execute_sql runs: a query. Not SET, RESET or DO (a DO block's SET could rewrite the claims or
# the role, which set_config no longer can: TM-DATAPLANE-11), nor CALL; writes fail anyway.
READ_STATEMENTS = ("select", "with", "explain", "table", "values", "show")


def first_keyword(q: str) -> str:
    """The statement's first word, lower case, past whitespace, comments (-- and nested /* */)
    and opening parentheses."""
    i, n = 0, len(q)
    while i < n:
        if q[i].isspace() or q[i] == "(":
            i += 1
        elif q.startswith("--", i):
            j = q.find("\n", i)
            i = n if j < 0 else j + 1
        elif q.startswith("/*", i):
            depth, i = 1, i + 2
            while i < n and depth:
                if q.startswith("/*", i):
                    depth, i = depth + 1, i + 2
                elif q.startswith("*/", i):
                    depth, i = depth - 1, i + 2
                else:
                    i += 1
        else:
            break
    j = i
    while j < n and (q[j].isalnum() or q[j] == "_"):
        j += 1
    return q[i:j].lower()


def emcp_tools(request, db, proj) -> list:
    """The read-only Enterprise MCP tools, when the owner offers them to the app's users."""
    from ...models import StrataTeradataEmcp
    from ..teradata import emcp as EM

    row = db.get(StrataTeradataEmcp, proj.id)
    if row is None or not (row.params or {}).get("app_users"):
        return []
    try:
        return EM.tools_for(request.app.state.platform, db, proj.id, write=False)
    except errors.ControlPlaneError as exc:
        db.rollback()
        obs.note(error=f"Enterprise MCP tools unavailable: {exc.message}"[:300])
        return []


def unauthorized(request, ref: str, *, error: str | None = None, desc: str | None = None, status: int = 401,
                 scope: str | None = "mcp") -> JSONResponse:
    parts = [f'resource_metadata="{prm_url(base_url(request), ref)}"']
    if scope:
        parts.append(f'scope="{scope}"')
    if error:
        parts += [f'error="{error}"', f'error_description="{(desc or "")[:200]}"']
    return JSONResponse({"error": error or "invalid_token", "error_description": desc or "an access token is required"},
                        status_code=status, headers={"WWW-Authenticate": "Bearer " + ", ".join(parts)})


def specs() -> list[dict]:
    return [{"name": n, "description": d,
             "inputSchema": {"type": "object", "properties": p, "required": r, "additionalProperties": False},
             "annotations": {"readOnlyHint": True, "destructiveHint": False}} for n, d, p, r in TOOLS]


def _as_user(pdb, claims: dict, fn):
    import psycopg

    from ..dataplane import _pg_error, deadline

    try:
        conn = pdb.connect("authenticated", claims)  # the grant and the user are checked here
    except psycopg.OperationalError as exc:
        raise errors.Unavailable("the project's database can't be reached", retry_after=2) from exc
    try:
        with deadline(conn), conn:
            conn.execute("SET TRANSACTION READ ONLY")
            conn.execute(f"SET LOCAL lock_timeout = '{LOCK_TIMEOUT}'")
            return fn(conn)
    except psycopg.Error as exc:
        raise _pg_error(exc) from None
    finally:
        conn.close()


def call(pdb, claims: dict, name: str, args: dict) -> dict:
    from ..dataplane import stream_result
    from ..tools import ROW_LIMIT

    scopes = split_scope(claims.get("scope"))
    if name == "whoami":
        out = {"user_id": claims["sub"], "client_id": claims.get("client_id"), "scopes": scopes,
               "aal": claims.get("aal"), "project": pdb.project.name}
        if claims.get("email"):
            out["email"] = claims["email"]
        return out
    if name == "list_tables":
        def go(conn):
            rows = conn.execute(
                "SELECT c.relname, c.relrowsecurity, coalesce((SELECT json_agg(json_build_object('name', a.attname, "
                "'type', format_type(a.atttypid, a.atttypmod)) ORDER BY a.attnum) FROM pg_attribute a WHERE "
                "a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped), '[]'::json) FROM pg_class c JOIN "
                "pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND c.relkind IN "
                "('r','v','m','p','f') AND has_table_privilege(c.oid, 'SELECT') ORDER BY c.relname").fetchall()
            return {"tables": [{"name": r[0], "row_level_security": r[1], "columns": r[2]} for r in rows]}
        return _as_user(pdb, claims, go)
    if name == "execute_sql":
        q = args.get("query")
        if not isinstance(q, str) or not q.strip() or len(q) > 100_000:
            raise errors.InvalidRequest("query must be one SQL statement")
        if first_keyword(q) not in READ_STATEMENTS:
            raise errors.InvalidRequest("execute_sql runs one read-only query: SELECT, WITH, EXPLAIN, TABLE, VALUES "
                                        "or SHOW")
        return _as_user(pdb, claims, lambda conn: stream_result(conn, q, single=True, max_rows=ROW_LIMIT,
                                                                stop_early=True))
    raise errors.NotFound(f"unknown tool {name}")


async def _emcp_call(request, db, pdb, claims: dict, id_, name: str, args) -> dict:
    """A read-only Enterprise MCP tool for an app user (only when the owner offers them)."""
    from ..agents import _rpc
    from ..teradata import emcp as EM

    proj = pdb.project
    if not isinstance(args, dict):
        return _rpc(id_, error={"code": -32602, "message": "arguments must be an object"})
    et = await run_in_threadpool(emcp_tools, request, db, proj)
    if name not in {t.name for t in et}:
        return _rpc(id_, error={"code": -32602, "message": f"unknown tool {name[:80]}"})
    # These calls never open the project's database, where the grant (and the user's sign-out) is
    # checked for every other tool: check it here, so a revoked app stops at once (TM-OAUTHAI-3).
    try:
        await run_in_threadpool(_as_user, pdb, claims, lambda conn: None)
    except errors.Unauthorized as exc:
        return _rpc(id_, error={"code": -32001, "message": exc.message})
    obs.note(tool=name[:64])

    def run():
        from ...authz import Ctx, audit

        actor = Ctx(principal_id=None, kind="system", tenant_id=proj.tenant_id,
                    client="mcp", request_id="")
        try:
            out = EM.call(request, db, proj, name, dict(args), write=False, role="authenticated")
        except errors.ControlPlaneError as exc:
            db.rollback()
            obs.note(error=exc.message)
            return {"content": [{"type": "text", "text": f"Error: {exc.message}"}], "isError": True}
        try:
            audit(db, actor, f"mcp.{name}", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
                  end_user_id=str(claims.get("sub"))[:64], client_id=str(claims.get("client_id"))[:64],
                  args_sha256=EM.args_digest(args))
            db.commit()
        except Exception:  # noqa: BLE001 - the call ran; its log entry is in the project's logs
            db.rollback()
        return {"content": out["content"] or [{"type": "text", "text": ""}], "isError": out["isError"]}

    return _rpc(id_, await run_in_threadpool(run))


async def handle(request, db, ref: str, token: str, msg) -> Response:
    from ..dataplane import project_db_waiting
    from ..tools import clip, clip_structured

    try:
        pdb = await run_in_threadpool(project_db_waiting, request, db, ref)
    except errors.NotFound:
        return unauthorized(request, ref, error="invalid_token", desc="no such project")
    except errors.ControlPlaneError as exc:
        return JSONResponse({"error": "temporarily_unavailable", "error_description": exc.message}, status_code=503)
    try:
        claims = await run_in_threadpool(check, request.app.state.platform, pdb.project, pdb.generation, token,
                                         resource="mcp")
    except errors.Unauthorized as exc:
        obs.note(error=exc.message)
        return unauthorized(request, ref, error="invalid_token", desc=exc.message)
    if "mcp" not in split_scope(claims.get("scope")) or claims.get("role") != "authenticated":
        return unauthorized(request, ref, error="insufficient_scope", status=403,
                            desc="this MCP server needs a user's token with the mcp scope")
    obs.note(role="authenticated")

    async def one(m: dict) -> dict:
        from ..agents import PROTOCOL_VERSION, _rpc

        id_, method, params = m.get("id"), m.get("method"), m.get("params") or {}
        if method == "initialize":
            return _rpc(id_, {"protocolVersion": PROTOCOL_VERSION, "capabilities": {"tools": {"listChanged": False}},
                              "serverInfo": {"name": f"strata-{pdb.project.name}", "version": "1.0"},
                              "instructions": f"Read-only tools for your own data in {pdb.project.name}, as you: the "
                                              "app's row-level security decides what you can see."})
        if method == "ping":
            return _rpc(id_, {})
        if method == "tools/list":
            from ..teradata import emcp as EM

            et = await run_in_threadpool(emcp_tools, request, db, pdb.project)
            return _rpc(id_, {"tools": specs() + EM.mcp_specs(et)})
        if method in ("resources/list", "resources/templates/list"):
            return _rpc(id_, {"resources": []} if method == "resources/list" else {"resourceTemplates": []})
        if method != "tools/call":
            return _rpc(id_, error={"code": -32601, "message": f"method not found: {method}"})
        name = (params or {}).get("name") if isinstance(params, dict) else None
        if isinstance(name, str) and name.startswith("tdmcp_"):
            return await _emcp_call(request, db, pdb, claims, id_, name, params.get("arguments") or {})
        if name not in {t[0] for t in TOOLS}:
            return _rpc(id_, error={"code": -32602, "message": f"unknown tool {name}"})
        obs.note(tool=str(name)[:64])
        try:
            result = await run_in_threadpool(call, pdb, claims, name, dict(params.get("arguments") or {}))
            return _rpc(id_, {"content": [{"type": "text", "text": clip(result)}],
                              "structuredContent": clip_structured(result), "isError": False})
        except errors.Unauthorized as exc:
            return _rpc(id_, error={"code": -32001, "message": exc.message})
        except errors.ControlPlaneError as exc:
            obs.note(error=exc.message)
            return _rpc(id_, {"content": [{"type": "text", "text": f"Error: {exc.message}"}], "isError": True})

    if isinstance(msg, list):
        # A notification (no id) gets no response, in a batch too.
        replies = [await one(m) for m in msg if isinstance(m, dict) and "id" in m]
        return JSONResponse(replies) if replies else Response(status_code=202)
    if not isinstance(msg, dict) or "id" not in msg:
        return Response(status_code=202)
    return JSONResponse(await one(msg))
