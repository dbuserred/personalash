"""A local stand-in for Teradata Enterprise MCP, built from what Teradata documents
(docs/teradata-apis.md, part d) and the MCP Streamable HTTP transport:

  * both versions' endpoint formats: 4.0.0 `/mcp`, `/<namespace>/mcp`, `/<connection_id>/mcp/`;
    3.0.0 `/mcp`, `/mcp/<namespace>` (and no connection-scoped endpoint); anything else is 404;
  * MCP over HTTP POST: initialize (with an Mcp-Session-Id, required afterwards), notifications,
    tools/list (paged), tools/call, prompts/list and prompts/get, ping, DELETE to end a session;
    answered as JSON or as Server-Sent Events (`mode`), optionally with a progress notification
    and a server-to-client request before the answer, an answer that stays open (`hang_s`), or a
    flood of events and no answer (`flood`);
  * the Connections API (4.0.0): POST /connections, POST /connections/{id}/test;
  * a bearer token (and an admin token for creating connections).

`route()` replaces control_plane.outbound.request: a call meant for one of its hosts (https, as
production makes it) goes to the local server over plain http. Every request is recorded."""
from __future__ import annotations

import itertools
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

HOST = "emcp.example.com"

TOOLS = [
    {"name": "base_readQuery", "description": "Run a read-only SQL query on Teradata Database.",
     "inputSchema": {"type": "object", "properties": {"sql": {"type": "string", "description": "The SQL."}},
                     "required": ["sql"]},
     "annotations": {"readOnlyHint": True, "idempotentHint": True}},
    {"name": "base_tableList", "description": "List the tables in a database.",
     "inputSchema": {"type": "object", "properties": {"db_name": {"type": "string"}}},
     "annotations": {"readOnlyHint": True}},
    {"name": "dba_tableSpace", "description": "Space used by tables.",
     "inputSchema": {"type": "object", "properties": {}}, "annotations": {"readOnlyHint": True}},
    {"name": "sql_executeStatement", "description": "Run any SQL statement, writes included.",
     "inputSchema": {"type": "object", "properties": {"sql": {"type": "string"}}, "required": ["sql"]},
     "annotations": {"readOnlyHint": False, "destructiveHint": True}},
    {"name": "tdml_trainModel", "description": "Train a model (writes a table).",
     "inputSchema": {"type": "object", "properties": {"table": {"type": "string"}}}},   # no annotations
    {"name": "qlty_columnSummary", "description": "Column statistics (no annotations, but only reads).",
     "inputSchema": {"type": "object", "properties": {"table": {"type": "string"}}}},
]
PROMPTS = [{"name": "dba_systemVoice", "description": "Speak as the Teradata system.",
            "arguments": [{"name": "question", "description": "What to ask", "required": True}]}]
GROUPS = {"teradata-base": "base_", "teradata-dba": "dba_", "teradata-sql": "sql_", "teradata-tdml": "tdml_",
          "teradata-qlty": "qlty_"}
NAMESPACES = {"teradata-base": ("base_",), "dba": ("dba_", "base_")}


class FakeEnterpriseMCP:
    def __init__(self, version: str = "4.0.0", hosts=(HOST,), token: str = "emcp-token-0123456789abcdef",
                 admin_token: str = "emcp-admin-jwt-fedcba9876543210"):
        self.version, self.hosts, self.token, self.admin_token = version, set(hosts), token, admin_token
        self.mode = "json"              # json | sse
        self.notify_first = False       # SSE: a progress notification before the answer
        self.ask_client = False         # SSE: a server-to-client request (roots/list) before the answer
        self.hang_s = 0.0               # SSE: keep the stream open this long after the answer
        self.flood = 0                  # SSE: this many events and never the answer
        self.page_size = 0              # tools/list pages (0: one page)
        self.tools = [dict(t) for t in TOOLS]
        self.server_version = version
        self.big = 0                    # tools/call answers with this many bytes of text
        self.redirect = False           # answer every MCP POST with a redirect
        self.requests: list[dict] = []
        self.calls: list[dict] = []     # what the platform asked outbound.request for
        self.sessions: dict[str, dict] = {}
        self.ended: list[str] = []
        self.connections: dict[str, dict] = {}
        self.replies: list[dict] = []   # the client's answers to server requests
        self.lock = threading.Lock()
        self._ids = itertools.count(1)
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"   # the body ends when the connection closes (SSE)

            def log_message(self, *a):
                pass

            def _go(self):
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n) if n else b""
                try:
                    body = json.loads(raw) if raw else None
                except ValueError:
                    body = None
                req = {"method": self.command, "path": unquote(urlsplit(self.path).path),
                       "headers": {k.lower(): v for k, v in self.headers.items()}, "json": body}
                outer.requests.append(req)
                outer.dispatch(self, req)

            do_POST = do_GET = do_DELETE = _go

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    # -- helpers
    @staticmethod
    def send(h, code: int, body=None, headers: dict | None = None, ctype="application/json"):
        data = json.dumps(body).encode() if body is not None else b""
        h.send_response(code)
        h.send_header("Content-Type", ctype)
        h.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            h.send_header(k, v)
        h.end_headers()
        h.wfile.write(data)

    def mcp_requests(self, method=None):
        return [r for r in self.requests if r["method"] == "POST" and isinstance(r["json"], dict)
                and (method is None or r["json"].get("method") == method)]

    def _auth(self, req, *, admin=False) -> bool:
        a = req["headers"].get("authorization", "")
        ok = {f"Bearer {self.token}"} | ({f"Bearer {self.admin_token}"} if admin else set())
        return a in ok

    def _scope(self, path: str):
        """(kind, value) for an MCP endpoint path of this version, or None."""
        p = path
        if self.version == "4.0.0":
            if p == "/mcp":
                return ("standard", None)
            parts = p.strip("/").split("/")
            if len(parts) == 2 and parts[1] == "mcp":
                if p.endswith("/"):
                    return ("connection", parts[0]) if parts[0] in self.connections else None
                return ("namespace", parts[0]) if parts[0] in NAMESPACES else None
            return None
        if p == "/mcp":
            return ("standard", None)
        if p.startswith("/mcp/") and p[5:] in NAMESPACES:
            return ("namespace", p[5:])
        return None

    def visible(self, scope) -> list[dict]:
        kind, val = scope
        if kind == "namespace":
            return [t for t in self.tools if t["name"].startswith(NAMESPACES[val])]
        if kind == "connection":
            pats = self.connections[val]["allowed_tool_patterns"]
            prefixes = tuple(GROUPS.get(x, x) for x in pats)
            return [t for t in self.tools if not prefixes or t["name"].startswith(prefixes)]
        return list(self.tools)

    # -- the server
    def dispatch(self, h, req):
        path, method = req["path"], req["method"]
        if path == "/connections" and method == "POST":
            return self._create(h, req)
        if path.startswith("/connections/") and path.endswith("/test") and method == "POST":
            return self._test(h, req, path.split("/")[2])
        scope = self._scope(path)
        if scope is None:
            return self.send(h, 404, {"detail": "Not Found"})
        if not self._auth(req):
            return self.send(h, 401, {"error": "invalid_token", "error_description": "the token is not valid"},
                             {"WWW-Authenticate": "Bearer"})
        if self.redirect:
            return self.send(h, 307, None, {"Location": "http://127.0.0.1:1/mcp"})
        sid = req["headers"].get("mcp-session-id")
        if method == "DELETE":
            if sid in self.sessions:
                self.sessions.pop(sid)
                self.ended.append(sid)
            return self.send(h, 200, None)
        if method != "POST":
            return self.send(h, 405, None)
        msg = req["json"]
        if not isinstance(msg, dict):
            return self.send(h, 400, {"detail": "bad body"})
        if "method" not in msg and "id" in msg:  # the client's answer to our request
            self.replies.append(msg)
            return self.send(h, 202, None)
        m = msg.get("method")
        if m == "initialize":
            new = f"sess-{next(self._ids)}"
            self.sessions[new] = {"scope": scope}
            res = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}, "prompts": {}},
                   "serverInfo": {"name": "Teradata Enterprise MCP", "version": self.server_version},
                   "instructions": "Teradata tools."}
            return self.answer(h, msg, res, {"Mcp-Session-Id": new})
        if sid not in self.sessions:
            return self.send(h, 404 if sid else 400, {"detail": "unknown session"})
        if "id" not in msg:  # a notification
            return self.send(h, 202, None)
        if req["headers"].get("mcp-protocol-version") != "2025-06-18":
            return self.send(h, 400, {"detail": "MCP-Protocol-Version is required"})
        if m == "ping":
            return self.answer(h, msg, {})
        if m == "tools/list":
            tools = self.visible(scope)
            if self.page_size:
                start = int((msg.get("params") or {}).get("cursor") or 0)
                page = tools[start:start + self.page_size]
                res = {"tools": page}
                if start + self.page_size < len(tools):
                    res["nextCursor"] = str(start + self.page_size)
                return self.answer(h, msg, res)
            return self.answer(h, msg, {"tools": tools})
        if m == "tools/call":
            p = msg.get("params") or {}
            name = p.get("name")
            if name not in {t["name"] for t in self.visible(scope)}:
                return self.answer(h, msg, error={"code": -32602, "message": f"Unknown tool: {name}"})
            self.calls_made = getattr(self, "calls_made", []) + [{"name": name, "arguments": p.get("arguments"),
                                                                  "scope": scope,
                                                                  "auth": req["headers"].get("authorization")}]
            text = "x" * self.big if self.big else json.dumps({"tool": name, "arguments": p.get("arguments"),
                                                                 "rows": [[1, "a"]]})
            return self.answer(h, msg, {"content": [{"type": "text", "text": text},
                                                    {"type": "image", "data": "AAAA", "mimeType": "image/png"}],
                                        "structuredContent": {"rows": [[1, "a"]]}, "isError": False})
        if m == "prompts/list":
            return self.answer(h, msg, {"prompts": PROMPTS})
        if m == "prompts/get":
            p = msg.get("params") or {}
            q = (p.get("arguments") or {}).get("question", "")
            return self.answer(h, msg, {"description": "Speak as the system.", "messages": [
                {"role": "user", "content": {"type": "text", "text": f"You are the Teradata system. {q}"}}]})
        return self.answer(h, msg, error={"code": -32601, "message": f"Method not found: {m}"})

    def answer(self, h, msg, result=None, headers=None, error=None):
        out = {"jsonrpc": "2.0", "id": msg.get("id"), **({"error": error} if error else {"result": result})}
        if self.mode == "json":
            return self.send(h, 200, out, headers)
        h.send_response(200)
        h.send_header("Content-Type", "text/event-stream")
        h.send_header("Cache-Control", "no-cache")
        for k, v in (headers or {}).items():
            h.send_header(k, v)
        h.end_headers()

        def ev(obj):
            h.wfile.write(b"event: message\r\ndata: " + json.dumps(obj).encode() + b"\r\n\r\n")
            h.wfile.flush()

        try:
            h.wfile.write(b": keep-alive\n\n")
            if self.flood:
                for i in range(self.flood):
                    ev({"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progress": i}})
                return
            if self.notify_first:
                ev({"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progress": 1, "total": 2}})
            if self.ask_client:
                ev({"jsonrpc": "2.0", "id": "srv-1", "method": "roots/list"})
                time.sleep(0.2)
            ev(out)
            if self.hang_s:
                time.sleep(self.hang_s)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _create(self, h, req):
        if not self._auth(req, admin=True):
            return self.send(h, 401, {"detail": "admin token required"})
        b = req["json"] or {}
        need = ("connection_name", "system_hostname", "log_mech", "username", "password")
        if any(not b.get(k) for k in need):
            return self.send(h, 422, {"detail": "missing fields"})
        cid = f"conn-{next(self._ids):04d}"
        self.connections[cid] = dict(b)
        return self.send(h, 201, {"connection_id": cid, "connection_name": b["connection_name"],
                                  "system_hostname": b["system_hostname"]})

    def _test(self, h, req, cid):
        if not self._auth(req, admin=True):
            return self.send(h, 401, {"detail": "token required"})
        c = self.connections.get(cid)
        if c is None:
            return self.send(h, 404, {"detail": "no such connection"})
        if c["system_hostname"].startswith("down."):
            return self.send(h, 200, {"success": False, "message": f"could not connect to {c['system_hostname']} "
                                                                   f"with password {c['password']}"})
        return self.send(h, 200, {"success": True, "message": "connected"})


def route(real, *servers):
    """A replacement for outbound.request that sends these servers' hosts to them."""
    def request(method, url, *, allow_private=False, headers=None, **kw):
        u = urlsplit(url)
        host = (u.hostname or "").lower()
        target = next((s for s in servers if host in s.hosts), None)
        if target is None:
            return real(method, url, allow_private=allow_private, headers=headers, **kw)
        assert u.scheme == "https", u.scheme  # what production does
        hdrs = {k: v for k, v in (headers or {}).items() if k.lower() != "host"}
        target.calls.append({"host": host, "path": u.path, "allow_private": allow_private, "method": method})
        local = target.url + (u.path or "/") + (f"?{u.query}" if u.query else "")
        return real(method, local, allow_private=True, headers=hdrs, **kw)

    return request
