"""Local stand-ins for Teradata's cloud APIs, built from the request and response shapes Teradata
documents (docs/teradata-apis.md):

  * FakeQueryService: Teradata Query Service (Basic, Bearer and VantageCloud Lake JWT sign-in;
    explicit sessions; synchronous and spooled queries, polled by id; result pages with rowOffset
    and rowLimit; DELETE to cancel; errors as {"error": "<code>", "message": ...});
  * FakeClearScape: the ClearScape Analytics Experience environment API (Bearer API token; list,
    get, create, PATCH {"operation": "start" | "stop"}, delete), with environments that take a few
    polls to start or stop.

Like tests/fake_github.py, `route()` replaces control_plane.outbound.request: a call meant for one
of their hosts (https, as production makes it) goes to the local server over plain http, with the
intended host in X-Test-Host. Every request is recorded."""
from __future__ import annotations

import base64
import itertools
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse, urlsplit

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

CLEARSCAPE = "api.clearscape.teradata.com"


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def new_key() -> tuple[str, object]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption()).decode()
    return pem, key.public_key()


class Rows:
    """A result: columns [(name, type)], rows [[...]], and an update count for a statement."""

    def __init__(self, columns=(), rows=(), count=None, more=()):
        self.columns, self.rows, self.count, self.more = list(columns), list(rows), count, list(more)


class DbError(Exception):
    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code, self.message = code, message


class _Server:
    def __init__(self):
        self.requests: list[dict] = []
        self.calls: list[dict] = []   # what the platform asked outbound.request for (TLS, host)
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):  # quiet
                pass

            def _handle(self):
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n) if n else b""
                u = urlparse(self.path)
                body = json.loads(raw) if raw else None
                req = {"method": self.command, "host": self.headers.get("X-Test-Host", ""), "path": unquote(u.path),
                       "query": {k: v[0] for k, v in parse_qs(u.query).items()},
                       "headers": {k.lower(): v for k, v in self.headers.items()}, "json": body, "raw": raw}
                outer.requests.append(req)
                with outer.lock:
                    code, out = outer.handle(req)
                data = json.dumps(out).encode() if out is not None else b""
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_PATCH = do_DELETE = do_PUT = _handle

        self.lock = threading.RLock()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class FakeQueryService(_Server):
    def __init__(self, hosts=("qs.example.com",), prefix: str = "", system: str = "local",
                 user: str = "demo_user", password: str = "Qs-Pa55word!9"):
        self.hosts, self.prefix, self.system = set(hosts), prefix, system
        self.users = {user: password}
        self.user, self.password = user, password
        self.bearer: set[str] = set()
        self.lake: dict | None = None            # {"public_key", "org_id", "kid", "pat", "user"}
        self.sessions: dict[int, dict] = {}
        self.queries: dict[int, dict] = {}
        self.cancelled: list[int] = []
        self.handler = None                       # (sql, params) -> Rows | None
        self.polls_until_ready = 1                # GETs of a spooled query before RESULT_SET_READY
        self.never_ready: set[str] = set()        # SQL text that never finishes
        self.fail: list[int] = []                 # statuses the next requests answer
        self.max_rows_seen = 0
        self.seq = itertools.count(1000)
        super().__init__()

    # -- sign-in
    def _who(self, req) -> str | None:
        a = req["headers"].get("authorization", "")
        if a.startswith("Basic "):
            try:
                user, _, pw = base64.b64decode(a[6:]).decode().partition(":")
            except Exception:  # noqa: BLE001
                return None
            return user if self.users.get(user) == pw else None
        if a.startswith("Bearer "):
            tok = a[7:]
            if tok in self.bearer:
                return "jwt_user"
            if self.lake and tok.count(".") == 2:
                h, p, s = tok.split(".")
                try:
                    self.lake["public_key"].verify(_b64d(s), f"{h}.{p}".encode(), padding.PKCS1v15(), hashes.SHA256())
                except Exception:  # noqa: BLE001
                    return None
                head, claims = json.loads(_b64d(h)), json.loads(_b64d(p))
                ok = (head.get("alg") == "RS256" and head.get("kid") == self.lake["kid"]
                      and claims.get("aud") == ["td:service:authentication"] and claims.get("org_id") == self.lake["org_id"]
                      and claims.get("pat") == self.lake["pat"] and claims.get("sub") == self.lake["user"]
                      and claims.get("exp", 0) > claims.get("iat", 0))
                self.lake.setdefault("seen", []).append(claims)
                return claims["sub"] if ok else None
        return None

    # -- answers
    def answer(self, sql: str, params) -> Rows:
        if self.handler is not None:
            r = self.handler(sql, params)
            if r is not None:
                return r
        s = " ".join(sql.split()).upper()
        if "NOPE" in s:
            raise DbError(3706, "Syntax error: expected something between 'SELECT' and 'nope'.")
        if s == "SELECT 1":
            return Rows([("1", "INTEGER")], [[1]])
        if s == "ROLLBACK":
            return Rows(count=0)
        if s.startswith("SELECT * FROM DBC.DBCINFOV"):
            return Rows([("InfoKey", "VARCHAR"), ("InfoData", "VARCHAR")],
                        [["VERSION", "20.00.24.31"], ["LANGUAGE SUPPORT MODE", "Standard"], ["RELEASE", "20.00.24.31"]])
        if s.startswith("EXPLAIN"):
            return Rows([("Explanation", "VARCHAR")], [["  1) First, we lock DBC.TVM for access."]])
        if "DBC.DATABASESV" in s:
            return Rows([("DatabaseName", "VARCHAR"), ("CommentString", "VARCHAR")], [["DBC", None], ["demo_user", None]])
        if "DBC.TABLESV" in s:
            return Rows([("TableName", "VARCHAR"), ("TableKind", "CHAR"), ("CommentString", "VARCHAR")], [["sales", "T", None]])
        if s.startswith(("DELETE", "INSERT", "UPDATE", "CREATE", "DROP")):
            return Rows(count=1)
        return Rows([("x", "INTEGER")], [[1]])

    @staticmethod
    def _results(r: Rows, offset: int, limit: int | None) -> list[dict]:
        out = []
        for one in [r] + r.more:
            if one.count is not None and not one.columns:
                out.append({"resultSet": False, "rowCount": one.count})
                continue
            rows = one.rows[offset:] if offset else one.rows
            shown = rows if not limit else rows[:limit]
            out.append({"resultSet": True, "columns": [{"name": n, "type": t} for n, t in one.columns],
                        "data": shown, "rowCount": len(shown), "rowLimitExceeded": bool(limit) and len(rows) > limit})
        return out

    def handle(self, req):
        if req["host"] not in self.hosts:
            return 404, {"message": "no such host"}
        if self.fail:
            return self.fail.pop(0), {"message": "unavailable"}
        if req["headers"].get("accept") != "application/vnd.com.teradata.rest-v1.0+json":
            return 406, {"message": "Accept must name the REST API version"}
        path = req["path"]
        if not path.startswith(self.prefix + "/systems/"):
            return 404, {"message": "not found"}
        rest = path[len(self.prefix) + len("/systems/"):].split("/")
        if rest[0] != self.system:
            return 404, {"message": "System not found"}
        who = self._who(req)
        if who is None:
            return 401, {"message": "Unauthorized"}
        m, body, parts = req["method"], req["json"] or {}, rest[1:]
        if parts == ["sessions"] and m == "POST":
            sid = next(self.seq)
            self.sessions[sid] = {"user": who, "autoCommit": body.get("autoCommit"), "body": body, "open": True}
            return 200, {"sessionId": sid, "system": self.system, "user": who, "tdSessionNo": sid + 5,
                         "createMode": "EXPLICIT", "state": "LOGGINGON", "autoCommit": body.get("autoCommit")}
        if len(parts) == 2 and parts[0] == "sessions" and m == "DELETE":
            s = self.sessions.get(int(parts[1]))
            if s is None or s["user"] != who:
                return 404, {"message": "Session not found"}
            s["open"] = False
            return 200, {}
        if parts == ["queries"] and m == "POST":
            sid = body.get("session")
            if sid is not None:
                s = self.sessions.get(int(sid))
                if s is None or not s["open"] or s["user"] != who:
                    return 404, {"message": "Session not found"}
            sql = body.get("query") or ""
            params = (body.get("params") or [None])[0]
            if body.get("spooledResultSet"):
                qid = next(self.seq)
                self.queries[qid] = {"sql": sql, "params": params, "user": who, "polls": 0, "session": sid,
                                     "body": body}
                return 200, {"id": qid}
            try:
                r = self.answer(sql, params)
            except DbError as e:
                return 420, {"error": str(e.code), "message": e.message}
            return 200, {"queueDuration": 1, "queryDuration": 2,
                         "results": self._results(r, int(body.get("rowOffset") or 0), int(body.get("rowLimit") or 1000))}
        if len(parts) >= 2 and parts[0] == "queries":
            q = self.queries.get(int(parts[1]))
            if q is None or q["user"] != who:
                return 404, {"message": "Query not found"}
            if len(parts) == 2 and m == "DELETE":
                self.cancelled.append(int(parts[1]))
                q["cancelled"] = True
                return 200, {}
            if len(parts) == 2 and m == "GET":
                q["polls"] += 1
                state, status = "SUBMITTED", None
                if q["sql"] not in self.never_ready and not q.get("cancelled") and q["polls"] >= self.polls_until_ready:
                    state = "RESULT_SET_READY"
                    try:
                        q["result"] = self.answer(q["sql"], q["params"])
                    except DbError as e:
                        q["error"], status = e, 420
                return 200, {"queryId": int(parts[1]), "query": q["sql"], "batch": False, "system": self.system,
                             "user": who, "session": q["session"], "queryState": state, "queueOrder": 0,
                             "queueDuration": 1, "queryDuration": 2, "statusCode": status or 200,
                             "resultSets": {}, "counts": {}, "exceptions": {}, "outParams": {}}
            if len(parts) == 3 and parts[2] == "results" and m == "GET":
                if q.get("error"):
                    return 420, {"error": str(q["error"].code), "message": q["error"].message}
                if "result" not in q:
                    return 404, {"message": "The spool file is not yet ready"}
                lim = int(req["query"].get("rowLimit") or 1000)
                self.max_rows_seen = max(self.max_rows_seen, lim)
                return 200, {"queueDuration": 1, "queryDuration": 2,
                             "results": self._results(q["result"], int(req["query"].get("rowOffset") or 0), lim)}
        return 404, {"message": "not found"}

    def open_sessions(self) -> int:
        return sum(1 for s in self.sessions.values() if s["open"])


class FakeClearScape(_Server):
    def __init__(self, token: str = "csae-token-0123456789abcdef", max_envs: int = 3):
        self.tokens = {token}
        self.token = token
        self.max_envs = max_envs
        self.envs: dict[str, dict] = {}
        self.polls_to_change = 2                  # GETs while starting or stopping
        self.on_state = None                      # called when an environment reaches its new state
        self.fail: list[int] = []
        super().__init__()

    def add(self, name: str, state: str = "RUNNING", region: str = "us-central", dns: str | None = None, **kw):
        e = {"name": name, "region": region, "state": state, "ip": "34.120.0.20",
             "dnsName": dns if dns is not None else f"{name}-abc123.env.clearscape.teradata.com",
             "owner": "dev@example.com", "type": "clearscape",
             "services": [{"name": "Jupyterlab", "url": f"https://{name}.env.clearscape.teradata.com/Demo.index?token=JUPYTER-SECRET-TOKEN",
                           "credentials": [{"name": "password", "value": "SERVICE-CRED-SECRET"}]}], **kw}
        self.envs[name] = e
        return e

    def _tick(self, e):
        t = e.get("_target")
        if t:
            e["_polls"] = e.get("_polls", 0) + 1
            if e["_polls"] >= self.polls_to_change:
                e["state"], e["_target"], e["_polls"] = t, None, 0
                if self.on_state is not None:
                    self.on_state(e)

    @staticmethod
    def _out(e):
        return {k: v for k, v in e.items() if not k.startswith("_")}

    def handle(self, req):
        if req["host"] != CLEARSCAPE:
            return 404, {}
        if self.fail:
            return self.fail.pop(0), {"message": "service unavailable"}
        a = req["headers"].get("authorization", "")
        if not a.startswith("Bearer ") or a[7:] not in self.tokens:
            return 401, {"message": "Invalid token"}
        m, p, body = req["method"], req["path"].rstrip("/"), req["json"] or {}
        if p == "/environments" and m == "GET":
            for e in self.envs.values():
                self._tick(e)
            return 200, [self._out(e) for e in self.envs.values()]
        if p == "/environments" and m == "POST":
            if len(self.envs) >= self.max_envs:
                return 400, {"message": f"You have reached the maximum number of environments ({self.max_envs})"}
            if body.get("name") in self.envs:
                return 409, {"message": "An environment with this name already exists"}
            if not body.get("password") or not body.get("region"):
                return 400, {"message": "name, region and password are required"}
            e = self.add(body["name"], state="PROVISIONING", region=body["region"])
            e["_target"], e["_password"] = "RUNNING", body["password"]
            return 200, self._out(e)
        if p.startswith("/environments/"):
            name = p.split("/", 2)[2]
            e = self.envs.get(name)
            if e is None:
                return 404, {"message": "Environment not found"}
            if m == "GET":
                self._tick(e)
                return 200, self._out(e)
            if m == "PATCH":
                op = body.get("operation")
                if op == "start":
                    if e["state"] == "RUNNING":
                        return 200, self._out(e)
                    e["state"], e["_target"], e["_polls"] = "STARTING", "RUNNING", 0
                elif op == "stop":
                    if e["state"] == "STOPPED":
                        return 200, self._out(e)
                    e["state"], e["_target"], e["_polls"] = "STOPPING", "STOPPED", 0
                else:
                    return 400, {"message": "unknown operation"}
                return 200, self._out(e)
            if m == "DELETE":
                del self.envs[name]
                return 200, {}
        return 404, {}


def route(real, *servers):
    """A replacement for outbound.request that sends these servers' hosts to them."""
    def request(method, url, *, allow_private=False, headers=None, **kw):
        u = urlsplit(url)
        host = (u.hostname or "").lower()
        target = None
        for s in servers:
            hosts = s.hosts if isinstance(s, FakeQueryService) else {CLEARSCAPE}
            if host in hosts:
                target = s
        if target is None:
            return real(method, url, allow_private=allow_private, headers=headers, **kw)
        # What production would do: https only.
        assert u.scheme == "https", u.scheme
        if isinstance(target, FakeClearScape):
            assert not allow_private
        hdrs = {k: v for k, v in (headers or {}).items() if k.lower() != "host"}
        hdrs["X-Test-Host"] = host
        target.calls.append({"verify": kw.get("verify", True), "host": host, "path": u.path,
                             "allow_private": allow_private})
        local = target.url + (u.path or "/") + (f"?{u.query}" if u.query else "")
        kw.pop("verify", None)
        return real(method, local, allow_private=True, headers=hdrs, **kw)

    return request
