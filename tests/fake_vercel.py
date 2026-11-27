"""A local stand-in for Vercel's REST API (api.vercel.com), as far as Strata's Vercel integration
uses it (docs/vercel.md): the code exchange, teams, projects, project environment variables, and
deleting an integration configuration.

Like tests/fake_github.py, a router replaces control_plane.outbound.request: a call to
api.vercel.com (https, private addresses refused, as production makes it) is sent to the local
server over plain http, with the host it was meant for in X-Test-Host. Every request is recorded,
so tests can look at exactly what the platform sent."""
from __future__ import annotations

import itertools
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse, urlsplit

HOSTS = ("api.vercel.com",)


class FakeVercel:
    def __init__(self, client_id: str, client_secret: str, redirect_uri: str):
        self.client_id, self.client_secret, self.redirect_uri = client_id, client_secret, redirect_uri
        self.requests: list[dict] = []
        self.codes: dict[str, dict] = {}       # code -> {configuration, team, user}
        self.tokens: dict[str, dict] = {}      # access token -> {configuration, team, user}
        self.teams: dict[str, dict] = {}       # team id -> {name, slug}
        self.projects: dict[str, dict] = {}    # project id -> {name, team}
        self.env: dict[str, list[dict]] = {}   # project id -> [{id, key, value, type, target, gitBranch, configurationId}]
        self.configurations: dict[str, dict] = {}
        self.fail: list[int] = []              # statuses the next API requests answer
        self.seq = itertools.count(1)
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def _answer(self, code, body=None):
                data = b"" if code == 204 else json.dumps(body if body is not None else {}).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _handle(self):
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n) if n else b""
                u = urlparse(self.path)
                ctype = self.headers.get("Content-Type", "")
                body = None
                if raw and "json" in ctype:
                    body = json.loads(raw)
                elif raw:
                    body = {k: v[0] for k, v in parse_qs(raw.decode()).items()}
                req = {"method": self.command, "host": self.headers.get("X-Test-Host", ""), "path": u.path,
                       "query": {k: v[0] for k, v in parse_qs(u.query).items()},
                       "headers": {k.lower(): v for k, v in self.headers.items()}, "raw": raw, "json": body}
                with outer.lock:
                    outer.requests.append(req)
                    if outer.fail:
                        return self._answer(outer.fail.pop(0), {"error": {"code": "unavailable"}})
                    code, out = outer.handle(req)
                self._answer(code, out)

            do_GET = do_POST = do_PATCH = do_DELETE = _handle

            def log_message(self, *a):
                pass

        self.lock = threading.Lock()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    # ---- the world -----------------------------------------------------------------------------------
    def add_team(self, team_id: str, name: str, slug: str) -> None:
        self.teams[team_id] = {"id": team_id, "name": name, "slug": slug}

    def add_project(self, name: str, team: str | None, pid: str | None = None) -> str:
        pid = pid or f"prj_{secrets.token_hex(8)}"
        self.projects[pid] = {"id": pid, "name": name, "team": team}
        self.env.setdefault(pid, [])
        return pid

    def install(self, team: str | None, user: str = "user_1") -> tuple[str, str]:
        """Someone installs the integration on Vercel: a configuration and a one-time code."""
        cfg = f"icfg_{secrets.token_hex(8)}"
        code = secrets.token_urlsafe(16)
        self.configurations[cfg] = {"team": team, "user": user}
        self.codes[code] = {"configuration": cfg, "team": team, "user": user}
        return cfg, code

    def set_env(self, pid: str, key: str, value: str, target=("production",), branch=None) -> str:
        eid = f"env_{next(self.seq)}"
        self.env[pid].append({"id": eid, "key": key, "value": value, "type": "encrypted", "target": list(target),
                              "gitBranch": branch, "configurationId": None})
        return eid

    def vars(self, pid: str) -> dict:
        return {(e["key"], tuple(e["target"]), e.get("gitBranch")): e for e in self.env.get(pid, [])}

    # ---- the API ---------------------------------------------------------------------------------------
    def _auth(self, req):
        h = req["headers"].get("authorization", "")
        tok = self.tokens.get(h[7:]) if h.startswith("Bearer ") else None
        if tok is None:
            return None, (401, {"error": {"code": "forbidden", "message": "Not authorized"}})
        if (req["query"].get("teamId") or None) != tok["team"] and not req["path"].startswith("/v2/teams/"):
            return None, (403, {"error": {"code": "forbidden", "message": "wrong team"}})
        return tok, None

    def _project(self, tok, pid):
        p = self.projects.get(pid)
        return p if p is not None and p["team"] == tok["team"] else None

    def handle(self, req):
        m, path = req["method"], req["path"]
        if path == "/v2/oauth/access_token" and m == "POST":
            f = req["json"] or {}
            if f.get("client_id") != self.client_id or f.get("client_secret") != self.client_secret \
                    or f.get("redirect_uri") != self.redirect_uri:
                return 400, {"error": "invalid_client"}
            c = self.codes.pop(f.get("code"), None)
            if c is None:
                return 400, {"error": "invalid_grant"}
            token = "vca_" + secrets.token_urlsafe(24)
            self.tokens[token] = c
            return 200, {"token_type": "Bearer", "access_token": token, "installation_id": c["configuration"],
                         "user_id": c["user"], "team_id": c["team"]}
        tok, err = self._auth(req)
        if err:
            return err
        parts = [unquote(p) for p in path.strip("/").split("/")]
        if m == "GET" and parts[:2] == ["v2", "teams"] and len(parts) == 3:
            t = self.teams.get(parts[2])
            return (200, t) if t and parts[2] == tok["team"] else (404, {"error": {"code": "not_found"}})
        if m == "GET" and parts == ["v10", "projects"]:
            rows = [p for p in self.projects.values() if p["team"] == tok["team"]]
            if req["query"].get("search"):
                rows = [p for p in rows if req["query"]["search"].lower() in p["name"].lower()]
            rows.sort(key=lambda p: p["name"])
            limit = int(req["query"].get("limit") or 20)
            start = int(req["query"].get("from") or 0)
            page = rows[start:start + limit]
            nxt = start + limit if start + limit < len(rows) else None
            return 200, {"projects": [{"id": p["id"], "name": p["name"], "framework": "nextjs"} for p in page],
                         "pagination": {"count": len(page), "next": nxt, "prev": None}}
        if m == "GET" and parts[:2] == ["v9", "projects"] and len(parts) == 3:
            p = self._project(tok, parts[2])
            return (200, {"id": p["id"], "name": p["name"]}) if p else (404, {"error": {"code": "not_found"}})
        if parts[:2] in (["v10", "projects"], ["v9", "projects"]) and len(parts) >= 4 and parts[3] == "env":
            p = self._project(tok, parts[2])
            if p is None:
                return 404, {"error": {"code": "not_found"}}
            envs = self.env[p["id"]]
            if m == "GET" and len(parts) == 4:
                return 200, {"envs": [{k: v for k, v in e.items() if k != "value"} for e in envs]}
            if m == "POST" and len(parts) == 4:
                items = req["json"] if isinstance(req["json"], list) else [req["json"]]
                created, failed = [], []
                for it in items:
                    if it.get("type") == "sensitive" and "development" in it.get("target", []):
                        failed.append({"error": {"code": "invalid_target", "key": it["key"],
                                                 "message": "sensitive variables can't target development"}})
                        continue
                    if it.get("gitBranch") and it.get("target") != ["preview"]:
                        failed.append({"error": {"code": "invalid_target", "key": it["key"],
                                                 "message": "gitBranch needs target preview"}})
                        continue
                    same = [e for e in envs if e["key"] == it["key"] and (e.get("gitBranch") or None) ==
                            (it.get("gitBranch") or None) and set(e["target"]) & set(it["target"])]
                    if same and req["query"].get("upsert") != "true":
                        failed.append({"error": {"code": "ENV_ALREADY_EXISTS", "key": it["key"],
                                                 "message": "already exists"}})
                        continue
                    if same:
                        e = same[0]
                        e.update(value=it["value"], type=it["type"], target=list(it["target"]))
                    else:
                        e = {"id": f"env_{next(self.seq)}", "key": it["key"], "value": it["value"],
                             "type": it["type"], "target": list(it["target"]), "gitBranch": it.get("gitBranch"),
                             "configurationId": tok["configuration"], "comment": it.get("comment")}
                        envs.append(e)
                    created.append({k: v for k, v in e.items() if k != "value"})
                return 201, {"created": created, "failed": failed}
            if m == "DELETE" and len(parts) == 5:
                hit = [e for e in envs if e["id"] == parts[4]]
                if not hit:
                    return 404, {"error": {"code": "not_found"}}
                envs.remove(hit[0])
                return 200, {k: v for k, v in hit[0].items() if k != "value"}
        if m == "DELETE" and parts[:3] == ["v1", "integrations", "configuration"] and len(parts) == 4:
            if parts[3] != tok["configuration"]:
                return 404, {"error": {"code": "not_found"}}
            self.configurations.pop(parts[3], None)
            for t in [t for t, v in self.tokens.items() if v["configuration"] == parts[3]]:
                self.tokens.pop(t)
            for pid in self.env:  # Vercel removes the configuration's project env variables with it
                self.env[pid] = [e for e in self.env[pid] if e.get("configurationId") != parts[3]]
            return 204, None
        return 404, {"error": {"code": "not_found", "message": f"no route {m} {path}"}}

    def route(self, real):
        """A replacement for outbound.request that sends Vercel calls here."""
        outer = self

        def request(method, url, *, allow_private=False, headers=None, **kw):
            u = urlsplit(url)
            host = (u.hostname or "").lower()
            if host not in HOSTS:
                return real(method, url, allow_private=allow_private, headers=headers, **kw)
            assert u.scheme == "https" and not allow_private, (u.scheme, allow_private)
            local = outer.url + (u.path or "/") + (f"?{u.query}" if u.query else "")
            hdrs = {**(headers or {}), "X-Test-Host": host}
            if kw.get("data") is not None:
                hdrs["Content-Type"] = "application/x-www-form-urlencoded"
            return real(method, local, allow_private=True, headers=hdrs, **kw)

        return request

    def close(self):
        self.server.shutdown()
        self.server.server_close()
