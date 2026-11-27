"""A local stand-in for GitHub (github.com and api.github.com), as far as Strata's GitHub
integration uses it: the OAuth web flow (with PKCE), the App's JWT and installation tokens, user
installations, repositories with commits, branches and pull requests, check runs, issue comments,
and issues (for the GitHub Issues alert channel).

Like tests/vendors.py, a router replaces control_plane.outbound.request: a call to a GitHub host
(https, private addresses refused, as production makes it) is sent to the local server over plain
http, with the host it was meant for in X-Test-Host. Every request is recorded, so tests can look
at exactly what the platform sent."""
from __future__ import annotations

import base64
import hashlib
import itertools
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse, urlsplit

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

HOSTS = ("github.com", "api.github.com", "codeload.github.com")


class Raw:
    """A non-JSON answer (a tarball download, a redirect)."""

    def __init__(self, body: bytes = b"", headers: dict | None = None, content_type: str = "application/octet-stream"):
        self.body, self.headers, self.content_type = body, headers or {}, content_type


def new_app_key() -> tuple[str, object]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption()).decode()
    return pem, key.public_key()


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class FakeGitHub:
    def __init__(self, app_id: str, public_key, client_id: str, client_secret: str):
        self.app_id, self.public_key, self.client_id, self.client_secret = app_id, public_key, client_id, client_secret
        self.requests: list[dict] = []
        self.users: dict[int, dict] = {}            # id -> {login, emails}
        self.codes: dict[str, dict] = {}            # code -> {user, challenge, redirect_uri}
        self.user_tokens: dict[str, int] = {}       # token -> user id
        self.installations: dict[int, dict] = {}    # id -> {account, members, repos, suspended}
        self.repos: dict[int, dict] = {}            # id -> repository
        self.blobs: dict[str, bytes] = {}
        self.tokens: dict[str, dict] = {}           # installation token -> {installation, repository_ids, permissions}
        self.pats: dict[str, int] = {}              # fine-grained token -> repository id (Issues channel)
        self.fail: list[int] = []                   # statuses the next API requests answer
        self.tarballs: dict[str, bytes] = {}        # commit -> a tarball to serve instead of the commit's tree
        self.downloads: dict[str, tuple] = {}       # one-time download token -> (repository, commit)
        self.seq = itertools.count(1000)
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def _answer(self, code, body=None):
                data = json.dumps(body if body is not None else {}).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _handle(self):
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n) if n else b""
                u = urlparse(self.path)
                host = self.headers.get("X-Test-Host", "")
                ctype = self.headers.get("Content-Type", "")
                body = None
                if raw and "json" in ctype:
                    body = json.loads(raw)
                elif raw:
                    body = {k: v[0] for k, v in parse_qs(raw.decode()).items()}
                req = {"method": self.command, "host": host, "path": u.path,
                       "query": {k: v[0] for k, v in parse_qs(u.query).items()},
                       "headers": {k.lower(): v for k, v in self.headers.items()}, "raw": raw, "json": body}
                outer.requests.append(req)
                if outer.fail and host == "api.github.com":
                    return self._answer(outer.fail.pop(0), {"message": "unavailable"})
                code, out = outer.handle(req)
                if isinstance(out, Raw):
                    self.send_response(code)
                    self.send_header("Content-Type", out.content_type)
                    self.send_header("Content-Length", str(len(out.body)))
                    for k, v in out.headers.items():
                        self.send_header(k, v)
                    self.end_headers()
                    self.wfile.write(out.body)
                    return None
                return self._answer(code, out)

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _handle  # noqa: N815

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    # -- set-up helpers ------------------------------------------------------------------------------
    def add_user(self, login: str, email: str | None, verified: bool = True) -> int:
        uid = next(self.seq)
        emails = [{"email": email, "primary": True, "verified": verified}] if email else []
        self.users[uid] = {"login": login, "emails": emails}
        return uid

    def add_repo(self, full_name: str, private: bool = False) -> int:
        rid = next(self.seq)
        self.repos[rid] = {"id": rid, "full_name": full_name, "private": private, "default_branch": "main",
                           "branches": {}, "commits": {}, "pulls": {}, "checks": {}, "comments": {}, "issues": {}}
        return rid

    def repo(self, full_name: str) -> dict:
        return next(r for r in self.repos.values() if r["full_name"] == full_name)

    def install(self, account: str, members: list[int], repos: list[int]) -> int:
        iid = next(self.seq)
        self.installations[iid] = {"account": account, "members": set(members), "repos": list(repos),
                                   "suspended": False}
        return iid

    def commit(self, full_name: str, files: dict[str, str], branch: str | None = "main") -> str:
        """A commit whose tree is exactly `files`; it becomes `branch`'s head (None: no branch)."""
        r = self.repo(full_name)
        sha = secrets.token_hex(20)
        tree = {}
        for path, text in files.items():
            data = text.encode() if isinstance(text, str) else text
            bsha = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()
            self.blobs[bsha] = data
            tree[path] = bsha
        r["commits"][sha] = tree
        if branch:
            r["branches"][branch] = sha
        return sha

    def tarball(self, full_name: str, sha: str) -> bytes:
        """The commit's tree as GitHub's tarball: `<owner>-<repo>-<sha7>/<path>`, gzipped."""
        import io
        import tarfile

        if sha in self.tarballs:
            return self.tarballs[sha]
        tree = self.repo(full_name)["commits"][sha]
        top = full_name.replace("/", "-") + "-" + sha[:7]
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            for path, bsha in sorted(tree.items()):
                data = self.blobs[bsha]
                info = tarfile.TarInfo(f"{top}/{path}")
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
        return buf.getvalue()

    def open_pr(self, full_name: str, number: int, head_sha: str, *, fork_repo_id: int | None = None,
                title: str = "Add orders") -> dict:
        r = self.repo(full_name)
        pr = {"number": number, "state": "open", "title": title, "html_url": f"https://github.com/{full_name}/pull/{number}",
              "head": {"sha": head_sha, "ref": f"feature-{number}", "repo": {"id": fork_repo_id or r["id"]}},
              "base": {"ref": "main", "repo": {"id": r["id"]}}}
        r["pulls"][number] = pr
        return pr

    def authorize(self, url: str, user_id: int) -> tuple[str, str]:
        """The person approves on GitHub: (code, state) for the redirect back."""
        q = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
        assert q["client_id"] == self.client_id
        code = secrets.token_hex(10)
        self.codes[code] = {"user": user_id, "challenge": q.get("code_challenge"),
                            "method": q.get("code_challenge_method"), "redirect_uri": q.get("redirect_uri")}
        return code, q["state"]

    def bodies(self) -> list[bytes]:
        return [r["raw"] for r in self.requests if r["raw"]]

    def on(self, method: str, path_part: str) -> list[dict]:
        return [r for r in self.requests if r["method"] == method and path_part in r["path"]]

    # -- the API ---------------------------------------------------------------------------------------
    def _jwt_ok(self, header: str) -> bool:
        try:
            h64, c64, s64 = header.split(" ", 1)[1].split(".")
            self.public_key.verify(_b64d(s64), f"{h64}.{c64}".encode(), padding.PKCS1v15(), hashes.SHA256())
            head, claims = json.loads(_b64d(h64)), json.loads(_b64d(c64))
        except Exception:  # noqa: BLE001
            return False
        return head.get("alg") == "RS256" and claims.get("iss") == self.app_id and claims["exp"] - claims["iat"] <= 600

    def handle(self, req: dict):  # noqa: C901 - one fake, kept together
        m, p, host, auth = req["method"], req["path"], req["host"], req["headers"].get("authorization", "")
        bearer = auth[7:] if auth.lower().startswith("bearer ") else ""
        body = req["json"] or {}
        if host == "codeload.github.com":
            got = self.downloads.pop(req["query"].get("token", ""), None)
            if got is None:
                return 404, {}
            return 200, Raw(self.tarball(*got), content_type="application/x-gzip")
        if host == "github.com":
            if m == "POST" and p == "/login/oauth/access_token":
                c = self.codes.pop(body.get("code"), None)
                if c is None or body.get("client_id") != self.client_id or body.get("client_secret") != self.client_secret:
                    return 200, {"error": "bad_verification_code"}
                if c["challenge"]:
                    v = body.get("code_verifier") or ""
                    got = base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()
                    if got != c["challenge"]:
                        return 200, {"error": "invalid_grant"}
                token = "ghu_" + secrets.token_hex(16)
                self.user_tokens[token] = c["user"]
                return 200, {"access_token": token, "token_type": "bearer"}
            return 404, {}
        # api.github.com
        if p.startswith("/app/"):
            if not self._jwt_ok(auth):
                return 401, {"message": "bad JWT"}
            parts = p.split("/")  # ['', 'app', 'installations', id, ('access_tokens')]
            inst = self.installations.get(int(parts[3])) if len(parts) > 3 and parts[3].isdigit() else None
            if inst is None:
                return 404, {"message": "Not Found"}
            if m == "GET" and len(parts) == 4:
                return 200, {"id": int(parts[3]), "account": {"login": inst["account"]},
                             "suspended_at": "2026-01-01T00:00:00Z" if inst["suspended"] else None}
            if m == "POST" and p.endswith("/access_tokens"):
                ids = body.get("repository_ids") or inst["repos"]
                if any(i not in inst["repos"] for i in ids):
                    return 422, {"message": "repository not in installation"}
                token = "ghs_" + secrets.token_hex(16)
                self.tokens[token] = {"installation": int(parts[3]), "repository_ids": list(ids),
                                      "permissions": body.get("permissions")}
                from control_plane import clock
                from datetime import timedelta

                exp = (clock.now() + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
                return 201, {"token": token, "expires_at": exp, "permissions": body.get("permissions")}
            return 404, {}
        if p.startswith("/user"):
            uid = self.user_tokens.get(bearer)
            if uid is None:
                return 401, {"message": "Bad credentials"}
            if p == "/user":
                return 200, {"id": uid, "login": self.users[uid]["login"], "name": None}
            if p == "/user/emails":
                return 200, self.users[uid]["emails"]
            mine = {i: x for i, x in self.installations.items() if uid in x["members"]}
            if p == "/user/installations":
                return 200, {"total_count": len(mine), "installations": [{"id": i} for i in mine]}
            parts = p.split("/")  # ['', 'user', 'installations', id, 'repositories']
            if len(parts) == 5 and parts[4] == "repositories" and parts[3].isdigit():
                inst = mine.get(int(parts[3]))
                if inst is None:
                    return 404, {"message": "Not Found"}
                repos = [self.repos[r] for r in inst["repos"]]
                return 200, {"total_count": len(repos), "repositories": [
                    {"id": r["id"], "full_name": r["full_name"], "private": r["private"],
                     "default_branch": r["default_branch"]} for r in repos]}
            return 404, {}
        if p.startswith("/repos/"):
            parts = p.split("/")
            full = unquote(parts[2]) + "/" + unquote(parts[3])
            try:
                r = self.repo(full)
            except StopIteration:
                return 404, {"message": "Not Found"}
            tok = self.tokens.get(bearer)
            pat = self.pats.get(bearer)
            if not ((tok and r["id"] in tok["repository_ids"]) or pat == r["id"]):
                return 404 if not (tok or pat) else 403, {"message": "Resource not accessible by integration"}
            rest = parts[4:]
            q = req["query"]
            if m == "GET" and rest[:1] == ["branches"]:
                sha = r["branches"].get(unquote("/".join(rest[1:])))
                return (200, {"commit": {"sha": sha}}) if sha else (404, {"message": "Branch not found"})
            if m == "GET" and rest[:1] == ["pulls"]:
                pr = r["pulls"].get(int(rest[1]))
                return (200, pr) if pr else (404, {})
            if m == "GET" and rest[:1] == ["contents"]:
                path = unquote("/".join(rest[1:])).strip("/")
                tree = r["commits"].get(q.get("ref"))
                if tree is None:
                    return 404, {}
                entries, dirs = [], set()
                for fp, bsha in tree.items():
                    if not fp.startswith(path + "/"):
                        continue
                    tail = fp[len(path) + 1:]
                    if "/" in tail:
                        dirs.add(tail.split("/")[0])
                    else:
                        entries.append({"type": "file", "name": tail, "path": fp, "sha": bsha,
                                        "size": len(self.blobs[bsha])})
                entries += [{"type": "dir", "name": d, "path": f"{path}/{d}"} for d in sorted(dirs)]
                return (200, entries) if entries else (404, {"message": "Not Found"})
            if m == "GET" and rest[:1] == ["tarball"] and len(rest) == 2:
                if rest[1] not in r["commits"] and rest[1] not in self.tarballs:
                    return 404, {"message": "Not Found"}
                tok = secrets.token_hex(8)
                self.downloads[tok] = (full, rest[1])
                return 302, Raw(headers={"Location": f"https://codeload.github.com/{full}/legacy.tar.gz/{rest[1]}"
                                                     f"?token={tok}"})
            if m == "GET" and rest[:2] == ["git", "blobs"]:
                data = self.blobs.get(rest[2])
                if data is None:
                    return 404, {}
                return 200, {"sha": rest[2], "size": len(data), "encoding": "base64",
                             "content": base64.encodebytes(data).decode()}
            if rest[:1] == ["check-runs"]:
                if m == "POST":
                    cid = next(self.seq)
                    r["checks"][cid] = dict(body)
                    return 201, {"id": cid}
                if m == "PATCH":
                    c = r["checks"].get(int(rest[1]))
                    if c is None:
                        return 404, {}
                    c.update(body)
                    return 200, {"id": int(rest[1])}
            if rest[:1] == ["issues"]:
                if m == "POST" and len(rest) == 3 and rest[2] == "comments":
                    cid = next(self.seq)
                    r["comments"][cid] = {"issue": int(rest[1]), "body": body["body"]}
                    issue = r["issues"].get(int(rest[1]))
                    if issue is not None:
                        issue["comments"].append(body["body"])
                    return 201, {"id": cid}
                if m == "PATCH" and len(rest) == 3 and rest[1] == "comments":
                    c = r["comments"].get(int(rest[2]))
                    if c is None:
                        return 404, {"message": "Not Found"}
                    c["body"] = body["body"]
                    return 200, {"id": int(rest[2])}
                if m == "POST" and len(rest) == 1:
                    n = next(self.seq)
                    r["issues"][n] = {"number": n, "state": "open", "comments": [], **body}
                    return 201, {"number": n, "html_url": f"https://github.com/{full}/issues/{n}", "id": n + 1}
                if m == "GET" and len(rest) == 1:
                    label = q.get("labels", "")
                    hits = [i for i in r["issues"].values() if label in (i.get("labels") or [])]
                    return 200, [{"number": i["number"], "html_url": f"https://github.com/{full}/issues/{i['number']}"}
                                 for i in hits][:1]
                if m == "PATCH" and len(rest) == 2:
                    issue = r["issues"].get(int(rest[1]))
                    if issue is None:
                        return 404, {}
                    issue.update(body)
                    return 200, {"number": issue["number"]}
            return 404, {}
        return 404, {}

    def route(self, real):
        """A replacement for outbound.request that sends GitHub calls here."""
        outer = self

        def request(method, url, *, allow_private=False, headers=None, **kw):
            u = urlsplit(url)
            host = (u.hostname or "").lower()
            if host not in HOSTS:
                return real(method, url, allow_private=allow_private, headers=headers, **kw)
            # What production would do: https only, and never a private address.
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
