"""Small local servers that stand in for a customer's tools: a webhook receiver / OpenTelemetry
collector, and an SMTP relay."""
from __future__ import annotations

import json
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Receiver:
    """Records every POST. `fail_next` makes the next N requests answer 503."""

    def __init__(self):
        self.requests: list[dict] = []
        self.fail_next = 0
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                if outer.fail_next > 0:
                    outer.fail_next -= 1
                    self.send_response(503)
                    self.end_headers()
                    return
                outer.requests.append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()},
                                       "raw": body, "json": json.loads(body or b"null")})
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b"{}")

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def on(self, path: str) -> list[dict]:
        return [r for r in self.requests if r["path"] == path]

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class Smtp:
    """Just enough SMTP to accept a message: HELO/EHLO, MAIL, RCPT, DATA, QUIT."""

    def __init__(self):
        self.messages: list[dict] = []
        outer = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                def say(line):
                    self.wfile.write((line + "\r\n").encode())

                say("220 test smtp")
                mail = {"from": None, "to": [], "data": ""}
                while True:
                    line = self.rfile.readline().decode(errors="replace").rstrip("\r\n")
                    if not line:
                        return
                    cmd = line.split(" ", 1)[0].upper()
                    if cmd in ("HELO", "EHLO"):
                        say("250 ok")
                    elif cmd == "MAIL":
                        mail["from"] = line.split(":", 1)[1].strip(" <>")
                        say("250 ok")
                    elif cmd == "RCPT":
                        mail["to"].append(line.split(":", 1)[1].strip(" <>"))
                        say("250 ok")
                    elif cmd == "DATA":
                        say("354 end with .")
                        lines = []
                        while True:
                            d = self.rfile.readline().decode(errors="replace")
                            if d.rstrip("\r\n") == ".":
                                break
                            lines.append(d)
                        mail["data"] = "".join(lines)
                        outer.messages.append(dict(mail))
                        mail = {"from": None, "to": [], "data": ""}
                        say("250 queued")
                    elif cmd == "QUIT":
                        say("221 bye")
                        return
                    else:
                        say("250 ok")

        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self.server = Server(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def _b64u(b: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


class FakeIdP:
    """An OIDC provider: discovery, authorize (users are logged in by query parameter), token with
    PKCE and client authentication, and JWKS. `mode` tampers with the next ID token:
    wrong_aud | expired | bad_signature | alg_none | wrong_nonce | unverified_email."""

    def __init__(self, client_id="cp-client", client_secret="cp-secret"):
        import hashlib
        import secrets
        import time
        from urllib.parse import parse_qs, urlencode, urlparse

        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding, rsa

        self.client_id, self.client_secret = client_id, client_secret
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.codes: dict[str, dict] = {}
        self.mode = None
        outer = self

        def sign(claims: dict, alg="RS256") -> str:
            header = {"alg": alg, "kid": "k1", "typ": "JWT"}
            h = _b64u(json.dumps(header).encode())
            p = _b64u(json.dumps(claims).encode())
            if alg == "none":
                return f"{h}.{p}."
            sig = outer.key.sign(f"{h}.{p}".encode(), padding.PKCS1v15(), hashes.SHA256())
            if outer.mode == "bad_signature":
                sig = bytes([sig[0] ^ 1]) + sig[1:]
            return f"{h}.{p}.{_b64u(sig)}"

        class Handler(BaseHTTPRequestHandler):
            def _json(self, code, body):
                raw = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):  # noqa: N802
                u = urlparse(self.path)
                q = {k: v[0] for k, v in parse_qs(u.query).items()}
                if u.path == "/.well-known/openid-configuration":
                    return self._json(200, {"issuer": outer.url, "authorization_endpoint": outer.url + "/authorize",
                                            "token_endpoint": outer.url + "/token", "jwks_uri": outer.url + "/jwks"})
                if u.path == "/jwks":
                    n = outer.key.public_key().public_numbers()
                    return self._json(200, {"keys": [{"kty": "RSA", "kid": "k1", "alg": "RS256", "use": "sig",
                                                      "n": _b64u(n.n.to_bytes(256, "big")),
                                                      "e": _b64u(n.e.to_bytes(3, "big"))}]})
                if u.path == "/authorize":
                    code = secrets.token_urlsafe(16)
                    outer.codes[code] = q
                    self.send_response(302)
                    self.send_header("Location", q["redirect_uri"] + "?" + urlencode({"code": code,
                                                                                       "state": q["state"]}))
                    self.end_headers()
                    return
                self._json(404, {})

            def do_POST(self):  # noqa: N802
                form = {k: v[0] for k, v in parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode()).items()}
                req = outer.codes.pop(form.get("code"), None)
                challenge = _b64u(hashlib.sha256(form.get("code_verifier", "").encode()).digest())
                if req is None or form.get("client_secret") != outer.client_secret or \
                        form.get("client_id") != outer.client_id or challenge != req.get("code_challenge") or \
                        form.get("redirect_uri") != req.get("redirect_uri"):
                    return self._json(400, {"error": "invalid_grant"})
                now = int(time.time())
                claims = {"iss": outer.url, "aud": outer.client_id, "sub": req["sub"], "email": req["email"],
                          "email_verified": outer.mode != "unverified_email", "name": req.get("name", "SSO User"),
                          "nonce": req["nonce"], "iat": now, "exp": now + 300}
                if outer.mode == "no_email_verified":
                    del claims["email_verified"]
                if outer.mode == "wrong_aud":
                    claims["aud"] = "someone-else"
                if outer.mode == "expired":
                    claims["exp"] = now - 3600
                if outer.mode == "wrong_nonce":
                    claims["nonce"] = "x"
                self._json(200, {"id_token": sign(claims, "none" if outer.mode == "alg_none" else "RS256"),
                                 "access_token": "at", "token_type": "Bearer"})

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class FakeGitHub:
    """GitHub's OAuth web flow and the two user endpoints sign-in needs."""

    def __init__(self, client_id="gh-client", client_secret="gh-secret"):
        import hashlib
        import secrets
        from urllib.parse import parse_qs, urlencode, urlparse

        self.client_id, self.client_secret = client_id, client_secret
        self.users: dict[str, dict] = {}  # access token -> user
        self.codes: dict[str, dict] = {}
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def _json(self, code, body):
                raw = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):  # noqa: N802
                u = urlparse(self.path)
                q = {k: v[0] for k, v in parse_qs(u.query).items()}
                if u.path == "/login/oauth/authorize":
                    code = secrets.token_urlsafe(16)
                    outer.codes[code] = q
                    self.send_response(302)
                    self.send_header("Location", q["redirect_uri"] + "?" + urlencode({"code": code,
                                                                                       "state": q["state"]}))
                    self.end_headers()
                    return
                user = outer.users.get(self.headers.get("Authorization", "")[7:])
                if user is None:
                    return self._json(401, {})
                if u.path == "/user":
                    return self._json(200, {"id": user["id"], "login": user["login"], "name": user.get("name")})
                if u.path == "/user/emails":
                    return self._json(200, user["emails"])
                self._json(404, {})

            def do_POST(self):  # noqa: N802
                form = {k: v[0] for k, v in parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode()).items()}
                req = outer.codes.pop(form.get("code"), None)
                challenge = _b64u(hashlib.sha256(form.get("code_verifier", "").encode()).digest())
                if req is None or form.get("client_secret") != outer.client_secret or \
                        challenge != req.get("code_challenge"):
                    return self._json(200, {"error": "bad_verification_code"})
                token = secrets.token_urlsafe(16)
                outer.users[token] = req["user"]
                self._json(200, {"access_token": token, "token_type": "bearer"})

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class FakeVaultTransit:
    """Vault's Transit engine, enough of it: encrypt and decrypt with a named key, a token, and the
    ways a customer takes access away. `mode`: None | "revoked" (403, token's policy removed) |
    "deleted" (400, key gone) | "down" (503)."""

    def __init__(self, token="s.customer-token", key_name="cp-tenant"):
        import base64

        from cryptography.fernet import Fernet

        self.token, self.key_name = token, key_name
        self.mode = None
        self.calls: list[str] = []
        f = Fernet(Fernet.generate_key())
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def _json(self, code, body):
                raw = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self):  # noqa: N802
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
                parts = self.path.strip("/").split("/")  # v1, transit, op, key
                outer.calls.append(self.path)
                if outer.mode == "down":
                    return self._json(503, {"errors": ["Vault is sealed"]})
                if self.headers.get("X-Vault-Token") != outer.token or outer.mode == "revoked":
                    return self._json(403, {"errors": ["permission denied"]})
                if len(parts) != 4 or parts[3] != outer.key_name or outer.mode == "deleted":
                    return self._json(400, {"errors": ["encryption key not found"]})
                if parts[2] == "encrypt":
                    ct = f.encrypt(base64.b64decode(body["plaintext"])).decode()
                    return self._json(200, {"data": {"ciphertext": "vault:v1:" + ct}})
                if parts[2] == "decrypt":
                    pt = f.decrypt(body["ciphertext"].removeprefix("vault:v1:").encode())
                    return self._json(200, {"data": {"plaintext": base64.b64encode(pt).decode()}})
                self._json(404, {"errors": ["unsupported path"]})

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class FakeVaultDev:
    """A dev-mode Vault, enough for the demo tour: the admin calls a customer makes (enable Transit,
    create a key, write an ACL policy, issue a token under it) and Transit encrypt/decrypt checked
    against that policy. Rewriting the policy to deny is how the customer takes access away."""

    def __init__(self, root_token="demo-root"):
        import base64
        import re
        import secrets

        from cryptography.fernet import Fernet

        self.root = root_token
        self.mounts: set[str] = set()
        self.keys: dict[tuple[str, str], Fernet] = {}
        self.policies: dict[str, str] = {}
        self.tokens: dict[str, list[str]] = {}
        outer = self
        rule = re.compile(r'path\s+"([^"]+)"\s*\{\s*capabilities\s*=\s*\[([^\]]*)\]')

        def allowed(token: str, path: str) -> bool:
            if token == outer.root:
                return True
            caps: set[str] = set()
            for name in outer.tokens.get(token, []):
                for pattern, cap in rule.findall(outer.policies.get(name, "")):
                    if path == pattern or (pattern.endswith("*") and path.startswith(pattern[:-1])):
                        caps |= {c.strip().strip('"') for c in cap.split(",")}
            return "update" in caps and "deny" not in caps

        class Handler(BaseHTTPRequestHandler):
            def _json(self, code, body=None):
                raw = json.dumps(body).encode() if body is not None else b""
                self.send_response(code)
                if raw:
                    self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_PUT(self):  # noqa: N802
                self.do_POST()

            def do_POST(self):  # noqa: N802
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
                token = self.headers.get("X-Vault-Token", "")
                path = self.path.strip("/").removeprefix("v1/")
                if path.startswith("sys/") or path.startswith("auth/") or "/keys/" in path:
                    if token != outer.root:
                        return self._json(403, {"errors": ["permission denied"]})
                    if path.startswith("sys/mounts/"):
                        mount = path.removeprefix("sys/mounts/")
                        if mount in outer.mounts:
                            return self._json(400, {"errors": [f"path is already in use at {mount}/"]})
                        outer.mounts.add(mount)
                        return self._json(204)
                    if path.startswith("sys/policies/acl/"):
                        outer.policies[path.removeprefix("sys/policies/acl/")] = body["policy"]
                        return self._json(204)
                    if path == "auth/token/create":
                        t = "hvs." + secrets.token_urlsafe(18)
                        outer.tokens[t] = list(body.get("policies", []))
                        return self._json(200, {"auth": {"client_token": t, "policies": body.get("policies", [])}})
                    mount, _, name = path.partition("/keys/")
                    if mount not in outer.mounts:
                        return self._json(404, {"errors": ["no handler for route"]})
                    outer.keys.setdefault((mount, name), Fernet(Fernet.generate_key()))
                    return self._json(204)
                parts = path.split("/")  # mount, op, key
                if len(parts) != 3 or parts[0] not in outer.mounts:
                    return self._json(404, {"errors": ["no handler for route"]})
                if not allowed(token, path):
                    return self._json(403, {"errors": ["1 error occurred:\n\t* permission denied\n\n"]})
                f = outer.keys.get((parts[0], parts[2]))
                if f is None:
                    return self._json(400, {"errors": ["encryption key not found"]})
                if parts[1] == "encrypt":
                    ct = f.encrypt(base64.b64decode(body["plaintext"])).decode()
                    return self._json(200, {"data": {"ciphertext": "vault:v1:" + ct}})
                if parts[1] == "decrypt":
                    pt = f.decrypt(body["ciphertext"].removeprefix("vault:v1:").encode())
                    return self._json(200, {"data": {"plaintext": base64.b64encode(pt).decode()}})
                self._json(404, {"errors": ["unsupported path"]})

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
