"""A local stand-in for OAuth 2.0 / OpenID Connect providers (Google, GitHub, Discord, Apple, a
custom OIDC issuer with discovery, a custom OAuth 2.0 API), as far as strata/oauth uses them: the
authorization step (`approve`, or a real page for a browser), the token endpoint (client
authentication in the body, HTTP Basic or Apple's ES256 client-secret JWT; PKCE S256 checked),
signed ID tokens (RS256, or ES256), JWKS, discovery and userinfo APIs.

Like tests/fake_github.py, `route` replaces control_plane.outbound.request: a call to one of the
registered provider hosts (https, never a private address, as production makes it) is sent to the
local server over plain http, with the host it was meant for in X-Test-Host. Anything else goes to
the real outbound (which refuses private addresses unless the test allows them). Every request is
recorded."""
from __future__ import annotations

import base64
import hashlib
import html
import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlparse, urlsplit

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature


def b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _int(n: int) -> str:
    return b64(n.to_bytes((n.bit_length() + 7) // 8, "big"))


def new_p8() -> tuple[str, object]:
    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption()).decode()
    return pem, key.public_key()


class FakeProviders:
    def __init__(self):
        self.rsa = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.ec = ec.generate_private_key(ec.SECP256R1())
        self.providers: dict[str, dict] = {}
        self.codes: dict[str, dict] = {}
        self.access: dict[str, dict] = {}
        self.requests: list[dict] = []
        self.tamper = None          # fn(header, claims) -> (header, claims, signer) to forge ID tokens
        self.local_base = None
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, body, ctype="application/json", headers=None):
                data = body if isinstance(body, bytes) else (json.dumps(body).encode() if ctype == "application/json"
                                                             else str(body).encode())
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(data)

            def _handle(self):
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n) if n else b""
                u = urlparse(self.path)
                host = self.headers.get("X-Test-Host") or "local"
                ctype = self.headers.get("Content-Type", "")
                body = {}
                if raw and "json" in ctype:
                    body = json.loads(raw)
                elif raw:
                    body = {k: v[0] for k, v in parse_qs(raw.decode()).items()}
                req = {"method": self.command, "host": host, "path": u.path,
                       "query": {k: v[0] for k, v in parse_qs(u.query).items()},
                       "headers": {k.lower(): v for k, v in self.headers.items()}, "body": body}
                outer.requests.append(req)
                res = outer.handle(req)
                if len(res) == 2:
                    self._send(*res)
                else:
                    self._send(*res)

            do_GET = do_POST = _handle

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    # ---- configuration ------------------------------------------------------------------------------

    def add(self, name, *, client_id, client_secret, token, issuer=None, jwks=None, userinfo=None, auth="post",
            discovery=None, authorize=None, apple=None, alg="RS256", users=None):
        """token/jwks: (host, path); userinfo: {(host, path): fn(user) -> json}; discovery: the issuer
        whose /.well-known/openid-configuration this serves; apple: (team_id, key_id, public key)."""
        self.providers[name] = {"name": name, "client_id": client_id, "client_secret": client_secret, "token": token,
                                "issuer": issuer, "jwks": jwks, "userinfo": userinfo or {}, "auth": auth,
                                "discovery": discovery, "authorize": authorize, "apple": apple, "alg": alg}

    @property
    def hosts(self) -> set:
        out = set()
        for p in self.providers.values():
            for hp in [p["token"], p["jwks"], *p["userinfo"].keys()]:
                if hp:
                    out.add(hp[0])
            if p["discovery"] and p["discovery"].startswith("https://"):
                out.add(urlsplit(p["discovery"]).hostname)
        return out

    # ---- the user approving on the provider's page -------------------------------------------------

    def approve(self, authorize_url: str, user: dict, provider: str) -> dict:
        q = {k: v[0] for k, v in parse_qs(urlsplit(authorize_url).query).items()}
        code = secrets.token_urlsafe(16)
        self.codes[code] = {"provider": provider, "user": user, "client_id": q.get("client_id"),
                            "redirect_uri": q.get("redirect_uri"), "challenge": q.get("code_challenge"),
                            "nonce": q.get("nonce"), "scope": q.get("scope"), "query": q}
        return {"code": code, "state": q.get("state")}

    # ---- tokens ----------------------------------------------------------------------------------

    def id_token(self, p: dict, user: dict, nonce: str | None) -> str:
        now = int(time.time())
        claims = {"iss": p["issuer"], "aud": p["client_id"], "sub": user["sub"], "iat": now, "exp": now + 600,
                  **({"nonce": nonce} if nonce else {})}
        for k in ("email", "email_verified", "name", "picture", "tid", "oid", "xms_edov"):
            if k in user:
                claims[k] = user[k]
        claims.update(user.get("claims") or {})
        header = {"alg": p["alg"], "kid": "ec1" if p["alg"] == "ES256" else "rsa1", "typ": "JWT"}
        signer = None
        if self.tamper:
            header, claims, signer = self.tamper(header, claims)
        h = b64(json.dumps(header).encode())
        c = b64(json.dumps(claims).encode())
        signed = f"{h}.{c}".encode()
        if signer is not None:
            sig = signer(signed)
        elif header.get("alg") == "ES256":
            r, s = decode_dss_signature(self.ec.sign(signed, ec.ECDSA(hashes.SHA256())))
            sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        else:
            sig = self.rsa.sign(signed, padding.PKCS1v15(), hashes.SHA256())
        return f"{h}.{c}.{b64(sig)}"

    def jwks(self) -> dict:
        n = self.rsa.public_key().public_numbers()
        e = self.ec.public_key().public_numbers()
        return {"keys": [{"kty": "RSA", "kid": "rsa1", "use": "sig", "alg": "RS256", "n": _int(n.n), "e": _int(n.e)},
                         {"kty": "EC", "kid": "ec1", "use": "sig", "alg": "ES256", "crv": "P-256",
                          "x": b64(e.x.to_bytes(32, "big")), "y": b64(e.y.to_bytes(32, "big"))}]}

    def _client_ok(self, p: dict, req: dict) -> bool:
        body = req["body"]
        if p["apple"]:
            team, kid, pub = p["apple"]
            try:
                h, c, s = body["client_secret"].split(".")
                header, claims = json.loads(b64d(h)), json.loads(b64d(c))
                sig = b64d(s)
                pub.verify(encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")),
                           f"{h}.{c}".encode(), ec.ECDSA(hashes.SHA256()))
            except Exception:  # noqa: BLE001
                return False
            return (header.get("alg") == "ES256" and header.get("kid") == kid and claims.get("iss") == team
                    and claims.get("sub") == p["client_id"] and claims.get("aud") == "https://appleid.apple.com"
                    and claims.get("exp", 0) > time.time() and body.get("client_id") == p["client_id"])
        if p["auth"] == "basic":
            a = req["headers"].get("authorization", "")
            want = "Basic " + base64.b64encode(f"{p['client_id']}:{p['client_secret']}".encode()).decode()
            return a == want
        return body.get("client_id") == p["client_id"] and body.get("client_secret") == p["client_secret"]

    def handle(self, req: dict):
        host, path, m = req["host"], req["path"], req["method"]
        if host == "local" and path == "/authorize" and m == "GET":
            q = req["query"]
            return 200, ("<!doctype html><title>Fake IdP</title><h1>Sign in to Fake IdP</h1>"
                         f"<p>Client {html.escape(q.get('client_id', ''))} wants to sign you in.</p>"
                         "<form method=post action=/authorize>"
                         + "".join(f"<input type=hidden name={html.escape(k)} value=\"{html.escape(v)}\">"
                                   for k, v in q.items())
                         + "<button id=approve type=submit>Approve</button></form>"), "text/html"
        if host == "local" and path == "/authorize" and m == "POST":
            b = req["body"]
            prov = next(n for n, p in self.providers.items() if p["client_id"] == b.get("client_id"))
            user = self.providers[prov].get("browser_user") or {"sub": "browser-1", "email": "browser@example.com",
                                                                 "email_verified": True, "name": "Browser User"}
            params = self.approve("https://x/?" + urlencode(b), user, prov)
            sep = "&" if "?" in b["redirect_uri"] else "?"
            return 302, b"", "text/plain", {"Location": b["redirect_uri"] + sep + urlencode(params)}
        for name, p in self.providers.items():
            if p["discovery"] and path == "/.well-known/openid-configuration" and \
                    (host == urlsplit(p["discovery"]).hostname or (host == "local" and p["discovery"] == self.url)):
                iss = p["discovery"]
                base = iss
                th, tp = p["token"]
                jh, jp = p["jwks"]
                ui = next(iter(p["userinfo"].keys()), None)
                scheme = lambda h: "http://127.0.0.1:" + str(self.server.server_address[1]) if h == "local" \
                    else f"https://{h}"  # noqa: E731
                return 200, {"issuer": iss, "authorization_endpoint": (p["authorize"] or base + "/authorize"),
                             "token_endpoint": scheme(th) + tp, "jwks_uri": scheme(jh) + jp,
                             **({"userinfo_endpoint": scheme(ui[0]) + ui[1]} if ui else {})}
            if p["jwks"] and (host, path) == tuple(p["jwks"]):
                return 200, self.jwks()
            if (host, path) == tuple(p["token"]) and m == "POST":
                if not self._client_ok(p, req):
                    return 401, {"error": "invalid_client"}
                b = req["body"]
                c = self.codes.pop(b.get("code", ""), None)
                if c is None or c["provider"] != name or b.get("redirect_uri") != c["redirect_uri"]:
                    return 400, {"error": "invalid_grant"}
                if c["challenge"]:
                    v = b.get("code_verifier") or ""
                    if b64(hashlib.sha256(v.encode()).digest()) != c["challenge"]:
                        return 400, {"error": "invalid_grant", "error_description": "PKCE"}
                at = secrets.token_urlsafe(16)
                self.access[at] = {"provider": name, "user": c["user"]}
                out = {"access_token": at, "token_type": "bearer", "expires_in": 3600}
                if p["issuer"]:
                    out["id_token"] = self.id_token(p, c["user"], c["nonce"])
                if p.get("token_extra"):
                    out.update(p["token_extra"](c["user"]))
                return 200, out
            fn = p["userinfo"].get((host, path))
            if fn is not None:
                a = req["headers"].get("authorization", "")
                t = self.access.get(a[7:] if a.startswith("Bearer ") else "")
                if t is None or t["provider"] != name:
                    return 401, {"message": "bad token"}
                return 200, fn(t["user"])
        return 404, {"error": "not_found", "host": host, "path": path}

    def route(self, real):
        outer = self

        def request(method, url, *, allow_private=False, headers=None, **kw):
            u = urlsplit(url)
            host = (u.hostname or "").lower()
            if host not in outer.hosts:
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
