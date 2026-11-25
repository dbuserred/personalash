"""Passwords and signed tokens for Strata.

Passwords are hashed with scrypt (a random salt per password). API keys and end users' access
tokens are JWTs (HS256) signed with the project's secret, so a client library can read their
claims; the server checks the signature and expiry on every request.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time

_N, _R, _P = 2 ** 14, 8, 1


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=_N, r=_R, p=_P, dklen=32)
    return f"scrypt${_N}${_R}${_P}${salt.hex()}${digest.hex()}"


def check_password(password: str, stored: str | None) -> bool:
    try:
        _, n, r, p, salt, digest = (stored or "").split("$")
        got = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p), dklen=32)
        return hmac.compare_digest(got.hex(), digest)
    except (ValueError, TypeError):
        # Unknown format: still spend the time a real check takes, so timing says nothing.
        hashlib.scrypt(password.encode(), salt=b"0" * 16, n=_N, r=_R, p=_P, dklen=32)
        return False


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def sign(claims: dict, secret: str) -> str:
    head = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = _b64(json.dumps(claims, separators=(",", ":")).encode())
    mac = hmac.new(secret.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest()
    return f"{head}.{body}.{_b64(mac)}"


def verify(token: str, secret: str) -> dict | None:
    """The claims of a valid, unexpired token signed with `secret`; None otherwise."""
    try:
        head, body, mac = token.split(".")
        if json.loads(_unb64(head)).get("alg") != "HS256":
            return None
        want = hmac.new(secret.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(want, _unb64(mac)):
            return None
        claims = json.loads(_unb64(body))
    except (ValueError, TypeError, json.JSONDecodeError):
        return None
    if not isinstance(claims, dict) or ("exp" in claims and claims["exp"] < time.time()):
        return None
    return claims


def unverified_claims(token: str) -> dict:
    """The claims without checking anything: only to find which project a token names."""
    try:
        claims = json.loads(_unb64(token.split(".")[1]))
        return claims if isinstance(claims, dict) else {}
    except (ValueError, IndexError, json.JSONDecodeError):
        return {}
