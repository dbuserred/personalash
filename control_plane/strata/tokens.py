"""Passwords and signed tokens for Strata.

Passwords are hashed with scrypt (a random salt per password). API keys and end users' access
tokens are JWTs (HS256) signed with the project's secret, so a client library can read their
claims; the server checks the signature and expiry on every request.

scrypt's cost. New hashes use N=2^17, r=8, p=1: OWASP's Password Storage Cheat Sheet minimum.
That is 128 * N * r = 128 MiB of memory and about 0.37 s of one core (2.3 GHz Xeon) per hash,
against 16 MiB and 0.03 s at the N=2^14 used before. hashlib.scrypt releases the GIL, so an API
process's 40 threadpool threads could otherwise run 40 at once: 5 GiB, where an API pod's limit
is 2 GiB shared by two API processes and their analytics runners (deploy/helm values: api.workers,
api.resources). So at most HASH_CONCURRENCY hashes run at a time per process (one: 128 MiB at
worst, below the 640 MiB the old cost could reach uncapped); the others wait their turn, and after
HASH_WAIT_S give up with 429 rather than pile up. One at a time costs no throughput that matters:
the pods request half a core each, so CPU, not the cap, bounds hashes per second (about 2.7 per
process per free core). N=2^16 (64 MiB) was the alternative; with the cap the memory is bounded
either way, so the minimum OWASP names is kept.

Older hashes keep verifying (the parameters are read from the stored string). needs_rehash() says
a stored hash is below the current cost; the console's and the projects' password sign-ins then
store a new hash of the password that just matched.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time

_N, _R, _P = 2 ** 17, 8, 1
# A stored hash asking for more than this is refused (an end user's hash lives in the project's own
# database, which its owner can write: it must not make an API process allocate gigabytes).
_MAX_MEM = 256 * 1024 * 1024
HASH_CONCURRENCY = 1     # scrypt computations at a time per process (see the module's docstring)
HASH_WAIT_S = 10.0       # how long one waits for its turn before the request gets 429
_slots = threading.BoundedSemaphore(HASH_CONCURRENCY)


def _mem(n: int, r: int, p: int) -> int:
    """What OpenSSL's scrypt allocates (V: 128*r*(N+2), B: 128*r*p), plus slack."""
    return 128 * r * (n + 2) + 128 * r * p + (1 << 20)


def _scrypt(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    if n < 2 or n & (n - 1) or r < 1 or p < 1 or _mem(n, r, p) > _MAX_MEM:
        raise ValueError("unsupported scrypt parameters")
    if not _slots.acquire(timeout=HASH_WAIT_S):
        from .. import errors

        raise errors.Throttled("too many sign-ins at once", retry_after=1, next_step="Try again in a moment.")
    try:
        return hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p, dklen=32, maxmem=_mem(n, r, p))
    finally:
        _slots.release()


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = _scrypt(password, salt, _N, _R, _P)
    return f"scrypt${_N}${_R}${_P}${salt.hex()}${digest.hex()}"


def _params(stored: str | None) -> tuple[int, int, int, bytes, str]:
    kind, n, r, p, salt, digest = (stored or "").split("$")
    if kind != "scrypt":
        raise ValueError("not an scrypt hash")
    return int(n), int(r), int(p), bytes.fromhex(salt), digest


def check_password(password: str, stored: str | None) -> bool:
    try:
        n, r, p, salt, digest = _params(stored)
        got = _scrypt(password, salt, n, r, p)
        return hmac.compare_digest(got.hex(), digest)
    except (ValueError, TypeError):
        # Unknown format: still spend the time a real check takes, so timing says nothing.
        _scrypt(password, b"0" * 16, _N, _R, _P)
        return False


def needs_rehash(stored: str | None) -> bool:
    """True for an scrypt hash made with less than the current cost: after check_password says the
    password matches, store hash_password(password) in its place. False for anything else (the
    markers of accounts without a password, such as "google$", are never replaced)."""
    try:
        n, r, p, _salt, _digest = _params(stored)
    except (ValueError, TypeError):
        return False
    return n < _N or r < _R or p < _P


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
