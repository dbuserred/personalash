"""Each project's signing keys for the tokens its OAuth server issues (access tokens, ID tokens).

ES256 (P-256), one active key per project, made on first use. The private key is a vault secret
(encrypted under the tenant's key, by reference, like the project's HS256 secret); only the public
half is in the table and the project's JWKS. Rotating makes a new active key and retires the old
one, which keeps verifying (it stays in the JWKS) until it is removed, so tokens already issued keep
working until they expire. Verification accepts ES256 only, with a `kid` of this project's keys
(never `none`, never HMAC, so the public key can't be used as an HMAC secret).

The project's existing HS256 user sessions and API keys (strata/tokens.py) are unchanged.
"""
from __future__ import annotations

import json
import secrets
import threading
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from sqlalchemy import select

from ... import clock
from ...models import Project, Secret, StrataOauthKey
from ..oauth.jose import _check_sig, b64d, b64e

ALG = "ES256"
_lock = threading.Lock()
_private: dict[str, object] = {}                      # kid -> private key (this process)
_public: dict[str, tuple[float, float, list]] = {}    # project_id -> (expires, loaded_at, jwks)
PUBLIC_TTL_S = 60
REFRESH_MIN_S = 5


def _jwk(pub, kid: str) -> dict:
    n = pub.public_numbers()
    return {"kty": "EC", "crv": "P-256", "x": b64e(n.x.to_bytes(32, "big")), "y": b64e(n.y.to_bytes(32, "big")),
            "kid": kid, "alg": ALG, "use": "sig"}


def _new_key(db, platform, proj: Project) -> StrataOauthKey:
    from ...crypto import put_secret, secret_ref

    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption()).decode()
    kid = "k_" + secrets.token_hex(8)
    sec = put_secret(db, platform.vault, tenant_id=proj.tenant_id, project_id=proj.id, region=proj.region,
                     name=f"strata-oauth-signing-key:{kid}", value=pem)
    row = StrataOauthKey(kid=kid, tenant_id=proj.tenant_id, project_id=proj.id, alg=ALG,
                         public_jwk=_jwk(key.public_key(), kid), secret_ref=secret_ref(sec), status="active")
    db.add(row)
    db.flush()
    with _lock:
        _private[kid] = key
        _public.pop(proj.id, None)
    return row


def rows(db, project_id: str) -> list[StrataOauthKey]:
    return list(db.scalars(select(StrataOauthKey).where(StrataOauthKey.project_id == project_id)
                           .order_by(StrataOauthKey.created_at)))


def active(db, platform, proj: Project) -> tuple[str, object]:
    """(kid, private key) of the project's active key, made if it has none."""
    row = next((r for r in rows(db, proj.id) if r.status == "active"), None)
    if row is None:
        row = _new_key(db, platform, proj)
        db.commit()
    with _lock:
        key = _private.get(row.kid)
    if key is None:
        from ...crypto import read_secret

        pem = read_secret(db, platform.vault, row.secret_ref, tenant_id=proj.tenant_id)
        key = serialization.load_pem_private_key(pem.encode(), password=None)
        with _lock:
            _private[row.kid] = key
    return row.kid, key


def rotate(db, platform, proj: Project) -> StrataOauthKey:
    """A new active key; the previous one is retired (still verifies until removed)."""
    for r in rows(db, proj.id):
        if r.status == "active":
            r.status, r.retired_at = "retired", clock.now()
    return _new_key(db, platform, proj)


def remove(db, proj: Project, kid: str) -> bool:
    """Remove a retired key: tokens it signed stop working."""
    row = db.get(StrataOauthKey, kid)
    if row is None or row.project_id != proj.id or row.status != "retired":
        return False
    _drop(db, row)
    return True


def _drop(db, row: StrataOauthKey) -> None:
    sid = (row.secret_ref or "").split("/")[-1].split("#")[0]
    sec = db.get(Secret, sid) if sid else None
    if sec is not None and sec.deleted_at is None:
        sec.deleted_at = clock.now()
    db.delete(row)
    with _lock:
        _private.pop(row.kid, None)
        _public.pop(row.project_id, None)


def purge(db, project_id: str) -> None:
    for r in rows(db, project_id):
        _drop(db, r)


def jwks(db, project_id: str) -> list[dict]:
    return [dict(r.public_jwk) for r in rows(db, project_id)]


def forget(project_id: str) -> None:
    with _lock:
        _public.pop(project_id, None)


def public_keys(sessions, project_id: str, *, refresh: bool = False) -> list[dict]:
    """The project's public keys, cached in this process for a minute; reloaded early (at most every
    few seconds) when a token names a key we don't have, so a rotation elsewhere is picked up."""
    now = time.monotonic()
    with _lock:
        hit = _public.get(project_id)
    if hit and hit[0] > now and not (refresh and now - hit[1] >= REFRESH_MIN_S):
        return hit[2]
    with sessions() as db:
        keys = jwks(db, project_id)
    with _lock:
        _public[project_id] = (now + PUBLIC_TTL_S, now, keys)
    return keys


# ---- JWTs ---------------------------------------------------------------------------------------------

def sign(db, platform, proj: Project, claims: dict, *, typ: str = "JWT") -> str:
    kid, key = active(db, platform, proj)
    head = b64e(json.dumps({"alg": ALG, "kid": kid, "typ": typ}, separators=(",", ":")).encode())
    body = b64e(json.dumps(claims, separators=(",", ":")).encode())
    r, s = decode_dss_signature(key.sign(f"{head}.{body}".encode(), ec.ECDSA(hashes.SHA256())))
    return f"{head}.{body}.{b64e(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


def header(token: str) -> dict | None:
    try:
        h = json.loads(b64d(str(token).split(".")[0]))
    except (ValueError, IndexError, json.JSONDecodeError, UnicodeDecodeError):
        return None
    return h if isinstance(h, dict) else None


def looks_issued(token: str | None) -> bool:
    """Whether a bearer token is (claims to be) one this server issued: an ES256 JWT with a kid.
    The project's own keys and sessions are HS256, so the two never overlap."""
    if not token or token.count(".") != 2:
        return False
    h = header(token)
    return bool(h and h.get("alg") == ALG and isinstance(h.get("kid"), str))


def verify(token: str, keys_for) -> dict | None:
    """The claims of `token` if its signature is valid under one of the project's keys; None
    otherwise. `keys_for(refresh)` returns the project's JWKS. Expiry and the rest are the caller's."""
    try:
        h64, p64, s64 = str(token).split(".")
        head, claims, sig = json.loads(b64d(h64)), json.loads(b64d(p64)), b64d(s64)
    except (ValueError, json.JSONDecodeError, UnicodeDecodeError):
        return None
    if not isinstance(head, dict) or not isinstance(claims, dict) or head.get("alg") != ALG:
        return None
    kid = head.get("kid")
    if not isinstance(kid, str):
        return None

    def pick(keys):
        return next((k for k in keys if k.get("kid") == kid and k.get("kty") == "EC"), None)

    k = pick(keys_for(False)) or pick(keys_for(True))
    if k is None or not _check_sig(ALG, k, f"{h64}.{p64}".encode(), sig):
        return None
    claims["_typ"] = head.get("typ")
    return claims
