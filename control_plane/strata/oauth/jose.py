"""ID tokens, provider keys and discovery, for strata/oauth.

  * verify_id_token: only the algorithms a provider is allowed (RS256 and ES256 at most; never
    `none` or HMAC, so a provider's public key can't be used as an HMAC secret: TM-OAUTH-5). The key
    must be of the algorithm's type and match the token's `kid`. Then iss (exact), aud (contains the
    client ID; with several audiences `azp` must be the client ID), exp and iat (60 s leeway), and the
    nonce sent with this sign-in (constant time).
  * Provider keys (JWKS) and discovery documents are fetched through control_plane/outbound.py (https,
    public addresses only, no redirects, bounded) and cached in this process: keys for an hour, refetched
    early (at most once a minute) when a token names a key we don't have, so a provider's key rotation
    works and a flood of bogus `kid`s can't make us hammer the provider.
  * apple_client_secret: Sign in with Apple's client secret is a short JWT signed (ES256) with the
    developer's .p8 key.
"""
from __future__ import annotations

import base64
import hmac
import json
import threading
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

from ... import outbound

LEEWAY_S = 60
JWKS_TTL_S = 3600
JWKS_MIN_REFRESH_S = 60
DISCOVERY_TTL_S = 3600
ALLOWED_ALGS = frozenset({"RS256", "ES256"})

_lock = threading.Lock()
_jwks: dict[str, tuple[float, float, list]] = {}       # url -> (expires, fetched, keys)
_discovery: dict[str, tuple[float, dict]] = {}         # issuer -> (expires, document)


class TokenInvalid(Exception):
    """The ID token isn't acceptable. The message is safe to show (it names no key or claim value)."""


class ProviderUnavailable(Exception):
    """The provider couldn't be reached or answered something unusable."""


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def clear_caches() -> None:
    with _lock:
        _jwks.clear()
        _discovery.clear()


def get_json(url: str, *, allow_private: bool, headers: dict | None = None, what: str = "the provider") -> dict:
    try:
        r = outbound.request("GET", url, allow_private=allow_private, headers={"Accept": "application/json",
                                                                               **(headers or {})}, timeout=10.0)
    except outbound.OutboundRefused as exc:
        raise ProviderUnavailable(f"{what}'s address is refused ({exc})") from None
    except outbound.OutboundFailed as exc:
        raise ProviderUnavailable(f"{what}: {exc}") from None
    if r.status_code != 200:
        raise ProviderUnavailable(f"{what} answered {r.status_code}")
    try:
        doc = r.json()
    except ValueError:
        raise ProviderUnavailable(f"{what} answered something that isn't JSON") from None
    return doc


def jwks(url: str, *, allow_private: bool, refresh: bool = False) -> list:
    now = time.monotonic()
    with _lock:
        hit = _jwks.get(url)
    if hit and hit[0] > now and not (refresh and now - hit[1] >= JWKS_MIN_REFRESH_S):
        return hit[2]
    doc = get_json(url, allow_private=allow_private, what="the provider's key set")
    keys = [k for k in (doc.get("keys") or []) if isinstance(k, dict)] if isinstance(doc, dict) else []
    with _lock:
        _jwks[url] = (now + JWKS_TTL_S, now, keys)
    return keys


def discover(issuer: str, *, allow_private: bool) -> dict:
    """The issuer's OpenID configuration. Its `issuer` must be the issuer asked for, and every
    endpoint must be https (the platform calls the token, userinfo and key endpoints through
    outbound, which checks each address again on every call)."""
    issuer = issuer.rstrip("/")
    now = time.monotonic()
    with _lock:
        hit = _discovery.get(issuer)
    if hit and hit[0] > now:
        return hit[1]
    doc = get_json(issuer + "/.well-known/openid-configuration", allow_private=allow_private,
                   what="the provider's discovery document")
    if not isinstance(doc, dict) or str(doc.get("issuer") or "").rstrip("/") != issuer:
        raise ProviderUnavailable("the discovery document names a different issuer")
    for k in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        v = doc.get(k)
        if not isinstance(v, str) or not v.startswith(("https://", "http://" if allow_private else "https://")):
            raise ProviderUnavailable(f"the discovery document has no usable {k}")
    if doc.get("userinfo_endpoint") is not None and not str(doc["userinfo_endpoint"]).startswith(
            ("https://", "http://" if allow_private else "https://")):
        doc = {**doc, "userinfo_endpoint": None}
    with _lock:
        _discovery[issuer] = (now + DISCOVERY_TTL_S, doc)
    return doc


def _rsa_key(k: dict):
    return rsa.RSAPublicNumbers(int.from_bytes(b64d(k["e"]), "big"), int.from_bytes(b64d(k["n"]), "big")).public_key()


def _ec_key(k: dict):
    if k.get("crv") != "P-256":
        raise ValueError("curve")
    return ec.EllipticCurvePublicNumbers(int.from_bytes(b64d(k["x"]), "big"), int.from_bytes(b64d(k["y"]), "big"),
                                         ec.SECP256R1()).public_key()


def _check_sig(alg: str, k: dict, signed: bytes, sig: bytes) -> bool:
    try:
        if alg == "RS256":
            if k.get("kty") != "RSA":
                return False
            _rsa_key(k).verify(sig, signed, padding.PKCS1v15(), hashes.SHA256())
            return True
        if alg == "ES256":
            if k.get("kty") != "EC" or len(sig) != 64:
                return False
            der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
            _ec_key(k).verify(der, signed, ec.ECDSA(hashes.SHA256()))
            return True
    except (InvalidSignature, ValueError, KeyError, TypeError):
        return False
    return False


def verify_id_token(token: str, *, jwks_uri: str, audience: str, nonce: str | None, issuer_ok,
                    allow_private: bool, algs: frozenset = ALLOWED_ALGS, now: float | None = None) -> dict:
    """The claims of a valid ID token. `issuer_ok(iss, claims)` decides the issuer (exact match for
    most providers; Microsoft's multi-tenant endpoints name the user's tenant)."""
    try:
        h64, p64, s64 = str(token).split(".")
        header, claims, sig = json.loads(b64d(h64)), json.loads(b64d(p64)), b64d(s64)
    except (ValueError, json.JSONDecodeError):
        raise TokenInvalid("the ID token is malformed") from None
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise TokenInvalid("the ID token is malformed")
    alg = header.get("alg")
    if alg not in algs or alg not in ALLOWED_ALGS:
        raise TokenInvalid(f"ID token algorithm {str(alg)[:20]!r} is not accepted")
    kty = "RSA" if alg.startswith("RS") else "EC"
    kid = header.get("kid")

    def candidates(keys):
        return [k for k in keys if k.get("kty") == kty and (kid is None or k.get("kid") == kid)
                and k.get("use", "sig") == "sig"]

    keys = candidates(jwks(jwks_uri, allow_private=allow_private))
    if not keys:
        keys = candidates(jwks(jwks_uri, allow_private=allow_private, refresh=True))  # a rotated key
    signed = f"{h64}.{p64}".encode()
    if not keys or not any(_check_sig(alg, k, signed, sig) for k in keys[:5]):
        raise TokenInvalid("the ID token's signature is invalid")
    now = time.time() if now is None else now
    iss = claims.get("iss")
    if not isinstance(iss, str) or not issuer_ok(iss, claims):
        raise TokenInvalid("the ID token's issuer does not match the provider")
    aud = claims.get("aud")
    auds = aud if isinstance(aud, list) else [aud]
    if audience not in auds:
        raise TokenInvalid("the ID token was issued to another client")
    if len(auds) > 1 and claims.get("azp") != audience:
        raise TokenInvalid("the ID token was issued to another client")
    try:
        exp, iat = float(claims.get("exp")), float(claims.get("iat", now))
    except (TypeError, ValueError):
        raise TokenInvalid("the ID token has no valid expiry") from None
    if exp < now - LEEWAY_S:
        raise TokenInvalid("the ID token has expired")
    if iat > now + LEEWAY_S:
        raise TokenInvalid("the ID token is issued in the future")
    if nonce is not None and not hmac.compare_digest(str(claims.get("nonce") or ""), nonce):
        raise TokenInvalid("the ID token's nonce does not match this sign-in")
    if not isinstance(claims.get("sub"), str) or not claims["sub"]:
        raise TokenInvalid("the ID token names no subject")
    return claims


# ---- Sign in with Apple's client secret --------------------------------------------------------------

def load_p8(pem: str):
    """The .p8 key Apple issues (a PKCS#8 P-256 private key). ValueError if it isn't one."""
    pem = (pem or "").strip()
    if "BEGIN PRIVATE KEY" not in pem:
        raise ValueError("not a PEM private key")
    key = serialization.load_pem_private_key(pem.encode(), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
        raise ValueError("not a P-256 key")
    return key


def es256_jwt(claims: dict, key, kid: str) -> str:
    head = b64e(json.dumps({"alg": "ES256", "kid": kid, "typ": "JWT"}, separators=(",", ":")).encode())
    body = b64e(json.dumps(claims, separators=(",", ":")).encode())
    der = key.sign(f"{head}.{body}".encode(), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    return f"{head}.{body}.{b64e(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


def apple_client_secret(*, p8: str, team_id: str, key_id: str, client_id: str, now: float | None = None) -> str:
    """Five minutes is plenty: it is made for one token request (Apple allows up to six months)."""
    now = int(time.time() if now is None else now)
    return es256_jwt({"iss": team_id, "iat": now, "exp": now + 300, "aud": "https://appleid.apple.com",
                      "sub": client_id}, load_p8(p8), key_id)
