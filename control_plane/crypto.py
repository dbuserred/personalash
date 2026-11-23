"""Encryption at rest, secret storage, signing keys and tokens (CMP-01, TEN-06)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import secrets as pysecrets
from datetime import timedelta

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import clock, errors
from .models import Secret, SigningKey

log = logging.getLogger(__name__)

API_TOKEN_SCHEME = "cpk"
PUBLISHABLE_SCHEME = "cpp"
SIGNED_SCHEME = "cpt"


class Vault:
    """Encrypts with the platform master key (Teradata-managed keys, CMP-01)."""

    def __init__(self, master_key: str):
        if not master_key:
            master_key = Fernet.generate_key().decode()
            log.warning("CP_MASTER_KEY not set: generated an ephemeral key; encrypted data will "
                        "not survive a restart")
        self.available = True  # HA-06: the regional secret store can be impaired
        raw = master_key.encode() if isinstance(master_key, str) else master_key
        self._f = Fernet(raw)
        self._derive_key = hashlib.sha256(b"cp-derive:" + raw).digest()

    def derive(self, label: str) -> str:
        """A stable secret for `label` (e.g. operation + resource), never stored."""
        return hmac.new(self._derive_key, label.encode(), hashlib.sha256).hexdigest()[:32]

    keyring = None  # customer-managed keys (CMP-02), set by the app

    def encrypt(self, data: bytes) -> bytes:
        return self._f.encrypt(data)

    def decrypt(self, token: bytes) -> bytes:
        if token.startswith(b"CMK1:"):
            if self.keyring is None:
                raise errors.KeyUnavailable("this data is encrypted with a customer-managed key")
            return self.keyring.decrypt(token)
        return self._f.decrypt(token)

    def encrypt_for(self, tenant_id: str | None, data: bytes) -> bytes:
        """Tenant data at rest: under the tenant's own key when it has one (CMP-02), else the
        platform key."""
        if self.keyring is not None and self.keyring.uses_cmk(tenant_id):
            return self.keyring.encrypt(tenant_id, data)
        return self._f.encrypt(data)

    def encrypt_str(self, s: str) -> str:
        return self.encrypt(s.encode()).decode()

    def decrypt_str(self, s: str) -> str:
        return self.decrypt(s.encode()).decode()


# ---- secret store ---------------------------------------------------------------------------

def secret_ref(sec: Secret) -> str:
    return f"secret://{sec.region}/{sec.tenant_id}/{sec.id}#v{sec.version}"


def _secrets_up(vault: Vault) -> None:
    if not vault.available:
        raise errors.Unavailable("the regional secret store is impaired; credential changes fail closed",
                                 retry_after=30, next_step="Retry shortly; running workloads are unaffected.")


def put_secret(db: Session, vault: Vault, *, tenant_id: str, project_id: str | None, region: str,
               name: str, value: str, environment_id: str | None = None) -> Secret:
    _secrets_up(vault)
    sec = Secret(tenant_id=tenant_id, project_id=project_id, region=region, name=name,
                 value_enc=vault.encrypt_str(value), environment_id=environment_id)
    db.add(sec)
    db.flush()
    return sec


def rotate_secret(db: Session, vault: Vault, sec: Secret, value: str) -> Secret:
    _secrets_up(vault)
    sec.value_enc = vault.encrypt_str(value)
    sec.version += 1
    return sec


def read_secret(db: Session, vault: Vault, ref_or_id: str, *, tenant_id: str) -> str:
    _secrets_up(vault)
    sid = ref_or_id.split("/")[-1].split("#")[0]
    sec = db.get(Secret, sid)
    # Deleted secrets, and secrets of another tenant, are indistinguishable from missing ones.
    if sec is None or sec.deleted_at is not None or sec.tenant_id != tenant_id:
        raise errors.NotFound("secret not found")
    return vault.decrypt_str(sec.value_enc)


# ---- opaque API tokens ------------------------------------------------------------------------

def new_api_token() -> tuple[str, str, str]:
    prefix = pysecrets.token_hex(6)
    plaintext = f"{API_TOKEN_SCHEME}_{prefix}_{pysecrets.token_urlsafe(32)}"
    return plaintext, prefix, sha256(plaintext)


def sha256(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def parse_api_token(token: str) -> str | None:
    parts = token.split("_", 2)
    if len(parts) != 3 or parts[0] != API_TOKEN_SCHEME or not parts[1] or not parts[2]:
        return None
    return parts[1]


def new_publishable_key() -> str:
    return f"{PUBLISHABLE_SCHEME}_{pysecrets.token_urlsafe(24)}"


def bearer_is(request, secret: str) -> bool:
    """The request carries `Authorization: Bearer <secret>` (constant-time; never for an empty secret)."""
    given = request.headers.get("authorization", "")
    return bool(secret) and given[:7].lower() == "bearer " and eq(given[7:].strip(), secret)


def dataplane_caller(request) -> bool:
    """Data-plane callers (log shippers, the connection layer) hold CP_DATAPLANE_TOKEN, which can do
    nothing else. Without one configured (local development) the operator token stands in."""
    s = request.app.state.platform.settings
    return bearer_is(request, s.dataplane_token) if s.dataplane_token else bearer_is(request, s.admin_token)


def eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


# ---- signing keys and signed tokens -----------------------------------------------------------

class Signer:
    """HMAC-signed, short-lived tokens with a key id, so keys rotate with overlap.

    Claims follow OAuth token exchange (RFC 8693): `sub` is the person (subject), `act.sub` the
    agent acting for them, `aud` the service the token was issued for.
    """

    def __init__(self, vault: Vault, overlap_s: int):
        self.vault = vault
        self.overlap = timedelta(seconds=overlap_s)

    def _keys(self, db: Session) -> list[SigningKey]:
        return list(db.scalars(select(SigningKey)))

    def active_key(self, db: Session) -> SigningKey:
        key = db.scalars(select(SigningKey).where(SigningKey.active.is_(True),
                                                  SigningKey.revoked_at.is_(None))).first()
        if key is None:
            key = self.rotate(db)
        return key

    def rotate(self, db: Session) -> SigningKey:
        now = clock.now()
        for k in db.scalars(select(SigningKey).where(SigningKey.active.is_(True))):
            k.active = False
            k.verify_until = now + self.overlap  # tokens it signed stay valid until they expire
        key = SigningKey(kid=pysecrets.token_hex(8),
                         secret_enc=self.vault.encrypt_str(pysecrets.token_urlsafe(32)))
        db.add(key)
        db.flush()
        return key

    def revoke(self, db: Session, kid: str) -> None:
        key = db.get(SigningKey, kid)
        if key is None:
            raise errors.NotFound("signing key not found")
        key.revoked_at = clock.now()
        key.active = False

    def sign(self, db: Session, claims: dict, ttl_s: int) -> str:
        key = self.active_key(db)
        now = clock.now()
        body = {**claims, "iat": int(now.timestamp()), "exp": int(now.timestamp()) + ttl_s,
                "jti": pysecrets.token_hex(8)}
        payload = _b64(json.dumps(body, separators=(",", ":"), sort_keys=True).encode())
        mac = hmac.new(self.vault.decrypt_str(key.secret_enc).encode(),
                       f"{key.kid}.{payload}".encode(), hashlib.sha256).digest()
        return f"{SIGNED_SCHEME}.{key.kid}.{payload}.{_b64(mac)}"

    def verify(self, db: Session, token: str, audience: str) -> dict:
        try:
            scheme, kid, payload, sig = token.split(".")
        except ValueError:
            raise errors.Unauthorized("invalid credentials")
        if scheme != SIGNED_SCHEME:
            raise errors.Unauthorized("invalid credentials")
        key = db.get(SigningKey, kid)
        now = clock.now()
        if key is None or key.revoked_at is not None or (
                not key.active and (key.verify_until is None or key.verify_until < now)):
            raise errors.Unauthorized("invalid credentials", next_step="Request a new token.")
        expected = hmac.new(self.vault.decrypt_str(key.secret_enc).encode(),
                            f"{kid}.{payload}".encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(expected, _unb64(sig)):
            raise errors.Unauthorized("invalid credentials")
        claims = json.loads(_unb64(payload))
        if claims.get("exp", 0) < now.timestamp():
            raise errors.Unauthorized("token expired", next_step="Request a new token.")
        if claims.get("aud") != audience:
            # MCP authorization spec: accept only tokens issued for this service.
            raise errors.Unauthorized("token was not issued for this service",
                                      next_step=f"Request a token with audience '{audience}'.")
        return claims


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except Exception:
        raise errors.Unauthorized("invalid credentials")


__all__ = ["Vault", "Signer", "InvalidToken", "put_secret", "rotate_secret", "read_secret",
           "secret_ref", "new_api_token", "parse_api_token", "new_publishable_key", "sha256", "eq"]
