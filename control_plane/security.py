from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass

from .models import ROLE_RANK, Role

KEY_SCHEME = "cpk"


def generate_api_key() -> tuple[str, str, str]:
    """Return (plaintext, prefix, sha256-hash). Plaintext format: cpk_<prefix>_<secret>."""
    prefix = secrets.token_hex(6)
    secret = secrets.token_urlsafe(32)
    plaintext = f"{KEY_SCHEME}_{prefix}_{secret}"
    return plaintext, prefix, hash_secret(plaintext)


def hash_secret(plaintext: str) -> str:
    # API keys are high-entropy random strings, so a fast hash is appropriate (no need for bcrypt).
    return hashlib.sha256(plaintext.encode()).hexdigest()


def parse_api_key(token: str) -> str | None:
    """Return the lookup prefix, or None if the token is not shaped like an API key."""
    parts = token.split("_", 2)
    if len(parts) != 3 or parts[0] != KEY_SCHEME or not parts[1] or not parts[2]:
        return None
    return parts[1]


def constant_time_eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


@dataclass(frozen=True)
class Principal:
    """Who is calling. Platform admins have tenant_id=None and may act on any tenant."""

    actor: str
    tenant_id: str | None
    role: Role | None
    is_platform_admin: bool = False

    def can_access_tenant(self, tenant_id: str) -> bool:
        return self.is_platform_admin or self.tenant_id == tenant_id

    def has_role(self, minimum: Role) -> bool:
        if self.is_platform_admin:
            return True
        return self.role is not None and ROLE_RANK[self.role] >= ROLE_RANK[minimum]
