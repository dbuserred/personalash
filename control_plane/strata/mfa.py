"""Time-based one-time passwords (RFC 6238) and recovery codes, with the standard library only.

TOTP here is what every authenticator app speaks: HMAC-SHA-1, 6 digits, a 30-second step, and
one step of drift either way. A code is accepted for a step later than the last one accepted
(`last_step`), so a code that was seen (over a shoulder, in a proxy log) can't be used again.

Recovery codes are 10 random characters (50 bits) from Crockford's base32 alphabet, shown once
and kept only as an HMAC under a key derived from the platform's master key: a copy of the
database alone isn't enough to test guesses offline.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
from urllib.parse import quote

DIGITS = 6
PERIOD = 30
DRIFT = 1                      # steps accepted either side of now
SECRET_BYTES = 20              # 160 bits, RFC 4226's recommendation
RECOVERY_CODES = 10
_CROCKFORD = "0123456789abcdefghjkmnpqrstvwxyz"


def new_secret() -> str:
    """A new shared secret, base32 without padding (what authenticator apps accept)."""
    return base64.b32encode(secrets.token_bytes(SECRET_BYTES)).decode().rstrip("=")


def _key(secret_b32: str) -> bytes:
    s = secret_b32.strip().replace(" ", "").upper()
    return base64.b32decode(s + "=" * (-len(s) % 8))


def hotp(key: bytes, counter: int, digits: int = DIGITS, digest=hashlib.sha1) -> str:
    """RFC 4226: HMAC of the counter, dynamically truncated to `digits` decimal digits."""
    mac = hmac.new(key, struct.pack(">Q", counter), digest).digest()
    off = mac[-1] & 0x0F
    n = struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF
    return str(n % (10 ** digits)).zfill(digits)


def step_at(unix_time: float) -> int:
    return int(unix_time // PERIOD)


def totp(secret_b32: str, unix_time: float, digits: int = DIGITS) -> str:
    return hotp(_key(secret_b32), step_at(unix_time), digits)


def match(secret_b32: str, code: str, unix_time: float, last_step: int | None = None) -> int | None:
    """The step `code` is valid for (now, or one step either side), if it is later than
    `last_step`; None otherwise. Every candidate is compared, in constant time."""
    code = normalize_code(code)
    if len(code) != DIGITS or not code.isdigit():
        return None
    key, now = _key(secret_b32), step_at(unix_time)
    found = None
    for step in range(now - DRIFT, now + DRIFT + 1):
        if hmac.compare_digest(hotp(key, step), code) and (last_step is None or step > last_step):
            found = step if found is None else found
    return found


def normalize_code(code: str) -> str:
    return "".join(str(code or "").split()).replace("-", "")


def is_totp_shaped(code: str) -> bool:
    c = normalize_code(code)
    return len(c) == DIGITS and c.isdigit()


def otpauth_uri(secret_b32: str, account: str, issuer: str = "Strata") -> str:
    """The URI authenticator apps read from the QR code (Google Authenticator's Key Uri Format)."""
    label = quote(f"{issuer}:{account}", safe="@:")
    return (f"otpauth://totp/{label}?secret={secret_b32}&issuer={quote(issuer, safe='')}"
            f"&algorithm=SHA1&digits={DIGITS}&period={PERIOD}")


# ---- recovery codes -------------------------------------------------------------------------------------

def new_recovery_codes(n: int = RECOVERY_CODES) -> list[str]:
    out = []
    for _ in range(n):
        raw = "".join(secrets.choice(_CROCKFORD) for _ in range(10))
        out.append(f"{raw[:5]}-{raw[5:]}")
    return out


def normalize_recovery(code: str) -> str:
    """Case, spaces and dashes don't matter; I and L read as 1, O as 0 (Crockford)."""
    c = normalize_code(code).lower().translate(str.maketrans({"i": "1", "l": "1", "o": "0"}))
    return c if len(c) == 10 and all(ch in _CROCKFORD for ch in c) else ""


def recovery_hash(key: str, account_id: str, code: str) -> str:
    return hmac.new(key.encode(), f"{account_id}:{normalize_recovery(code)}".encode(), hashlib.sha256).hexdigest()
