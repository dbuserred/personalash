"""WebAuthn (passkeys) for Strata, on the `webauthn` library (Duo Labs; pinned in pyproject.toml).

Used for project end users (strata/passkeys.py) and console accounts (strata/account_passkeys.py).
What is checked, beyond the library's own checks of the client data and authenticator data:

  * a challenge is 32 random bytes, kept only as its SHA-256 by the caller, single-use and good for
    five minutes; the credential is matched to its challenge through the challenge it signed
    (`client_challenge`), and the caller marks it used before verifying;
  * the RP ID is the caller's (a project's configured domain, or CP_PUBLIC_URL's host), and the
    origin must be one the caller allows (exact origins, never a pattern);
  * attestation "none" is accepted (no vendor attestation is required); the AAGUID is kept so the
    authenticator model can be shown;
  * algorithms: EdDSA, ES256 and RS256;
  * the signature counter must grow when the authenticator keeps one (a counter that goes back means
    a cloned authenticator): such an assertion is refused, and the caller logs it;
  * user verification (PIN, biometrics) is required where the caller says so.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import secrets

from .. import errors

log = logging.getLogger("control_plane.strata")

CHALLENGE_TTL_S = 300
TIMEOUT_MS = 120_000
MAX_CREDENTIAL_JSON = 64 * 1024


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64u(s: str) -> bytes:
    s = str(s or "")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def new_challenge() -> bytes:
    return secrets.token_bytes(32)


def challenge_hash(challenge: bytes) -> str:
    return hashlib.sha256(challenge).hexdigest()


def new_user_handle() -> bytes:
    """A random WebAuthn user handle: 32 bytes, never the user's or account's ID (it is stored on
    the authenticator and returned to any site that asks for a discoverable credential)."""
    return secrets.token_bytes(32)


class PasskeyRejected(errors.Unauthorized):
    """One answer for every failed check: which check failed is logged, never returned."""


def rejected() -> PasskeyRejected:
    return PasskeyRejected("the passkey couldn't be verified",
                           next_step="Try again, or use another passkey or sign-in method.")


def _algs():
    from webauthn.helpers.cose import COSEAlgorithmIdentifier as A

    return [A.EDDSA, A.ECDSA_SHA_256, A.RSASSA_PKCS1_v1_5_SHA_256]


def _uv(required: bool):
    from webauthn.helpers.structs import UserVerificationRequirement as U

    return U.REQUIRED if required else U.PREFERRED


def registration_options(*, rp_id: str, rp_name: str, user_handle: bytes, user_name: str, display_name: str,
                         exclude: list[bytes], require_uv: bool, challenge: bytes) -> dict:
    """PublicKeyCredentialCreationOptions as JSON (what navigator.credentials.create takes once the
    base64url fields are decoded). A discoverable credential (resident key) is required: that is a
    passkey, and what usernameless sign-in needs."""
    from webauthn import generate_registration_options, options_to_json
    from webauthn.helpers.structs import (AttestationConveyancePreference, AuthenticatorSelectionCriteria,
                                          PublicKeyCredentialDescriptor, ResidentKeyRequirement)

    opts = generate_registration_options(
        rp_id=rp_id, rp_name=rp_name[:100] or rp_id, user_id=user_handle, user_name=user_name[:100] or "user",
        user_display_name=display_name[:100] or user_name[:100] or "user", challenge=challenge, timeout=TIMEOUT_MS,
        attestation=AttestationConveyancePreference.NONE,
        authenticator_selection=AuthenticatorSelectionCriteria(resident_key=ResidentKeyRequirement.REQUIRED,
                                                               require_resident_key=True,
                                                               user_verification=_uv(require_uv)),
        exclude_credentials=[PublicKeyCredentialDescriptor(id=c) for c in exclude],
        supported_pub_key_algs=_algs())
    return json.loads(options_to_json(opts))


def authentication_options(*, rp_id: str, allow: list[tuple[bytes, list]], require_uv: bool,
                           challenge: bytes) -> dict:
    """PublicKeyCredentialRequestOptions as JSON. An empty `allow` asks for a discoverable
    credential (usernameless sign-in)."""
    from webauthn import generate_authentication_options, options_to_json
    from webauthn.helpers.structs import AuthenticatorTransport, PublicKeyCredentialDescriptor

    known = {t.value for t in AuthenticatorTransport}
    creds = [PublicKeyCredentialDescriptor(id=c, transports=[AuthenticatorTransport(t) for t in (tr or []) if t in known]
                                           or None) for c, tr in allow]
    opts = generate_authentication_options(rp_id=rp_id, challenge=challenge, timeout=TIMEOUT_MS,
                                           allow_credentials=creds, user_verification=_uv(require_uv))
    return json.loads(options_to_json(opts))


def parse_credential(raw) -> dict:
    """The credential the browser returned (PublicKeyCredential.toJSON(), or the same shape by hand)."""
    if not isinstance(raw, dict) or len(json.dumps(raw)) > MAX_CREDENTIAL_JSON:
        raise errors.InvalidRequest("send the credential the browser returned",
                                    next_step="Pass navigator.credentials' result (PublicKeyCredential.toJSON()).")
    if raw.get("type", "public-key") != "public-key" or not isinstance(raw.get("response"), dict):
        raise errors.InvalidRequest("this isn't a public-key credential")
    return raw


def client_challenge(cred: dict) -> bytes | None:
    """The challenge the authenticator signed, read from clientDataJSON (checked again by verify)."""
    try:
        cd = json.loads(unb64u(cred["response"]["clientDataJSON"]))
        return unb64u(cd["challenge"])
    except (KeyError, TypeError, ValueError):
        return None


def raw_id(cred: dict) -> bytes | None:
    try:
        rid = unb64u(cred.get("rawId") or cred.get("id") or "")
    except (TypeError, ValueError):
        return None
    return rid if 0 < len(rid) <= 1023 else None


def user_handle(cred: dict) -> bytes | None:
    try:
        uh = cred["response"].get("userHandle")
        return unb64u(uh) if uh else None
    except (AttributeError, TypeError, ValueError):
        return None


def transports(cred: dict) -> list[str]:
    t = (cred.get("response") or {}).get("transports") or []
    return [str(x)[:20] for x in t if isinstance(x, str)][:8] if isinstance(t, list) else []


def verify_registration(cred: dict, *, challenge: bytes, rp_id: str, origins: list[str], require_uv: bool) -> dict:
    from webauthn import verify_registration_response
    from webauthn.helpers.exceptions import InvalidCBORData, InvalidRegistrationResponse

    try:
        v = verify_registration_response(credential=cred, expected_challenge=challenge, expected_rp_id=rp_id,
                                         expected_origin=origins, require_user_verification=require_uv,
                                         supported_pub_key_algs=_algs())
    except (InvalidRegistrationResponse, InvalidCBORData, ValueError, KeyError, TypeError) as exc:
        log.info("passkey registration refused: %s", str(exc)[:200])
        raise rejected() from None
    return {"credential_id": v.credential_id, "public_key": v.credential_public_key, "sign_count": v.sign_count,
            "aaguid": str(v.aaguid or "")[:36] or None, "user_verified": bool(v.user_verified),
            "backed_up": bool(getattr(v, "credential_backed_up", False)), "fmt": str(getattr(v.fmt, "value", v.fmt))}


def verify_authentication(cred: dict, *, challenge: bytes, rp_id: str, origins: list[str], public_key: bytes,
                          sign_count: int, require_uv: bool) -> dict:
    from webauthn import verify_authentication_response
    from webauthn.helpers.exceptions import InvalidAuthenticationResponse, InvalidCBORData

    try:
        v = verify_authentication_response(credential=cred, expected_challenge=challenge, expected_rp_id=rp_id,
                                           expected_origin=origins, credential_public_key=public_key,
                                           credential_current_sign_count=int(sign_count or 0),
                                           require_user_verification=require_uv)
    except (InvalidAuthenticationResponse, InvalidCBORData, ValueError, KeyError, TypeError) as exc:
        msg = str(exc)
        if "sign count" in msg.lower():
            log.warning("passkey refused: its signature counter went back (a cloned authenticator?)")
        else:
            log.info("passkey assertion refused: %s", msg[:200])
        raise rejected() from None
    return {"sign_count": v.new_sign_count, "user_verified": bool(v.user_verified),
            "backed_up": bool(getattr(v, "credential_backed_up", False))}
