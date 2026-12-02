"""Sign-in (TEN-02): SSO for tenants through their own OIDC identity provider, and Git-provider
sign-up and sign-in for developers.

SSO is the OpenID Connect authorization-code flow with PKCE (S256), a nonce and a single-use
state. The ID token is verified here: RS256 signature against the provider's published keys,
issuer, audience, expiry and nonce, and the email domain against the tenant's allowed domains.
A first sign-in creates the member with the provider's default role, if the tenant allows it.

Git sign-in is GitHub's OAuth web flow (also with state and PKCE). The verified primary email and
the GitHub user ID identify the developer: a first sign-in creates a free tenant, exactly as
email sign-up does; later sign-ins reach the same principal.

Either way the result is an ordinary, short-lived management token (`cpk_…`) for that principal,
and a tenant can require SSO for its members (`policy.enforce_sso`).
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
from datetime import timedelta
from urllib.parse import urlencode

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import clock, errors
from .models import Credential, IdentityProvider, LoginState, Principal, RoleBinding, Tenant, Workspace

STATE_TTL_S = 600
LEEWAY_S = 60
SSO_CREDENTIAL = "sso"
GIT_CREDENTIAL = "git"


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _http():
    import httpx

    return httpx.Client(timeout=10.0, follow_redirects=False)


def discover(issuer: str, allow_private: bool = False) -> dict:
    from .outbound import OutboundFailed, OutboundRefused, request

    try:
        r = request("GET", issuer.rstrip("/") + "/.well-known/openid-configuration", allow_private=allow_private)
    except (OutboundFailed, OutboundRefused) as exc:
        raise errors.InvalidRequest(f"OIDC discovery failed at {issuer}: {exc}",
                                    next_step="Check the issuer URL.") from None
    if r.status_code != 200:
        raise errors.InvalidRequest(f"OIDC discovery failed at {issuer} ({r.status_code})",
                                    next_step="Check the issuer URL.")
    doc = r.json()
    if doc.get("issuer", "").rstrip("/") != issuer.rstrip("/"):
        raise errors.InvalidRequest("the discovery document names a different issuer")
    from .outbound import resolve

    for k in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        if not doc.get(k) or not isinstance(doc[k], str):
            raise errors.InvalidRequest(f"the discovery document has no {k}")
        # The platform calls the token and key endpoints itself, and sends people's browsers to the
        # authorization endpoint: all three are held to the same rule as the issuer.
        try:
            resolve(doc[k], allow_private=allow_private)
        except OutboundRefused as exc:
            raise errors.InvalidRequest(f"the discovery document's {k} is not allowed: {exc}",
                                        next_step="Every endpoint must be a public https URL.") from None
    return doc


def verify_id_token(token: str, *, jwks: dict, issuer: str, audience: str, nonce: str) -> dict:
    """Verify an OIDC ID token. Only RS256 is accepted; `alg: none` and HMAC are refused."""
    try:
        h64, p64, s64 = token.split(".")
        header, claims, sig = json.loads(_b64d(h64)), json.loads(_b64d(p64)), _b64d(s64)
    except (ValueError, json.JSONDecodeError):
        raise errors.Unauthorized("malformed ID token") from None
    if header.get("alg") != "RS256":
        raise errors.Unauthorized(f"ID token algorithm {header.get('alg')!r} is not accepted")
    keys = [k for k in jwks.get("keys", []) if k.get("kty") == "RSA" and
            (header.get("kid") is None or k.get("kid") == header.get("kid"))]
    if not keys:
        raise errors.Unauthorized("no provider key matches the ID token")
    k = keys[0]
    pub = rsa.RSAPublicNumbers(int.from_bytes(_b64d(k["e"]), "big"), int.from_bytes(_b64d(k["n"]), "big")).public_key()
    try:
        pub.verify(sig, f"{h64}.{p64}".encode(), padding.PKCS1v15(), hashes.SHA256())
    except Exception:  # noqa: BLE001 - InvalidSignature and friends
        raise errors.Unauthorized("ID token signature is invalid") from None
    now = clock.now().timestamp()
    aud = claims.get("aud")
    if claims.get("iss", "").rstrip("/") != issuer.rstrip("/"):
        raise errors.Unauthorized("ID token issuer does not match")
    if audience not in (aud if isinstance(aud, list) else [aud]):
        raise errors.Unauthorized("ID token audience does not match")
    if float(claims.get("exp", 0)) < now - LEEWAY_S:
        raise errors.Unauthorized("ID token has expired")
    if float(claims.get("iat", now)) > now + LEEWAY_S:
        raise errors.Unauthorized("ID token is issued in the future")
    if claims.get("nonce") != nonce:
        raise errors.Unauthorized("ID token nonce does not match")
    return claims


def _pkce() -> tuple[str, str]:
    verifier = _b64e(secrets.token_bytes(48))
    return verifier, _b64e(hashlib.sha256(verifier.encode()).digest())


def _new_state(db: Session, *, kind: str, tenant_id: str | None, redirect_uri: str, region: str | None = None):
    verifier, challenge = _pkce()
    st = LoginState(state=secrets.token_urlsafe(32), kind=kind, tenant_id=tenant_id, nonce=secrets.token_urlsafe(24),
                    code_verifier=verifier, redirect_uri=redirect_uri, region=region,
                    expires_at=clock.now() + timedelta(seconds=STATE_TTL_S))
    db.add(st)
    db.flush()
    return st, challenge


def consume_state(db: Session, state: str, kind: str) -> LoginState:
    st = db.get(LoginState, state)
    if st is None or st.kind != kind or st.consumed_at is not None or st.expires_at < clock.now():
        raise errors.Unauthorized("sign-in state is unknown, used or expired", next_step="Start the sign-in again.")
    st.consumed_at = clock.now()
    db.flush()
    return st


def issue_token(db: Session, principal: Principal, source: str, ttl_s: int) -> str:
    from .crypto import new_api_token

    plaintext, prefix, digest = new_api_token()
    db.add(Credential(principal_id=principal.id, tenant_id=principal.tenant_id, name=source, prefix=prefix,
                      secret_hash=digest, expires_at=clock.now() + timedelta(seconds=ttl_s)))
    return plaintext


# ---- SSO (tenants) --------------------------------------------------------------------------------------

def sso_start(db: Session, idp: IdentityProvider, redirect_uri: str) -> dict:
    st, challenge = _new_state(db, kind="sso", tenant_id=idp.tenant_id, redirect_uri=redirect_uri)
    q = {"response_type": "code", "client_id": idp.client_id, "redirect_uri": redirect_uri,
         "scope": "openid email profile", "state": st.state, "nonce": st.nonce, "code_challenge": challenge,
         "code_challenge_method": "S256"}
    return {"authorization_url": f"{idp.authorization_endpoint}?{urlencode(q)}", "state": st.state,
            "expires_in": STATE_TTL_S}


def sso_finish(db: Session, platform, *, state: str, code: str) -> tuple[Principal, str]:
    from .crypto import read_secret

    st = consume_state(db, state, "sso")
    idp = db.scalars(select(IdentityProvider).where(IdentityProvider.tenant_id == st.tenant_id)).first()
    if idp is None or not idp.enabled:
        raise errors.Unauthorized("SSO is not enabled for this tenant")
    secret = read_secret(db, platform.vault, idp.client_secret_ref, tenant_id=idp.tenant_id)
    from .outbound import OutboundFailed, OutboundRefused, request

    allow = platform.settings.allow_private_webhooks
    refused = errors.Unauthorized("the identity provider refused the authorization code",
                                  next_step="Start the sign-in again.")
    try:
        r = request("POST", idp.token_endpoint, allow_private=allow, data={
            "grant_type": "authorization_code", "code": code, "redirect_uri": st.redirect_uri,
            "client_id": idp.client_id, "client_secret": secret, "code_verifier": st.code_verifier})
        tok = r.json() if r.status_code == 200 else {}
        if not isinstance(tok, dict) or "id_token" not in tok:
            raise refused
        jwks = request("GET", idp.jwks_uri, allow_private=allow).json()
    except (OutboundFailed, OutboundRefused, ValueError):
        raise refused from None
    r_json = tok
    claims = verify_id_token(r_json["id_token"], jwks=jwks, issuer=idp.issuer, audience=idp.client_id,
                             nonce=st.nonce)
    email = (claims.get("email") or "").lower()
    if not email or claims.get("email_verified") is False:
        raise errors.Forbidden("the identity provider did not supply a verified email")
    domain = email.rsplit("@", 1)[-1]
    if idp.allowed_domains and domain not in [d.lower() for d in idp.allowed_domains]:
        raise errors.Forbidden(f"{domain} is not an allowed domain for this tenant's SSO",
                               next_step="Sign in with an account in an allowed domain.")
    ext = f"{idp.issuer.rstrip('/')}|{claims['sub']}"
    # This tenant's principal for the subject: one person at a provider several tenants use (one
    # Okta, Entra or Google issuer, each tenant its own client) is a member of each, separately.
    user = db.scalars(select(Principal).where(Principal.tenant_id == idp.tenant_id,
                                              Principal.external_id == ext)).first()
    if user is None:
        user = db.scalars(select(Principal).where(Principal.tenant_id == idp.tenant_id, Principal.kind == "user",
                                                  Principal.email == email, Principal.external_id.is_(None))).first()
        if user is not None:
            # Linking an existing member by email takes the provider's explicit word that it
            # verified the address; a missing claim isn't enough (SR-14).
            if claims.get("email_verified") is not True:
                raise errors.Forbidden("the identity provider did not confirm this email is verified, so it "
                                       "can't be linked to an existing member",
                                       next_step="Ask the identity provider administrator to release "
                                                 "email_verified.")
            user.external_id, user.auth_source = ext, "sso"  # link an invited member on first sign-in
    if user is None:
        if not idp.jit:
            raise errors.Forbidden("you are not a member of this tenant",
                                   next_step="Ask a tenant administrator to invite you.")
        user = _member(db, idp.tenant_id, email=email, name=claims.get("name") or email, role=idp.default_role,
                       auth_source="sso", external_id=ext)
    if user.tenant_id != idp.tenant_id or user.status != "active":
        raise errors.Forbidden("this account cannot sign in to this tenant")
    return user, issue_token(db, user, SSO_CREDENTIAL, platform.settings.session_token_ttl_s)


def _member(db: Session, tenant_id: str, *, email: str, name: str, role: str, auth_source: str,
            external_id: str) -> Principal:
    user = Principal(tenant_id=tenant_id, kind="user", name=name[:200], email=email, auth_source=auth_source,
                     external_id=external_id)
    db.add(user)
    db.flush()
    db.add(RoleBinding(tenant_id=tenant_id, principal_id=user.id, scope_type="tenant", scope_id=tenant_id, role=role,
                       granted_by="sso"))
    ws = Workspace(tenant_id=tenant_id, name=f"default-{user.id[-6:]}", owner_id=user.id, is_default=True)
    db.add(ws)
    db.flush()
    db.add(RoleBinding(tenant_id=tenant_id, principal_id=user.id, scope_type="workspace", scope_id=ws.id,
                       role="owner", granted_by="sso"))
    return user


def sso_required(db: Session, principal: Principal, cred: Credential) -> bool:
    """With `enforce_sso`, members sign in through SSO. Owners keep their tokens as break-glass."""
    if principal.kind != "user" or principal.tenant_id is None:
        return False
    t = db.get(Tenant, principal.tenant_id)
    if not (t and t.policy.get("enforce_sso")) or cred.name == SSO_CREDENTIAL:
        return False
    rb = db.scalars(select(RoleBinding).where(RoleBinding.principal_id == principal.id,
                                              RoleBinding.scope_type == "tenant",
                                              RoleBinding.scope_id == t.id)).first()
    return not (rb and rb.role == "owner")


def idp_view(idp: IdentityProvider) -> dict:
    return {"id": idp.id, "tenant_id": idp.tenant_id, "issuer": idp.issuer, "client_id": idp.client_id,
            "authorization_endpoint": idp.authorization_endpoint, "allowed_domains": idp.allowed_domains,
            "default_role": idp.default_role, "jit": idp.jit, "enabled": idp.enabled}


# ---- Git-provider sign-in (developers) ---------------------------------------------------------------------

def git_start(db: Session, settings, redirect_uri: str, region: str | None) -> dict:
    if not settings.github_client_id:
        raise errors.Unsupported("Git sign-in is not configured (CP_GITHUB_CLIENT_ID)")
    st, challenge = _new_state(db, kind="git", tenant_id=None, redirect_uri=redirect_uri, region=region)
    q = {"client_id": settings.github_client_id, "redirect_uri": redirect_uri, "scope": "read:user user:email",
         "state": st.state, "code_challenge": challenge, "code_challenge_method": "S256", "allow_signup": "true"}
    return {"authorization_url": f"{settings.github_oauth_url.rstrip('/')}/login/oauth/authorize?{urlencode(q)}",
            "state": st.state, "expires_in": STATE_TTL_S}


def git_identity(settings, st: LoginState, code: str) -> dict:
    with _http() as c:
        r = c.post(f"{settings.github_oauth_url.rstrip('/')}/login/oauth/access_token",
                   data={"client_id": settings.github_client_id, "client_secret": settings.github_client_secret,
                         "code": code, "redirect_uri": st.redirect_uri, "code_verifier": st.code_verifier},
                   headers={"Accept": "application/json"})
        token = r.json().get("access_token") if r.status_code == 200 else None
        if not token:
            raise errors.Unauthorized("GitHub refused the authorization code", next_step="Start the sign-in again.")
        h = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}
        user = c.get(f"{settings.github_api_url.rstrip('/')}/user", headers=h).json()
        emails = c.get(f"{settings.github_api_url.rstrip('/')}/user/emails", headers=h).json()
    primary = next((e for e in emails if e.get("primary") and e.get("verified")), None)
    if primary is None:
        raise errors.Forbidden("your GitHub account has no verified primary email",
                               next_step="Verify an email on GitHub, then sign in again.")
    return {"id": user["id"], "login": user.get("login"), "name": user.get("name") or user.get("login"),
            "email": primary["email"].lower()}
