"""Signing in to Strata with an AWS IAM identity (like Vault's AWS IAM auth method).

The client never sends AWS credentials. It signs an `sts:GetCallerIdentity` request with them
(SigV4) and sends the signed request; Strata sends it on to AWS STS, and STS's answer says who
signed it. The steps:

  1. POST /strata/v1/iam/nonce {org_id}            -> a nonce: for that organization, 5 minutes, once
  2. the client signs  POST https://sts.amazonaws.com/  Action=GetCallerIdentity&Version=2011-06-15
     with the header  X-Strata-IAM-Nonce: <nonce>  among the SIGNED headers
  3. POST /strata/v1/iam/login {org_id, method, url, headers, body (base64)}
  4. Strata checks the request (below), sends it to STS, reads Arn / Account / UserId, finds the
     organization's trust binding for that principal, and issues a short-lived token (<= 1 hour)

What is checked, and why (TM-IAM-1 .. TM-IAM-4 in docs/threat-model.md):
  * the URL: https, host sts.amazonaws.com or sts.<real region>.amazonaws.com (aws and
    aws-us-gov partitions), no port, user info, path or query; the method POST; the body exactly
    Action=GetCallerIdentity&Version=2011-06-15. Nothing else is ever sent anywhere (no SSRF).
  * the signature's scope: service sts, the host's own region, the date of X-Amz-Date.
  * X-Strata-IAM-Nonce, host and x-amz-date among SignedHeaders: a signed request can't be replayed
    later or by someone else, and one made for another organization (or another service that asks
    for signed GetCallerIdentity requests) isn't accepted here: the nonce is ours, bound to one
    organization, and used once (it is claimed before the request goes to STS).
  * X-Amz-Date within 5 minutes of now.
  * STS's answer: an assumed-role session (normalized to its role's ARN) or, if the binding allows
    users, an IAM user; root and federated-user sessions are refused.

`send` is the one function that talks to STS; tests replace it with a fake STS that checks the
SigV4 signature for real.
"""
from __future__ import annotations

import base64
import hashlib
import re
import secrets
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, urlsplit

from sqlalchemy import func, select, update

from .. import clock, errors
from ..crypto import sha256

NONCE_HEADER = "x-strata-iam-nonce"
NONCE_TTL = timedelta(minutes=5)
CLOCK_SKEW_S = 300
MAX_TOKEN_TTL_S = 3600
NONCES_PER_MINUTE = 120         # per organization: issuing nonces is unauthenticated
MAX_HEADERS = 30
MAX_HEADER_BYTES = 16 * 1024
MAX_BODY_BYTES = 1024
MAX_RESPONSE_BYTES = 64 * 1024
BODY = {"Action": ["GetCallerIdentity"], "Version": ["2011-06-15"]}
_AUTH = re.compile(r"^AWS4-HMAC-SHA256 Credential=([A-Z0-9]{16,128})/(\d{8})/([a-z0-9-]+)/([a-z0-9]+)/aws4_request,"
                   r"\s*SignedHeaders=([a-z0-9;-]+),\s*Signature=([0-9a-f]{64})$")
_ASSUMED = re.compile(r"^arn:(aws|aws-us-gov):sts::(\d{12}):assumed-role/([\w+=,.@-]{1,64})/([\w+=,.@-]{2,64})$")
_USER = re.compile(r"^arn:(aws|aws-us-gov):iam::(\d{12}):user/((?:[\x21-\x7e]{1,512}/)?)([\w+=,.@-]{1,64})$")


def _regions() -> dict[str, tuple]:
    from ..strata.aws.catalog import REGIONS  # the one list of real regions

    return {"aws": REGIONS["aws"], "aws-us-gov": REGIONS["aws-us-gov"]}


def sts_host_region(host: str) -> str | None:
    """The region an allow-listed STS host signs for, or None if the host isn't allowed."""
    host = (host or "").lower()
    if host == "sts.amazonaws.com":
        return "us-east-1"
    m = re.fullmatch(r"sts\.([a-z0-9-]+)\.amazonaws\.com", host)
    if m and any(m.group(1) in rs for rs in _regions().values()):
        return m.group(1)
    return None


# ---- nonces --------------------------------------------------------------------------------------------

def new_nonce(db, tenant_id: str) -> dict:
    from ..models import IamNonce, Tenant

    t = db.get(Tenant, tenant_id)
    if t is None or t.state in ("offboarding", "deleted"):
        raise errors.NotFound("organization not found")
    now = clock.now()
    db.query(IamNonce).filter(IamNonce.expires_at <= now - timedelta(hours=1)).delete(synchronize_session=False)
    recent = db.scalar(select(func.count()).select_from(IamNonce).where(
        IamNonce.tenant_id == tenant_id, IamNonce.created_at > now - timedelta(minutes=1)))
    if recent >= NONCES_PER_MINUTE:
        raise errors.Throttled("too many sign-in attempts for this organization", retry_after=60)
    nonce = "sin_" + secrets.token_urlsafe(32)
    db.add(IamNonce(nonce_hash=sha256(nonce), tenant_id=tenant_id, expires_at=now + NONCE_TTL))
    db.commit()
    return {"nonce": nonce, "header": "X-Strata-IAM-Nonce", "expires_in_s": int(NONCE_TTL.total_seconds()),
            "org_id": tenant_id, "sts_request": {"method": "POST", "url": "https://sts.amazonaws.com/",
                                                 "body": "Action=GetCallerIdentity&Version=2011-06-15"}}


def _claim_nonce(db, nonce: str, tenant_id: str) -> None:
    from ..models import IamNonce

    now = clock.now()
    res = db.execute(update(IamNonce).where(IamNonce.nonce_hash == sha256(nonce), IamNonce.tenant_id == tenant_id,
                                            IamNonce.used_at.is_(None), IamNonce.expires_at > now)
                     .values(used_at=now).execution_options(synchronize_session=False))
    db.commit()  # claimed before STS sees the request: a second use fails even while the first runs
    if res.rowcount != 1:
        raise errors.Unauthorized("the sign-in nonce is unknown, expired, already used, or for another organization",
                                  next_step="Get a new nonce (POST /strata/v1/iam/nonce) and sign again.")


# ---- the signed request ------------------------------------------------------------------------------------

def _bad(msg: str) -> errors.InvalidRequest:
    return errors.InvalidRequest(f"the signed request isn't accepted: {msg}",
                                 next_step="Sign POST https://sts.amazonaws.com/ Action=GetCallerIdentity&"
                                           "Version=2011-06-15 with X-Strata-IAM-Nonce among the signed headers.")


def check_request(method: str, url: str, headers: dict, body: bytes) -> tuple[str, dict, str]:
    """Validate the client's signed request. Returns (url, headers to send, the nonce)."""
    if str(method).upper() != "POST":
        raise _bad("the method must be POST")
    u = urlsplit(str(url))
    if u.scheme != "https" or u.username or u.password or u.port not in (None, 443) or u.path not in ("", "/") \
            or u.query or u.fragment:
        raise _bad("the URL must be https://sts.amazonaws.com/ (or a regional STS endpoint), nothing else")
    host = (u.hostname or "").lower()
    region = sts_host_region(host)
    if region is None:
        raise _bad(f"{host[:80]!r} isn't an AWS STS endpoint")
    if not isinstance(headers, dict) or len(headers) > MAX_HEADERS:
        raise _bad("headers must be an object of at most 30 headers")
    hs: dict[str, str] = {}
    size = 0
    for k, v in headers.items():
        if not isinstance(k, str) or not isinstance(v, (str, list)):
            raise _bad("header names and values are strings")
        v = ",".join(v) if isinstance(v, list) else v
        if not re.fullmatch(r"[A-Za-z0-9-]{1,64}", k) or "\r" in v or "\n" in v:
            raise _bad("a header name or value has characters headers can't have")
        size += len(k) + len(v)
        if k.lower() in hs:
            raise _bad(f"the header {k} is given twice")
        hs[k.lower()] = v
    if size > MAX_HEADER_BYTES:
        raise _bad("the headers are too large")
    if hs.get("host", host).lower() not in (host, host + ":443"):
        raise _bad("the Host header must be the URL's host")
    hs["host"] = hs.get("host", host)
    ct = hs.get("content-type", "").split(";")[0].strip().lower()
    if ct != "application/x-www-form-urlencoded":
        raise _bad("Content-Type must be application/x-www-form-urlencoded")
    if len(body) > MAX_BODY_BYTES:
        raise _bad("the body is too large")
    try:
        form = parse_qs(body.decode("ascii"), keep_blank_values=True, strict_parsing=True)
    except (UnicodeDecodeError, ValueError):
        raise _bad("the body must be Action=GetCallerIdentity&Version=2011-06-15") from None
    if form != BODY:
        raise _bad("the body must be exactly Action=GetCallerIdentity&Version=2011-06-15")
    m = _AUTH.match(hs.get("authorization", ""))
    if not m:
        raise _bad("the Authorization header isn't a SigV4 (AWS4-HMAC-SHA256) signature")
    _akid, day, sregion, service, signed, _sig = m.groups()
    if service != "sts" or sregion != region:
        raise _bad(f"the signature is for {service} in {sregion}, not sts in {region}")
    signed_set = signed.split(";")
    for need in ("host", "x-amz-date", NONCE_HEADER):
        if need not in signed_set:
            raise _bad(f"{need} must be among the signed headers")
    for h in signed_set:
        if h not in hs:
            raise _bad(f"the signed header {h} is missing")
    try:
        at = datetime.strptime(hs["x-amz-date"], "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
    except ValueError:
        raise _bad("X-Amz-Date isn't a SigV4 date (YYYYMMDDTHHMMSSZ)") from None
    if at.strftime("%Y%m%d") != day:
        raise _bad("the signature's date isn't X-Amz-Date's")
    if abs((clock.now() - at).total_seconds()) > CLOCK_SKEW_S:
        raise _bad("the request was signed more than 5 minutes ago (or in the future)")
    nonce = hs[NONCE_HEADER].strip()
    if not nonce.startswith("sin_") or len(nonce) > 100:
        raise _bad("X-Strata-IAM-Nonce isn't a nonce from POST /strata/v1/iam/nonce")
    # Only what AWS needs goes on: the signed headers and the signature (no cookies, nothing else).
    out = {h: hs[h] for h in signed_set}
    out["authorization"] = hs["authorization"]
    if "x-amz-security-token" in hs:
        out["x-amz-security-token"] = hs["x-amz-security-token"]
    out.setdefault("content-type", hs["content-type"])
    return f"https://{host}/", out, nonce


def send(url: str, headers: dict, body: bytes) -> tuple[int, str]:
    """POST the signed request to STS (the URL is an allow-listed STS endpoint by now). No
    redirects, short timeouts, a bounded answer. Tests replace this."""
    import httpx

    try:
        with httpx.Client(timeout=httpx.Timeout(10.0, connect=5.0), follow_redirects=False) as c:
            with c.stream("POST", url, headers=headers, content=body) as r:
                chunks, n = [], 0
                for chunk in r.iter_bytes():
                    n += len(chunk)
                    if n > MAX_RESPONSE_BYTES:
                        break
                    chunks.append(chunk)
                return r.status_code, b"".join(chunks).decode("utf-8", "replace")
    except httpx.HTTPError:
        raise errors.Unavailable("AWS STS couldn't be reached", retry_after=10) from None


def _tag(xml: str, name: str) -> str | None:
    m = re.search(rf"<{name}>([^<]{{1,400}})</{name}>", xml)
    return m.group(1).strip() if m else None


def parse_identity(status: int, text: str) -> dict:
    if status != 200:
        code = _tag(text, "Code") or str(status)
        raise errors.Unauthorized(f"AWS STS didn't accept the signed request ({code[:60]})",
                                  next_step="Check the AWS credentials you signed with, and sign a fresh request.")
    arn, account, userid = _tag(text, "Arn"), _tag(text, "Account"), _tag(text, "UserId")
    if not (arn and account and userid) or "GetCallerIdentityResult" not in text:
        raise errors.Unauthorized("AWS STS's answer wasn't a GetCallerIdentity result")
    return {"arn": arn, "account": account, "userid": userid}


def normalize(arn: str, account: str) -> dict:
    """The principal: kind (role | user), its ARN as policies see it (aws:PrincipalArn), the
    session or user name (aws:username). An assumed-role session's ARN becomes its role's:
    arn:aws:sts::123456789012:assumed-role/Deploy/ci-42 -> arn:aws:iam::123456789012:role/Deploy
    (GetCallerIdentity doesn't say a role's path, so the role ARN has none)."""
    m = _ASSUMED.match(arn)
    if m:
        part, acct, role, sess = m.groups()
        if acct != account:
            raise errors.Unauthorized("the identity's ARN and account don't agree")
        return {"kind": "role", "arn": f"arn:{part}:iam::{acct}:role/{role}", "username": sess, "account": acct,
                "partition": part, "name": role}
    m = _USER.match(arn)
    if m:
        part, acct, path, name = m.groups()
        if acct != account:
            raise errors.Unauthorized("the identity's ARN and account don't agree")
        return {"kind": "user", "arn": arn, "username": name, "account": acct, "partition": part, "name": name}
    raise errors.Forbidden("only IAM roles (and IAM users, where a binding allows them) can sign in",
                           next_step="Sign with credentials of an IAM role (assume the role first); the root user "
                                     "and federated-user sessions can't sign in.")


def pattern_matches(pattern: str, principal: dict) -> bool:
    """A binding's principal pattern against the normalized ARN. Account, partition and the kind
    (role/ or user/) must match exactly; the name part matches with * and ?, ignoring case (IAM
    role and user names are unique regardless of case, so this can't confuse two principals)."""
    from .policy import glob

    p = pattern.strip()
    m = re.fullmatch(r"arn:(aws|aws-us-gov|\*):iam::(\d{12}):(role|user)/(.+)", p)
    if not m:
        return False
    part, acct, kind, name_pat = m.groups()
    if part not in ("*", principal["partition"]) or acct != principal["account"] or kind != principal["kind"]:
        return False
    subject = principal["arn"].split(f":{kind}/", 1)[1]
    return glob(name_pat.lower(), subject.lower())


def find_binding(db, tenant_id: str, principal: dict, context) -> object:
    from ..models import IamTrustBinding
    from .policy import eval_condition_op

    best, best_len = None, -1
    for b in db.scalars(select(IamTrustBinding).where(IamTrustBinding.tenant_id == tenant_id,
                                                      IamTrustBinding.account_id == principal["account"],
                                                      IamTrustBinding.enabled.is_(True))
                        .order_by(IamTrustBinding.created_at)):
        if principal["kind"] == "user" and not b.allow_users:
            continue
        hits = [p for p in (b.principal_patterns or []) if pattern_matches(p, principal)]
        if not hits:
            continue
        ok = all(eval_condition_op(op, k, v if isinstance(v, list) else [v], context)
                 for op, block in (b.conditions or {}).items() for k, v in (block or {}).items())
        if not ok:
            continue
        n = max(len(p.replace("*", "").replace("?", "")) for p in hits)  # the most specific binding wins
        if n > best_len:
            best, best_len = b, n
    if best is None:
        raise errors.Forbidden("no IAM trust binding of this organization lets this AWS principal sign in",
                               next_step="An owner adds one: Organization, Access, IAM trust bindings.",
                               principal_arn=principal["arn"])
    return best


def login(db, org_id: str, method: str, url: str, headers: dict, body_b64: str, *, source_ip: str | None,
          ttl_s: int | None = None, request_id: str = "") -> dict:
    from ..api.tenancy import _token_for
    from ..authz import Ctx, audit
    from ..crypto import parse_api_token
    from ..models import Credential, IamTokenContext, Principal, Tenant
    from .policy import Context

    t = db.get(Tenant, org_id)
    if t is None or t.state in ("offboarding", "deleted"):
        raise errors.NotFound("organization not found")
    try:
        body = base64.b64decode(str(body_b64 or ""), validate=True)
    except (ValueError, TypeError):
        raise _bad("body must be base64") from None
    send_url, send_headers, nonce = check_request(method, url, headers, body)
    _claim_nonce(db, nonce, org_id)
    status, text = send(send_url, send_headers, body)
    ident = parse_identity(status, text)
    principal = normalize(ident["arn"], ident["account"])
    now = clock.now()
    ctxv = Context({"aws:PrincipalArn": principal["arn"], "aws:PrincipalAccount": principal["account"],
                    "aws:userid": ident["userid"], "aws:username": principal["username"], "aws:SourceIp": source_ip,
                    "aws:CurrentTime": now, "aws:EpochTime": int(now.timestamp())})
    actor = Ctx(principal_id=None, kind="system", tenant_id=org_id, client="iam", request_id=request_id or "-",
                source_ip=source_ip)
    try:
        b = find_binding(db, org_id, principal, ctxv)
    except errors.ControlPlaneError:
        audit(db, actor, "iam.login", decision="deny", policy="iam:no-trust-binding", tenant_id=org_id,
              result="denied", principal_arn=principal["arn"], aws_userid=ident["userid"])
        db.commit()
        raise
    p = db.get(Principal, b.principal_id)
    if p is None or p.status != "active":
        raise errors.Forbidden("this trust binding's identity is disabled")
    ttl = max(60, min(int(ttl_s or MAX_TOKEN_TTL_S), int(b.max_session_s or MAX_TOKEN_TTL_S), MAX_TOKEN_TTL_S))
    for c in db.scalars(select(Credential).where(Credential.principal_id == p.id, Credential.name == "iam",
                                                 Credential.expires_at <= now)):
        db.delete(c)
    token = _token_for(db, p, "iam", ttl_s=ttl)
    db.flush()
    cred = db.scalars(select(Credential).where(Credential.prefix == parse_api_token(token))).first()
    db.add(IamTokenContext(credential_id=cred.id, tenant_id=org_id, source="iam", binding_id=b.id,
                           arn=principal["arn"], account=principal["account"], userid=ident["userid"][:200],
                           username=principal["username"][:200], expires_at=now + timedelta(seconds=ttl)))
    audit(db, Ctx(principal_id=p.id, kind="service", tenant_id=org_id, client="iam", request_id=request_id or "-"),
          "iam.login", tenant_id=org_id, resource_id=b.id, result="ok", principal_arn=principal["arn"],
          aws_userid=ident["userid"][:200], binding=b.name, ttl_s=ttl,
          signed_request_sha256=hashlib.sha256(body + send_headers.get("authorization", "").encode()).hexdigest())
    db.commit()
    return {"token": token, "token_type": "Bearer", "expires_in_s": ttl, "org_id": org_id,
            "principal": {"arn": principal["arn"], "kind": principal["kind"], "account": principal["account"],
                          "userid": ident["userid"], "session_name": principal["username"]},
            "identity": {"principal_id": p.id, "binding_id": b.id, "binding": b.name, "role": b.role,
                         "project_id": b.project_id}}


def note_member_token(db, token: str, tenant_id: str, *, mfa_at, ttl_s: int) -> None:
    """A dashboard org token: record when its session passed two-factor sign-in (None: it didn't),
    for aws:MultiFactorAuthPresent / strata:MfaAge."""
    from ..crypto import parse_api_token
    from ..models import Credential, IamTokenContext

    db.flush()
    cred = db.scalars(select(Credential).where(Credential.prefix == parse_api_token(token))).first()
    if cred is None:
        return
    db.add(IamTokenContext(credential_id=cred.id, tenant_id=tenant_id, source="member", mfa_at=mfa_at,
                           expires_at=clock.now() + timedelta(seconds=ttl_s)))


def purge_expired(db) -> int:
    from ..models import IamNonce, IamTokenContext

    now = clock.now()
    n = db.query(IamTokenContext).filter(IamTokenContext.expires_at <= now - timedelta(days=1)).delete(
        synchronize_session=False)
    n += db.query(IamNonce).filter(IamNonce.expires_at <= now - timedelta(hours=1)).delete(synchronize_session=False)
    return n
