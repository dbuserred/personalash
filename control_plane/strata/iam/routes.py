"""/strata/v1: the console's Organization, Access pages (policies, guardrails, trust bindings, the
simulator), and signing in with AWS IAM (/strata/v1/iam/nonce, /strata/v1/iam/login).

Who may change what (TM-IAM-6): reading is for organization owners and administrators; every change
is for owners only, made by a person (a dashboard session: not an agent, an AWS IAM identity, a
service identity or a delegation), audited, and never to the owner's own identity (attachments,
boundaries, tags, or a policy attached to them): another owner does that. Each route also asks the
IAM enforcement point (iam.read, iam.policy.write, ...), so a Deny on strata:ManagePolicies binds an
owner too; guardrails never limit strata:ManageGuardrails, so no one is locked out.
"""
from __future__ import annotations

import json
import re
from datetime import UTC

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field
from sqlalchemy import select

from ... import clock, errors
from ...api.deps import CTX, DB
from ...iam import catalog as C
from ...iam import enforce as E
from ...iam import managed as M
from ...iam import policy as P
from ...iam.routes import LoginIn, NonceIn
from ...iam.routes import login as _login
from ...iam.routes import nonce as _nonce
from ...models import (
    AuditEvent,
    Credential,
    IamAttachment,
    IamPolicy,
    IamTag,
    IamTrustBinding,
    Principal,
    Project,
    RoleBinding,
    StrataAccount,
    StrataAgentToken,
    StrataMembership,
    StrataOauthClient,
    Workspace,
)

router = APIRouter(prefix="/strata/v1", tags=["strata iam"])

MAX_ATTACHED = 10            # per identity and purpose (IAM: 10 managed policies per role)
MAX_POLICIES = 200           # per organization
MAX_BINDINGS = 50
MAX_TAGS = 50
TARGETS = {"member": ("identity", "boundary"), "agent": ("identity", "boundary"),
           "binding": ("identity", "boundary"), "oauth_client": ("cap",), "org": ("guardrail",)}
_TAG_KEY = re.compile(r"^[A-Za-z0-9 _.:/=+@-]{1,128}$")
_NAME = re.compile(r"^[A-Za-z0-9+=,.@_-]{1,128}$")


# ---- signing in with AWS IAM ------------------------------------------------------------------------------

@router.post("/iam/nonce")
def iam_nonce(body: NonceIn, db: DB):
    """Step 1 of signing in with AWS IAM: a single-use nonce for the organization."""
    return _nonce(body, db)


@router.post("/iam/login")
def iam_login(body: LoginIn, request: Request, db: DB):
    """Step 2: a signed sts:GetCallerIdentity request (with the nonce among its signed headers) for a
    token of at most an hour, for /strata/v1, /v1 and the project MCP server."""
    return _login(body, request, db)


@router.get("/iam/actions")
def iam_actions():
    return C.as_json()


# ---- who may ----------------------------------------------------------------------------------------------

def _guard(db, ctx, tenant_id: str, check: str, *, write: bool) -> None:
    from ...authz import has_tenant_role

    if ctx.tenant_id != tenant_id:
        raise errors.NotFound("organization not found")
    if ctx.kind != "user" or ctx.is_delegated or ctx.environment_id:
        raise errors.Forbidden("only a person signed in to the dashboard can manage access",
                               next_step="Sign in to the dashboard as an organization owner.")
    roles = ("owner",) if write else ("owner", "admin")
    ok = has_tenant_role(db, ctx, tenant_id, roles)
    d = E.decide(db, ctx, check, allowed=ok, level=3 if ok else 0, tenant_id=tenant_id)
    if d is not None and not d.allowed and ok:
        E.refuse(db, ctx, check, d, tenant_id=tenant_id)
    if not ok:
        from ...authz import deny

        deny(db, ctx, check, "iam:owner-required" if write else "iam:admin-required", tenant_id, None, None)
        raise errors.Forbidden("only organization owners can change access policies" if write
                               else "only organization owners and administrators can see access policies",
                               next_step="Ask an organization owner.")


def _audit(db, ctx, action: str, tenant_id: str, **details) -> None:
    from ...authz import audit

    audit(db, ctx, action, tenant_id=tenant_id, result="ok", **details)


def _changed(db, ctx, tenant_id: str, action: str, **details) -> None:
    E.bump(db, tenant_id)
    _audit(db, ctx, action, tenant_id, **details)
    db.commit()


def _findings_error(findings: list[P.Finding], what: str = "policy") -> errors.InvalidRequest:
    errs = [f for f in findings if f.severity == "error"]
    first = errs[0] if errs else None
    where = f" (line {first.line})" if first and first.line else ""
    return errors.InvalidRequest(f"the {what} isn't valid: {first.message if first else 'unknown error'}{where}",
                                 findings=[f.view() for f in findings],
                                 next_step="Fix the errors listed (each with its line), or try the validator.")


def _text(doc) -> str:
    return doc if isinstance(doc, str) else json.dumps(doc, indent=2)


# ---- the overview -----------------------------------------------------------------------------------------

def _policy_view(p: IamPolicy, attached: list) -> dict:
    return {"id": p.id, "name": p.name, "description": p.description, "managed": False, "document": p.document,
            "version": p.version, "updated_at": p.updated_at.isoformat() if p.updated_at else None,
            "attachments": attached}


def _att_view(a: IamAttachment) -> dict:
    return {"id": a.id, "policy_id": a.policy_id, "target_type": a.target_type, "target_id": a.target_id,
            "purpose": a.purpose, "created_at": a.created_at.isoformat() if a.created_at else None}


def _binding_view(b: IamTrustBinding) -> dict:
    return {"id": b.id, "name": b.name, "account_id": b.account_id, "principal_patterns": b.principal_patterns,
            "allow_users": b.allow_users, "principal_id": b.principal_id, "role": b.role, "project_id": b.project_id,
            "max_session_s": b.max_session_s, "conditions": b.conditions or {}, "enabled": b.enabled,
            "created_at": b.created_at.isoformat() if b.created_at else None}


def _identities(db, tenant_id: str) -> dict:
    from ...authz import tenant_role

    members = []
    for m, acc in db.execute(select(StrataMembership, StrataAccount).join(
            StrataAccount, StrataAccount.id == StrataMembership.account_id).where(StrataMembership.tenant_id == tenant_id)):
        members.append({"id": m.principal_id, "name": acc.email, "role": tenant_role(db, m.principal_id, tenant_id) or m.role})
    seen = {x["id"] for x in members}
    for p in db.scalars(select(Principal).where(Principal.tenant_id == tenant_id, Principal.kind == "user",
                                                Principal.status == "active")):
        if p.id not in seen:
            members.append({"id": p.id, "name": p.email or p.name, "role": tenant_role(db, p.id, tenant_id)})
    now = clock.now()
    agents = [{"id": t.agent_id, "token_id": t.id, "name": t.name, "project_id": t.project_id, "mode": t.mode,
               "person_id": t.person_id, "active": t.revoked_at is None and t.expires_at > now}
              for t in db.scalars(select(StrataAgentToken).where(StrataAgentToken.tenant_id == tenant_id)
                                  .order_by(StrataAgentToken.created_at.desc()).limit(200))]
    clients = [{"id": c.id, "name": c.name, "project_id": c.project_id}
               for c in db.scalars(select(StrataOauthClient).where(StrataOauthClient.tenant_id == tenant_id).limit(200))]
    projects = [{"id": p.id, "name": p.name, "region": p.region} for p in db.scalars(
        select(Project).where(Project.tenant_id == tenant_id, Project.deleted_at.is_(None)).order_by(Project.created_at))]
    return {"members": members, "agents": agents, "oauth_clients": clients, "projects": projects}


@router.get("/orgs/{tenant_id}/iam")
def overview(tenant_id: str, db: DB, ctx: CTX):
    _guard(db, ctx, tenant_id, "iam.read", write=False)
    atts = list(db.scalars(select(IamAttachment).where(IamAttachment.tenant_id == tenant_id)
                           .order_by(IamAttachment.created_at)))
    by_policy: dict = {}
    for a in atts:
        by_policy.setdefault(a.policy_id, []).append(_att_view(a))
    pols = [_policy_view(p, by_policy.get(p.id, [])) for p in db.scalars(
        select(IamPolicy).where(IamPolicy.tenant_id == tenant_id).order_by(IamPolicy.name))]
    st = E.state(db, tenant_id) or (0, False)
    tags = [{"target_type": t.target_type, "target_id": t.target_id, "tags": t.tags}
            for t in db.scalars(select(IamTag).where(IamTag.tenant_id == tenant_id))]
    from ...models import Tenant

    t = db.get(Tenant, tenant_id)
    return {"in_force": st[1], "generation": st[0], "me": ctx.principal_id, "region": t.home_region if t else "",
            "managed_policies": [{**v, "attachments": by_policy.get(v["id"], [])} for v in M.views()],
            "policies": pols, "attachments": [_att_view(a) for a in atts],
            "guardrails": [_att_view(a) for a in atts if a.purpose == "guardrail"],
            "bindings": [_binding_view(b) for b in db.scalars(
                select(IamTrustBinding).where(IamTrustBinding.tenant_id == tenant_id).order_by(IamTrustBinding.created_at))],
            "tags": tags, "limits": {"policy_chars": P.MAX_POLICY_CHARS, "attached_per_identity": MAX_ATTACHED,
                                     "statements": P.MAX_STATEMENTS},
            **_identities(db, tenant_id)}


@router.get("/orgs/{tenant_id}/iam/decisions")
def decisions(tenant_id: str, db: DB, ctx: CTX, limit: int = 50):
    """Recent IAM denials (the deciding policy and Sid in `policy`) and changes."""
    _guard(db, ctx, tenant_id, "iam.read", write=False)
    rows = db.scalars(select(AuditEvent).where(AuditEvent.tenant_id == tenant_id,
                                               (AuditEvent.policy.like("iam:%")) | (AuditEvent.action.like("iam.%")))
                      .order_by(AuditEvent.id.desc()).limit(max(1, min(limit, 200))))
    return {"items": [{"at": r.created_at.isoformat() if getattr(r, "created_at", None) else None, "action": r.action,
                       "decision": r.decision, "policy": r.policy, "requester": r.requester_id,
                       "project_id": r.project_id, "result": r.result} for r in rows]}


# ---- validating ---------------------------------------------------------------------------------------------

class ValidateIn(BaseModel):
    document: str | dict = Field(...)
    mode: str = Field(default="identity", pattern=r"^(identity|guardrail|import|aws-session)$")


def validate_doc(text: str, mode: str) -> tuple[dict | None, list[P.Finding]]:
    if mode == "aws-session":
        return P.validate(text, C.aws_catalog(), max_chars=2048)
    return P.validate(text, C.catalog(), kind="guardrail" if mode == "guardrail" else "identity",
                      foreign_ok=mode == "import")


def import_report(text: str) -> dict:
    """The import helper: which statements of a pasted AWS IAM policy apply to Strata."""
    doc, findings = validate_doc(text, "import")
    out = []
    try:
        raw, _, _ = P.parse_json(text)
    except P.JsonError:
        raw = None
    sts = raw.get("Statement") if isinstance(raw, dict) else None
    for i, st in enumerate(sts if isinstance(sts, list) else [sts] if isinstance(sts, dict) else []):
        if not isinstance(st, dict):
            continue
        acts = st.get("Action", st.get("NotAction", []))
        acts = acts if isinstance(acts, list) else [acts]
        strata_acts = [a for a in acts if isinstance(a, str) and (a == "*" or a.lower().startswith("strata:"))]
        other = [a for a in acts if isinstance(a, str) and a not in strata_acts]
        out.append({"index": i, "sid": st.get("Sid"), "effect": st.get("Effect"), "applies": bool(strata_acts),
                    "strata_actions": strata_acts, "ignored_actions": other,
                    "expands_to": sorted({x for a in strata_acts for x in C.catalog().expand(a.split(":", 1)[-1])})[:200]})
    # A Strata-only version of the policy, ready to save.
    keep = []
    if isinstance(sts, (list, dict)):
        for st, rep in zip(sts if isinstance(sts, list) else [sts], out):
            if rep["applies"] and isinstance(st, dict):
                st = dict(st)
                key = "Action" if "Action" in st else "NotAction"
                st[key] = rep["strata_actions"] if len(rep["strata_actions"]) != 1 else rep["strata_actions"][0]
                keep.append(st)
    converted = {"Version": P.VERSION, "Statement": keep} if keep else None
    return {"valid": doc is not None, "findings": [f.view() for f in findings], "statements": out,
            "strata_policy": converted}


@router.post("/orgs/{tenant_id}/iam/validate")
def validate(tenant_id: str, body: ValidateIn, db: DB, ctx: CTX):
    _guard(db, ctx, tenant_id, "iam.read", write=False)
    text = _text(body.document)
    if body.mode == "import":
        return import_report(text)
    doc, findings = validate_doc(text, body.mode)
    return {"valid": doc is not None, "findings": [f.view() for f in findings],
            "chars": P.packed_size(doc) if doc is not None else None}


# ---- policies ------------------------------------------------------------------------------------------------

class PolicyIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=500)
    document: str | dict


class PolicyPatch(BaseModel):
    description: str | None = Field(default=None, max_length=500)
    document: str | dict | None = None


def _attached_to_me(db, ctx, policy_id: str) -> bool:
    return db.scalars(select(IamAttachment).where(IamAttachment.policy_id == policy_id,
                                                  IamAttachment.target_type == "member",
                                                  IamAttachment.target_id == ctx.principal_id)).first() is not None


@router.post("/orgs/{tenant_id}/iam/policies", status_code=201)
def create_policy(tenant_id: str, body: PolicyIn, db: DB, ctx: CTX):
    _guard(db, ctx, tenant_id, "iam.policy.write", write=True)
    if not _NAME.match(body.name) or body.name.startswith("Strata"):
        raise errors.InvalidRequest("a policy name is 1-128 letters, digits and +=,.@_- (and doesn't start with Strata)")
    doc, findings = validate_doc(_text(body.document), "identity")
    if doc is None:
        raise _findings_error(findings)
    if db.scalars(select(IamPolicy).where(IamPolicy.tenant_id == tenant_id, IamPolicy.name == body.name)).first():
        raise errors.Conflict(f"a policy named {body.name} exists")
    n = len(db.scalars(select(IamPolicy.id).where(IamPolicy.tenant_id == tenant_id)).all())
    if n >= MAX_POLICIES:
        raise errors.Conflict(f"an organization has at most {MAX_POLICIES} policies")
    p = IamPolicy(tenant_id=tenant_id, name=body.name, description=body.description, document=doc,
                  created_by=ctx.principal_id)
    db.add(p)
    db.flush()
    _changed(db, ctx, tenant_id, "iam.policy.create", policy_id=p.id, name=p.name)
    return {**_policy_view(p, []), "findings": [f.view() for f in findings]}


def _policy(db, tenant_id: str, policy_id: str) -> IamPolicy:
    p = db.get(IamPolicy, policy_id)
    if p is None or p.tenant_id != tenant_id:
        raise errors.NotFound("policy not found")
    return p


@router.patch("/orgs/{tenant_id}/iam/policies/{policy_id}")
def update_policy(tenant_id: str, policy_id: str, body: PolicyPatch, db: DB, ctx: CTX):
    _guard(db, ctx, tenant_id, "iam.policy.write", write=True)
    p = _policy(db, tenant_id, policy_id)
    if _attached_to_me(db, ctx, p.id):
        raise errors.Forbidden("this policy is attached to you: another owner changes it")
    findings = []
    if body.document is not None:
        doc, findings = validate_doc(_text(body.document), "guardrail" if _is_guardrail(db, p.id) else "identity")
        if doc is None:
            raise _findings_error(findings)
        p.document, p.version = doc, (p.version or 1) + 1
    if body.description is not None:
        p.description = body.description
    _changed(db, ctx, tenant_id, "iam.policy.update", policy_id=p.id, version=p.version)
    return {**_policy_view(p, []), "findings": [f.view() for f in findings]}


def _is_guardrail(db, policy_id: str) -> bool:
    return db.scalars(select(IamAttachment).where(IamAttachment.policy_id == policy_id,
                                                  IamAttachment.purpose == "guardrail")).first() is not None


@router.delete("/orgs/{tenant_id}/iam/policies/{policy_id}")
def delete_policy(tenant_id: str, policy_id: str, db: DB, ctx: CTX):
    _guard(db, ctx, tenant_id, "iam.policy.write", write=True)
    p = _policy(db, tenant_id, policy_id)
    if db.scalars(select(IamAttachment).where(IamAttachment.policy_id == p.id)).first():
        raise errors.Conflict("detach the policy everywhere first", next_step="Its attachments are listed with it.")
    db.delete(p)
    _changed(db, ctx, tenant_id, "iam.policy.delete", policy_id=policy_id, name=p.name)
    return {"deleted": True}


# ---- attachments, guardrails, tags ----------------------------------------------------------------------------

class AttachIn(BaseModel):
    policy_id: str = Field(min_length=1, max_length=64)
    target_type: str = Field(pattern=r"^(member|agent|binding|oauth_client|org)$")
    target_id: str = Field(min_length=1, max_length=64)
    purpose: str = Field(default="identity", pattern=r"^(identity|boundary|cap|guardrail)$")


def _check_target(db, ctx, tenant_id: str, ttype: str, tid: str) -> None:
    ok = False
    if ttype == "org":
        ok = tid == tenant_id
    elif ttype == "member":
        p = db.get(Principal, tid)
        ok = p is not None and p.tenant_id == tenant_id and p.kind in ("user", "service")
        if ok and tid == ctx.principal_id:
            raise errors.Forbidden("you can't change your own access: another owner does that",
                                   next_step="For a rule that binds everyone (you too), use a guardrail.")
    elif ttype == "agent":
        ok = db.scalars(select(StrataAgentToken).where(StrataAgentToken.agent_id == tid,
                                                       StrataAgentToken.tenant_id == tenant_id)).first() is not None \
            or (lambda p: p is not None and p.tenant_id == tenant_id and p.kind == "agent")(db.get(Principal, tid))
    elif ttype == "binding":
        b = db.get(IamTrustBinding, tid)
        ok = b is not None and b.tenant_id == tenant_id
    elif ttype == "oauth_client":
        c = db.get(StrataOauthClient, tid)
        ok = c is not None and c.tenant_id == tenant_id
    if not ok:
        raise errors.NotFound(f"{ttype} not found in this organization")


@router.post("/orgs/{tenant_id}/iam/attachments", status_code=201)
def attach(tenant_id: str, body: AttachIn, db: DB, ctx: CTX):
    check = "iam.guardrail.write" if body.purpose == "guardrail" else "iam.attach"
    _guard(db, ctx, tenant_id, check, write=True)
    if body.purpose not in TARGETS[body.target_type]:
        raise errors.InvalidRequest(f"a {body.target_type} takes {' or '.join(TARGETS[body.target_type])} policies")
    _check_target(db, ctx, tenant_id, body.target_type, body.target_id)
    if M.get(body.policy_id) is None:
        p = _policy(db, tenant_id, body.policy_id)
        if body.purpose == "guardrail":
            doc, findings = validate_doc(_text(p.document), "guardrail")
            if doc is None:
                raise _findings_error(findings, "guardrail")
    n = len(db.scalars(select(IamAttachment.id).where(IamAttachment.tenant_id == tenant_id,
                                                      IamAttachment.target_type == body.target_type,
                                                      IamAttachment.target_id == body.target_id,
                                                      IamAttachment.purpose == body.purpose)).all())
    if n >= MAX_ATTACHED:
        raise errors.Conflict(f"at most {MAX_ATTACHED} {body.purpose} policies on one {body.target_type}")
    if db.scalars(select(IamAttachment).where(IamAttachment.policy_id == body.policy_id,
                                              IamAttachment.target_type == body.target_type,
                                              IamAttachment.target_id == body.target_id,
                                              IamAttachment.purpose == body.purpose)).first():
        raise errors.Conflict("already attached")
    a = IamAttachment(tenant_id=tenant_id, policy_id=body.policy_id, target_type=body.target_type,
                      target_id=body.target_id, purpose=body.purpose, created_by=ctx.principal_id)
    db.add(a)
    db.flush()
    _changed(db, ctx, tenant_id, "iam.attach", policy_id=body.policy_id, target_type=body.target_type,
             target_id=body.target_id, purpose=body.purpose)
    return _att_view(a)


@router.delete("/orgs/{tenant_id}/iam/attachments/{attachment_id}")
def detach(tenant_id: str, attachment_id: str, db: DB, ctx: CTX):
    a = db.get(IamAttachment, attachment_id)
    if a is None or a.tenant_id != tenant_id or ctx.tenant_id != tenant_id:
        raise errors.NotFound("attachment not found")
    _guard(db, ctx, tenant_id, "iam.guardrail.write" if a.purpose == "guardrail" else "iam.attach", write=True)
    a = db.get(IamAttachment, attachment_id)
    if a.target_type == "member" and a.target_id == ctx.principal_id:
        raise errors.Forbidden("you can't change your own access: another owner does that")
    db.delete(a)
    _changed(db, ctx, tenant_id, "iam.detach", policy_id=a.policy_id, target_type=a.target_type,
             target_id=a.target_id, purpose=a.purpose)
    return {"detached": True}


class TagsIn(BaseModel):
    tags: dict[str, str]


@router.put("/orgs/{tenant_id}/iam/tags/{target_type}/{target_id}")
def set_tags(tenant_id: str, target_type: str, target_id: str, body: TagsIn, db: DB, ctx: CTX):
    _guard(db, ctx, tenant_id, "iam.attach", write=True)
    if target_type not in ("member", "agent", "binding"):
        raise errors.InvalidRequest("tags go on a member, an agent or a trust binding")
    _check_target(db, ctx, tenant_id, target_type, target_id)
    if len(body.tags) > MAX_TAGS or any(not _TAG_KEY.match(k) or len(v) > 256 for k, v in body.tags.items()):
        raise errors.InvalidRequest(f"at most {MAX_TAGS} tags; keys 1-128 letters, digits and _.:/=+@- ; values up to 256")
    row = db.scalars(select(IamTag).where(IamTag.tenant_id == tenant_id, IamTag.target_type == target_type,
                                          IamTag.target_id == target_id)).first()
    if row is None:
        row = IamTag(tenant_id=tenant_id, target_type=target_type, target_id=target_id)
        db.add(row)
    row.tags = dict(body.tags)
    _changed(db, ctx, tenant_id, "iam.tags", target_type=target_type, target_id=target_id, keys=sorted(body.tags))
    return {"target_type": target_type, "target_id": target_id, "tags": row.tags}


# ---- trust bindings -------------------------------------------------------------------------------------------

class BindingIn(BaseModel):
    name: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9 _.-]+$")
    account_id: str = Field(pattern=r"^\d{12}$")
    principal_patterns: list[str] = Field(min_length=1, max_length=20)
    allow_users: bool = False
    role: str = Field(default="viewer", pattern=r"^(none|viewer|editor|owner)$")
    project_id: str | None = Field(default=None, max_length=32)
    max_session_s: int = Field(default=3600, ge=900, le=3600)
    conditions: dict = Field(default_factory=dict)
    enabled: bool = True


class BindingPatch(BaseModel):
    principal_patterns: list[str] | None = Field(default=None, min_length=1, max_length=20)
    allow_users: bool | None = None
    max_session_s: int | None = Field(default=None, ge=900, le=3600)
    conditions: dict | None = None
    enabled: bool | None = None


LOGIN_KEYS = [P.KeySpec("aws:PrincipalArn", "Arn"), P.KeySpec("aws:PrincipalAccount", "String"),
              P.KeySpec("aws:userid", "String"), P.KeySpec("aws:username", "String"),
              P.KeySpec("aws:SourceIp", "IpAddress"), P.KeySpec("aws:CurrentTime", "Date"),
              P.KeySpec("aws:EpochTime", "Numeric")]


def _check_patterns(patterns: list[str], account: str, allow_users: bool) -> list[str]:
    out = []
    for p in patterns:
        p = p.strip()
        m = re.fullmatch(r"arn:(aws|aws-us-gov|\*):iam::(\d{12}):(role|user)/([\w+=,.@*?/-]{1,512})", p)
        if not m:
            raise errors.InvalidRequest(f"{p[:80]!r} isn't a principal ARN pattern",
                                        next_step="e.g. arn:aws:iam::123456789012:role/StrataDeploy or "
                                                  "arn:aws:iam::123456789012:role/ci-*")
        if m.group(2) != account:
            raise errors.InvalidRequest("a pattern's account must be the binding's account")
        if m.group(3) == "user" and not allow_users:
            raise errors.InvalidRequest("user ARNs need allow_users (prefer roles: their credentials are short-lived)")
        if m.group(3) == "role" and "/" in m.group(4):
            raise errors.InvalidRequest("write role patterns without a path: GetCallerIdentity doesn't reveal it",
                                        next_step="arn:aws:iam::<account>:role/<name>")
        if m.group(4).replace("*", "").replace("?", "") == "":
            raise errors.InvalidRequest("a pattern must name part of the role or user (not just *)")
        out.append(p)
    return out


def _check_login_conditions(cond: dict) -> dict:
    if not cond:
        return {}
    text = json.dumps({"Version": P.VERSION, "Statement": [{"Effect": "Allow", "Action": "strata:GetProject",
                                                            "Resource": "*", "Condition": cond}]})
    cat = C.catalog()
    cat = P.Catalog(service=cat.service, actions=cat.actions, keys=LOGIN_KEYS, resource_types=cat.resource_types)
    doc, findings = P.validate(text, cat)
    if doc is None:
        raise _findings_error(findings, "sign-in condition")
    return cond


def _scope(db, tenant_id: str, project_id: str | None) -> tuple[str, str]:
    if project_id:
        proj = db.get(Project, project_id)
        if proj is None or proj.tenant_id != tenant_id or proj.deleted_at:
            raise errors.NotFound("project not found")
        return "project", proj.id
    ws = db.scalars(select(Workspace).where(Workspace.tenant_id == tenant_id, Workspace.is_default.is_(True))).first()
    if ws is None:
        raise errors.Conflict("the organization has no default workspace")
    return "workspace", ws.id


@router.post("/orgs/{tenant_id}/iam/bindings", status_code=201)
def create_binding(tenant_id: str, body: BindingIn, db: DB, ctx: CTX):
    """An AWS account's roles (or users) that may sign in, as a new Strata identity with this role on
    the project (or on the organization's default workspace). Never an organization owner or admin:
    those stay people."""
    from ...api.tenancy import _bind

    _guard(db, ctx, tenant_id, "iam.binding.write", write=True)
    pats = _check_patterns(body.principal_patterns, body.account_id, body.allow_users)
    cond = _check_login_conditions(body.conditions)
    if len(db.scalars(select(IamTrustBinding.id).where(IamTrustBinding.tenant_id == tenant_id)).all()) >= MAX_BINDINGS:
        raise errors.Conflict(f"at most {MAX_BINDINGS} trust bindings")
    stype, sid = _scope(db, tenant_id, body.project_id)
    p = Principal(tenant_id=tenant_id, kind="service", name=f"aws:{body.name}"[:200], auth_source="aws",
                  project_id=body.project_id)
    db.add(p)
    db.flush()
    if body.role != "none":
        _bind(db, tenant_id, p.id, stype, sid, body.role, ctx.principal_id)
    b = IamTrustBinding(tenant_id=tenant_id, name=body.name, account_id=body.account_id, principal_patterns=pats,
                        allow_users=body.allow_users, principal_id=p.id, role=body.role, project_id=body.project_id,
                        max_session_s=body.max_session_s, conditions=cond, enabled=body.enabled,
                        created_by=ctx.principal_id)
    db.add(b)
    db.flush()
    _changed(db, ctx, tenant_id, "iam.binding.create", binding_id=b.id, account=b.account_id, patterns=pats,
             role=b.role, project_id=b.project_id)
    return _binding_view(b)


def _binding(db, tenant_id: str, bid: str) -> IamTrustBinding:
    b = db.get(IamTrustBinding, bid)
    if b is None or b.tenant_id != tenant_id:
        raise errors.NotFound("trust binding not found")
    return b


def _revoke_tokens(db, principal_id: str) -> None:
    now = clock.now()
    for c in db.scalars(select(Credential).where(Credential.principal_id == principal_id,
                                                 Credential.revoked_at.is_(None))):
        c.revoked_at = now


@router.patch("/orgs/{tenant_id}/iam/bindings/{binding_id}")
def update_binding(tenant_id: str, binding_id: str, body: BindingPatch, db: DB, ctx: CTX):
    _guard(db, ctx, tenant_id, "iam.binding.write", write=True)
    b = _binding(db, tenant_id, binding_id)
    if body.allow_users is not None:
        b.allow_users = body.allow_users
    if body.principal_patterns is not None:
        b.principal_patterns = _check_patterns(body.principal_patterns, b.account_id, b.allow_users)
    else:
        _check_patterns(b.principal_patterns or [], b.account_id, b.allow_users)
    if body.max_session_s is not None:
        b.max_session_s = body.max_session_s
    if body.conditions is not None:
        b.conditions = _check_login_conditions(body.conditions)
    if body.enabled is not None:
        b.enabled = body.enabled
    # Narrowing who may sign in ends the sessions already issued (they were issued under the old rule).
    _revoke_tokens(db, b.principal_id)
    _changed(db, ctx, tenant_id, "iam.binding.update", binding_id=b.id, enabled=b.enabled)
    return _binding_view(b)


@router.delete("/orgs/{tenant_id}/iam/bindings/{binding_id}")
def delete_binding(tenant_id: str, binding_id: str, db: DB, ctx: CTX):
    _guard(db, ctx, tenant_id, "iam.binding.write", write=True)
    b = _binding(db, tenant_id, binding_id)
    _revoke_tokens(db, b.principal_id)
    p = db.get(Principal, b.principal_id)
    if p is not None:
        p.status = "disabled"
    for rb in db.scalars(select(RoleBinding).where(RoleBinding.principal_id == b.principal_id)):
        db.delete(rb)
    for a in db.scalars(select(IamAttachment).where(IamAttachment.target_type == "binding",
                                                    IamAttachment.target_id == b.id)):
        db.delete(a)
    from ..assistant import purge_binding

    purge_binding(db, b.id, b.principal_id)  # its AWS sessions' private assistant data (TM-AI-6)
    db.delete(b)
    _changed(db, ctx, tenant_id, "iam.binding.delete", binding_id=binding_id)
    return {"deleted": True}


# ---- the simulator --------------------------------------------------------------------------------------------

class SimulateIn(BaseModel):
    principal_type: str = Field(pattern=r"^(member|agent|binding)$")
    principal_id: str = Field(min_length=1, max_length=64)
    action: str = Field(min_length=1, max_length=100)
    resource: str | None = Field(default=None, max_length=300)
    context: dict = Field(default_factory=dict)
    draft: str | dict | None = None


def _context_values(raw: dict) -> dict:
    from datetime import datetime

    out = {}
    cat = C.catalog()
    for k, v in list(raw.items())[:40]:
        spec = cat.key(k)
        if spec is None:
            raise errors.InvalidRequest(f"{k[:60]} isn't a condition key Strata evaluates")
        if v is None or v == "":
            continue
        if spec.type == "Bool":
            v = str(v).lower() == "true" if not isinstance(v, bool) else v
        elif spec.type == "Date":
            d = P._date(v)
            if d is None:
                raise errors.InvalidRequest(f"{k}: not a date")
            v = d.astimezone(UTC) if isinstance(d, datetime) else d
        elif spec.type == "Numeric":
            v = P._num(v)
        elif spec.multi and isinstance(v, str):
            v = [x.strip() for x in v.split(",") if x.strip()]
        out[spec.name if not spec.prefix else k] = v
    return out


@router.post("/orgs/{tenant_id}/iam/simulate")
def simulate(tenant_id: str, body: SimulateIn, db: DB, ctx: CTX):
    """Allow or Deny, and the statement that decided, for a principal, an action, a resource and a
    request context (like the AWS policy simulator). `draft`: try a policy before saving it, as if
    attached to the principal."""
    _guard(db, ctx, tenant_id, "iam.simulate", write=False)
    draft = None
    if body.draft is not None and _text(body.draft).strip():
        draft, findings = validate_doc(_text(body.draft), "identity")
        if draft is None:
            raise _findings_error(findings, "draft policy")
    return E.simulate(db, tenant_id, principal_type=body.principal_type, principal_id=body.principal_id,
                      action=body.action, resource=body.resource, context=_context_values(body.context), draft=draft)


# ---- the AWS card: guardrails on what Strata does in the customer's account (Part C) -------------------------

class SessionPolicyIn(BaseModel):
    document: str


@router.post("/iam/validate-aws-session-policy")
def validate_aws_session_policy(body: SessionPolicyIn, ctx: CTX):
    """Validate a session policy as AWS IAM JSON (at most 2048 packed characters) before saving it
    on the project's AWS card."""
    doc, findings = validate_doc(body.document, "aws-session")
    return {"valid": doc is not None, "findings": [f.view() for f in findings],
            "chars": P.packed_size(doc) if doc is not None else None, "limit": 2048}
