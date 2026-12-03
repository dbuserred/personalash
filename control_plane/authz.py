"""Management identity, authorization and audit (TEN-01, TEN-02, TEN-03, TEN-07).

Levels: viewer (1) < editor (2) < owner (3). Tenant owners and admins hold owner on everything
in the tenant. Grants flow down (tenant > workspace > project) and add up: a project grant never
removes access granted on its workspace. A delegated agent call is allowed only where both the
person's grants and the agent's grants allow it.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field, replace

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import clock, errors
from .crypto import Signer, eq, parse_api_token, sha256
from .models import (AuditEvent, Credential, Delegation, OperatorGrant, Principal, Project,
                     RoleBinding, Tenant)

VIEWER, EDITOR, OWNER = 1, 2, 3
LEVELS = {"viewer": VIEWER, "editor": EDITOR, "owner": OWNER}
TENANT_ADMIN_ROLES = {"owner", "admin"}
AUD_MANAGEMENT = "cp-management"
AUD_MCP = "cp-mcp"


@dataclass(frozen=True)
class Ctx:
    """Who is calling, on whose behalf, from which client."""
    principal_id: str | None
    kind: str  # user | service | agent | operator | platform | system | publishable
    tenant_id: str | None
    person_id: str | None = None  # subject: the person (or the principal itself)
    agent_id: str | None = None  # actor when an agent acts
    delegation_id: str | None = None
    via: str | None = None  # e.g. "mcp-server" when the MCP server made the call
    client: str = "api"
    request_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    correlation_id: str | None = None
    publishable_project: str | None = None
    # A service identity bound to one project environment (PRJ-06).
    environment_id: str | None = None
    network: str = "public"  # public | private: which endpoint the request came through (API-01)
    # For IAM condition keys (control_plane/iam): the trusted client address, whether the request
    # came over HTTPS, and the credential (its token context: an AWS IAM sign-in, a member's MFA).
    source_ip: str | None = None
    secure: bool | None = None
    credential_id: str | None = None
    # A signed `cpt.` access token from the token exchange (or the MCP server), not an API token:
    # short-lived and derived from another credential, so it never mints API tokens (POST /v1/me/tokens).
    exchanged: bool = False

    @property
    def is_platform(self) -> bool:
        return self.kind == "platform"

    @property
    def is_delegated(self) -> bool:
        return self.delegation_id is not None


SYSTEM = Ctx(principal_id="system:controller", kind="system", tenant_id=None, client="controller")


# ---- authentication -------------------------------------------------------------------------------

def authenticate(db: Session, signer: Signer, token: str, *, admin_token: str, client: str,
                 request_id: str, correlation_id: str | None) -> Ctx:
    base = dict(client=client, request_id=request_id, correlation_id=correlation_id)
    if admin_token and eq(token, admin_token):
        return Ctx(principal_id="platform:admin", kind="platform", tenant_id=None, **base)

    if token.startswith("cpp_"):
        project = db.scalars(select(Project).where(Project.publishable_key == token)).first()
        if project is None or project.deleted_at is not None:
            raise errors.Unauthorized("invalid credentials")
        return Ctx(principal_id=None, kind="publishable", tenant_id=project.tenant_id,
                   publishable_project=project.id, **base)

    if token.startswith("cpt."):
        claims = signer.verify(db, token, AUD_MANAGEMENT)
        return _ctx_from_claims(db, claims, base)

    prefix = parse_api_token(token)
    if prefix is None:
        raise errors.Unauthorized("invalid credentials")
    cred = db.scalars(select(Credential).where(Credential.prefix == prefix)).first()
    now = clock.now()
    # Checked on every request, so a revoked credential loses access at once (TEN-02: <= 60 s).
    if cred is None or not eq(cred.secret_hash, sha256(token)) or cred.revoked_at is not None \
            or (cred.expires_at is not None and cred.expires_at < now):
        raise errors.Unauthorized("invalid credentials")
    principal = _active_principal(db, cred.principal_id)
    from .sso import sso_required

    if sso_required(db, principal, cred):
        raise errors.Unauthorized("this tenant requires SSO sign-in for members",
                                  next_step="Sign in through your organisation's SSO (GET /v1/auth/sso/<tenant>/start).")
    member_mfa(db, principal)
    if cred.last_used_at is None or (now - cred.last_used_at).total_seconds() > 60:
        cred.last_used_at = now  # bookkeeping, at most once a minute
    if principal.kind == "agent":
        return Ctx(principal_id=principal.id, kind="agent", tenant_id=principal.tenant_id,
                   agent_id=principal.id, credential_id=cred.id, **base)
    return Ctx(principal_id=principal.id, kind=principal.kind, tenant_id=principal.tenant_id,
               person_id=principal.id if principal.kind == "user" else None,
               environment_id=principal.environment_id, credential_id=cred.id, **base)


def _active_principal(db: Session, pid: str) -> Principal:
    p = db.get(Principal, pid)
    if p is None or p.status != "active":
        raise errors.Unauthorized("invalid credentials")
    if p.tenant_id is not None:
        t = db.get(Tenant, p.tenant_id)
        if t is None or t.state in ("offboarding", "deleted"):
            raise errors.Unauthorized("invalid credentials")
    return p


def member_mfa(db: Session, person: Principal) -> None:
    """An organization's "Require MFA for members" (Strata, TM-ACCOUNTS-11), applied to every
    credential a person's principal presents, whenever it was issued: a token made before the
    rule, or before the person turned two-factor sign-in off, stops working with it (403,
    `mfa_enrollment_required`). One primary-key read unless the organization has the rule on.
    Agents, service identities and AWS IAM sign-ins aren't people and aren't affected; a
    delegated call is checked for the person it acts for."""
    if person.kind != "user" or person.tenant_id is None:
        return
    from .models import StrataOrgSettings

    st = db.get(StrataOrgSettings, person.tenant_id)
    if st is None or not st.require_mfa:
        return
    from .strata.accounts import require_member_mfa

    require_member_mfa(db, person.tenant_id, person.id)


def _source_credential(db: Session, claims: dict, subject: Principal) -> str | None:
    """An exchanged token lives no longer than the credential it was exchanged for: revoking that
    credential (a member removed, an IAM trust binding disabled, a sign-out) ends it too. Tokens
    issued before this claim existed carry no `cid` and simply run out (token_ttl_s)."""
    cid = claims.get("cid")
    if cid is None:
        return None
    cred = db.get(Credential, cid)
    if cred is None or cred.principal_id != subject.id or cred.revoked_at is not None \
            or (cred.expires_at is not None and clock.as_utc(cred.expires_at) < clock.now()):
        raise errors.Unauthorized("the credential this token was exchanged for has ended",
                                  next_step="Sign in again and exchange the new token.")
    return cid


def _ctx_from_claims(db: Session, claims: dict, base: dict) -> Ctx:
    subject = _active_principal(db, claims["sub"])
    cid = _source_credential(db, claims, subject)
    member_mfa(db, subject)
    actor = claims.get("act", {}).get("sub")
    dlg_id = claims.get("dlg")
    if actor:
        agent = _active_principal(db, actor)
        dlg = db.get(Delegation, dlg_id) if dlg_id else None
        # Revoking the delegation blocks the next call, whatever the token's expiry (TEN-03).
        if dlg is None or dlg.revoked_at is not None or dlg.person_id != subject.id \
                or dlg.agent_id != agent.id:
            raise errors.Unauthorized("delegation revoked or invalid",
                                      next_step="Ask the person to delegate access again.")
        return Ctx(principal_id=agent.id, kind="agent", tenant_id=subject.tenant_id,
                   person_id=subject.id, agent_id=agent.id, delegation_id=dlg.id,
                   via=claims.get("azp"), exchanged=True, **base)
    kind = subject.kind
    # The source credential's token context (an AWS IAM sign-in's aws:PrincipalArn, a member's MFA)
    # carries over, so IAM conditions apply to the exchanged token as to the credential itself.
    return Ctx(principal_id=subject.id, kind=kind, tenant_id=subject.tenant_id,
               person_id=subject.id if kind == "user" else None,
               agent_id=subject.id if kind == "agent" else None, via=claims.get("azp"),
               environment_id=subject.environment_id, credential_id=cid, exchanged=True, **base)


# ---- authorization ----------------------------------------------------------------------------------

# What an environment-bound identity may do: work inside its environment, read its project.
# Anything project-wide (services, members, the project itself, other environments) is refused.
ENV_ACTIONS = frozenset({
    "project.read", "project.health", "logs.read", "metrics.read", "usage.read", "residency.read",
    "resource.list", "resource.read", "resource.create", "resource.update", "resource.delete",
    "resource.suspend", "resource.resume", "resource.rotate_credentials", "credentials.reveal",
    "backup.list", "backup.create", "backup.restore", "backup.download", "backup.coverage", "backup.pitr",
    "environment.read", "environment.secret.read", "environment.secret.write", "operation.read",
    "operation.cancel", "operation.retry", "operation.list", "service.list",
    # The customer's AWS account and functions (TM-IAM-12 gave them their own actions; they were
    # project.read). strata/dataplane.require_production_scope keeps them to production's identities.
    "aws.verify", "aws.call", "aws.storage.write", "functions.invoke", "functions.logs",
})

def tenant_role(db: Session, principal_id: str, tenant_id: str) -> str | None:
    rb = db.scalars(select(RoleBinding).where(
        RoleBinding.principal_id == principal_id, RoleBinding.scope_type == "tenant",
        RoleBinding.scope_id == tenant_id)).first()
    return rb.role if rb else None


def level_of(db: Session, principal_id: str, tenant_id: str, workspace_id: str | None = None,
             project_id: str | None = None) -> int:
    best = 0
    scopes = [("tenant", tenant_id)]
    if workspace_id:
        scopes.append(("workspace", workspace_id))
    if project_id:
        scopes.append(("project", project_id))
    for rb in db.scalars(select(RoleBinding).where(RoleBinding.principal_id == principal_id,
                                                   RoleBinding.tenant_id == tenant_id)):
        if (rb.scope_type, rb.scope_id) not in scopes:
            continue
        if rb.scope_type == "tenant":
            best = max(best, OWNER if rb.role in TENANT_ADMIN_ROLES else 0)
        else:
            best = max(best, LEVELS.get(rb.role, 0))
    return best


def _operator_level(db: Session, operator_id: str, tenant_id: str) -> tuple[int, str | None]:
    now = clock.now()
    for g in db.scalars(select(OperatorGrant).where(OperatorGrant.operator_id == operator_id,
                                                    OperatorGrant.tenant_id == tenant_id,
                                                    OperatorGrant.revoked_at.is_(None))):
        if g.expires_at > now:
            return LEVELS[g.role], g.id
    return 0, None


def effective_level(db: Session, ctx: Ctx, tenant_id: str, workspace_id: str | None = None,
                    project_id: str | None = None) -> tuple[int, str]:
    """Returns (level, policy rule that decided it)."""
    if ctx.kind == "operator":
        lvl, gid = _operator_level(db, ctx.principal_id, tenant_id)
        return lvl, f"operator-grant:{gid}" if gid else "operator:no-active-grant"
    if ctx.tenant_id != tenant_id:
        return 0, "tenant-boundary"
    if ctx.is_delegated:
        dlg = db.get(Delegation, ctx.delegation_id)
        if dlg.scopes and not ({workspace_id, project_id} & set(dlg.scopes)):
            return 0, "delegation-scope"
        p = level_of(db, ctx.person_id, tenant_id, workspace_id, project_id)
        a = level_of(db, ctx.agent_id, tenant_id, workspace_id, project_id)
        return min(p, a), f"delegation:min(person={p},agent={a})"
    return level_of(db, ctx.principal_id, tenant_id, workspace_id, project_id), "role-bindings"


def delegation_unscoped(db: Session, ctx: Ctx) -> bool:
    """A delegation limited to some projects or workspaces grants nothing at tenant level."""
    if not ctx.is_delegated:
        return True
    from .models import Delegation

    dlg = db.get(Delegation, ctx.delegation_id)
    return dlg is not None and dlg.revoked_at is None and not dlg.scopes


def has_tenant_role(db: Session, ctx: Ctx, tenant_id: str, roles=None) -> bool:
    """Every identity acting (the person and, when delegated, the agent) holds a tenant role (one of
    `roles`, if given), and a delegation isn't limited to narrower scopes."""
    if ctx.tenant_id != tenant_id or ctx.kind == "publishable" or ctx.environment_id:
        return False
    ids = [ctx.person_id, ctx.agent_id] if ctx.is_delegated else [ctx.principal_id]
    held = [tenant_role(db, i, tenant_id) for i in ids]
    return all(r is not None and (roles is None or r in roles) for r in held) and delegation_unscoped(db, ctx)


def is_tenant_admin(db: Session, ctx: Ctx, tenant_id: str) -> bool:
    return has_tenant_role(db, ctx, tenant_id, TENANT_ADMIN_ROLES)


def authorize(db: Session, ctx: Ctx, action: str, required: int, *, tenant_id: str,
              workspace_id: str | None = None, project_id: str | None = None,
              resource_id: str | None = None, hide: bool = True) -> str:
    """Raise unless ctx holds `required` at this scope. Denials are audited.

    `hide`: a caller with no access at all gets 404 rather than 403, so another tenant's (or a
    private workspace's) resources cannot be discovered (CX-07).
    """
    if ctx.kind == "publishable":
        deny(db, ctx, action, "publishable-key", tenant_id, project_id, resource_id)
        raise errors.Forbidden("a publishable key cannot perform privileged operations",
                               scope=project_id, next_step="Use a server-side credential.")
    if ctx.is_platform:
        deny(db, ctx, action, "platform-admin-needs-operator-grant", tenant_id, project_id, resource_id)
        raise errors.Forbidden("platform administrators reach tenant resources only through a "
                               "time-limited operator grant", scope=tenant_id,
                               next_step="Create an operator grant for this tenant.")
    if ctx.environment_id and action not in ENV_ACTIONS:
        deny(db, ctx, action, "environment-scope", tenant_id, project_id, resource_id)
        raise errors.Forbidden(f"an identity bound to one environment cannot perform '{action}'",
                               scope=ctx.environment_id, next_step="Use a project-level identity.",
                               policy="environment-scope")
    level, rule = effective_level(db, ctx, tenant_id, workspace_id, project_id)
    # IAM policies (control_plane/iam): None unless the organization has some in force.
    from .iam.enforce import decide as iam_decide, refuse as iam_refuse

    d = iam_decide(db, ctx, action, allowed=level >= required, level=level, tenant_id=tenant_id,
                   workspace_id=workspace_id, project_id=project_id)
    if d is not None:
        if d.allowed:
            return rule if level >= required else d.rule()
        # No access by role or policy: 404 as before, so the resource can't be discovered (CX-07).
        iam_refuse(db, ctx, action, d, tenant_id=tenant_id, project_id=project_id, resource_id=resource_id,
                   hide=level == 0 and hide and not any(m.effect == "Allow" and m.kind == "identity"
                                                        for m in d.matched))
    if level >= required:
        return rule
    deny(db, ctx, action, rule, tenant_id, project_id, resource_id)
    if level == 0 and hide:
        raise errors.NotFound("not found")
    raise errors.Forbidden(f"'{action}' requires {_name(required)} access", scope=project_id or workspace_id,
                           next_step="Ask an owner or tenant administrator for access.",
                           policy=rule)


def require_tenant_admin(db: Session, ctx: Ctx, tenant_id: str, action: str) -> None:
    if ctx.kind == "operator":
        lvl, _ = _operator_level(db, ctx.principal_id, tenant_id)
        if lvl >= EDITOR:
            return
    else:
        ok = is_tenant_admin(db, ctx, tenant_id)
        from .iam.enforce import decide as iam_decide, refuse as iam_refuse

        d = iam_decide(db, ctx, action, allowed=ok, level=OWNER if ok else 0, tenant_id=tenant_id)
        if d is not None:
            if d.allowed:
                return
            iam_refuse(db, ctx, action, d, tenant_id=tenant_id)
        if ok:
            return
    deny(db, ctx, action, "tenant-admin-required", tenant_id, None, None)
    if ctx.tenant_id != tenant_id and ctx.kind != "operator":
        raise errors.NotFound("not found")
    raise errors.Forbidden(f"'{action}' requires a tenant administrator", scope=tenant_id,
                           next_step="Ask a tenant administrator.")


def refuse_operator_secrets(db: Session, ctx: Ctx, tenant_id: str, action: str) -> None:
    """Operators repair a tenant through a time-limited grant, but never read its credentials or
    secrets (a project's API keys, an endpoint's password, an environment's secret values): a copy
    would keep working after the grant ends. A tenant editor reveals them when a repair needs it."""
    if ctx.kind != "operator":
        return
    deny(db, ctx, action, "operator-cannot-read-secrets", tenant_id, None, None)
    raise errors.Forbidden(f"operators can't perform '{action}': it reveals credentials or secrets that would "
                           f"outlive an operator grant", scope=tenant_id,
                           next_step="Ask an editor of the tenant to reveal or rotate it.", policy="operator-scope")


def refuse_operator(db: Session, ctx: Ctx, tenant_id: str, action: str) -> None:
    """Operator access is time-limited and scoped to one tenant (TEN-02): an operator reads and
    repairs through a grant, but never creates the tenant's own principals or credentials (members,
    agents, service identities) or changes its sign-in (SSO, which can create members on first
    sign-in). Those outlive the grant: an operator who made an admin and kept its token would still
    administer the tenant after the grant expired."""
    if ctx.kind != "operator":
        return
    deny(db, ctx, action, "operator-cannot-create-identities", tenant_id, None, None)
    raise errors.Forbidden(f"operators can't perform '{action}': it creates identities or credentials that "
                           f"outlive an operator grant", scope=tenant_id,
                           next_step="Ask a tenant administrator to do it.", policy="operator-scope")


def refuse_operator_lasting(db: Session, ctx: Ctx, tenant_id: str, action: str, what: str) -> None:
    """Nor anything else whose effect outlives the grant (TM-ACCESS-3, TM-MGMT-5): giving a project to
    another tenant (an offer, or accepting one), swapping the tenant's customer-managed key, a new
    destination for the tenant's data (a notification channel, a webhook, a telemetry export), the
    tenant's security settings (enforce_sso, management_access) or its plan. Those are the tenant's
    own decisions; an operator reads, diagnoses and repairs. `what` says why, for the refusal."""
    if ctx.kind != "operator":
        return
    deny(db, ctx, action, "operator-cannot-make-lasting-changes", tenant_id, None, None)
    raise errors.Forbidden(f"operators can't perform '{action}': {what}, which outlives an operator grant",
                           scope=tenant_id, next_step="Ask a tenant administrator to do it.", policy="operator-scope")


def require_platform(ctx: Ctx) -> None:
    if not ctx.is_platform:
        raise errors.Forbidden("platform administrator required", next_step="Contact the platform team.")


def _name(level: int) -> str:
    return {VIEWER: "viewer", EDITOR: "editor", OWNER: "owner"}.get(level, "owner")


# ---- audit ---------------------------------------------------------------------------------------

def audit(db: Session, ctx: Ctx, action: str, *, decision: str = "allow", policy: str | None = None,
          tenant_id: str | None = None, workspace_id: str | None = None, project_id: str | None = None,
          resource_id: str | None = None, operation_id: str | None = None, result: str | None = None,
          **details) -> None:
    db.add(AuditEvent(
        tenant_id=tenant_id or ctx.tenant_id, workspace_id=workspace_id, project_id=project_id,
        requester_id=ctx.principal_id, on_behalf_of=ctx.person_id if ctx.is_delegated else None,
        actor_id=ctx.agent_id, action=action, resource_id=resource_id, operation_id=operation_id,
        decision=decision, policy=policy, result=result, client=ctx.client,
        correlation_id=ctx.correlation_id or ctx.request_id,
        details={**details, "endpoint": ctx.network} if ctx.network != "public" else details))


def deny(db: Session, ctx: Ctx, action: str, policy: str, tenant_id: str | None,
         project_id: str | None, resource_id: str | None) -> None:
    # Record the denial in the requester's own tenant when it targeted another tenant, so
    # the target tenant's audit never shows a stranger's probing as a disclosure.
    db.rollback()
    audit(db, ctx, action, decision="deny", policy=policy,
          tenant_id=tenant_id if ctx.tenant_id in (None, tenant_id) else ctx.tenant_id,
          project_id=project_id if ctx.tenant_id in (None, tenant_id) else None,
          resource_id=resource_id if ctx.tenant_id in (None, tenant_id) else None, result="denied")
    db.commit()


def with_client(ctx: Ctx, **kw) -> Ctx:
    return replace(ctx, **kw)
