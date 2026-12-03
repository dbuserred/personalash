"""The enforcement point: every permission check Strata makes asks `decide` here.

authz.authorize and authz.require_tenant_admin call it with their existing verdict (the role
bindings), and so do the MCP server, the dashboard assistant and the terminal for their tool calls
(`check`), and the OAuth server for an app's tokens (`oauth_cap`).

  * An organization with no IAM configuration (no attachment, guardrail or trust binding): `decide`
    returns None and the role-binding verdict stands, exactly as before. One primary-key read per
    decision (iam_org_state) is the whole cost.
  * Otherwise AWS's evaluation logic (policy.decide): the role is the identity's managed policy
    (granted when the role-binding check passes), customer policies attached to the identity add
    Allows and Denies, the organization's guardrails and the identity's permissions boundary cap
    them, and an explicit Deny anywhere wins. An agent acting for a person (a delegation) gets no
    more than the delegation gives: the person's and the agent's own policies can only narrow it.
  * An action string with no catalog entry is refused (never allowed) while IAM is in force.

Changes take effect on the very next decision: each decision reads the organization's generation
number (bumped by every IAM change) and a cached configuration is used only for that generation.
"""
from __future__ import annotations

import threading
from collections import OrderedDict
from dataclasses import dataclass, field

from sqlalchemy import select

from .. import clock, errors
from . import catalog as C
from . import managed as M
from .policy import Context, Decision, Policy
from .policy import decide as _decide

VIEWER, EDITOR, OWNER = 1, 2, 3
PRINCIPAL_TYPES = {"user": "member", "agent": "agent", "service": "service"}


@dataclass
class OrgConfig:
    generation: int
    policies: dict = field(default_factory=dict)           # id -> Policy (customer)
    attach: dict = field(default_factory=dict)             # (target_type, target_id, purpose) -> [policy ids]
    tags: dict = field(default_factory=dict)               # (target_type, target_id) -> {k: v}
    bindings: dict = field(default_factory=dict)           # principal_id -> {"id", "name"}
    guardrails: list | None = None

    def get(self, pid: str) -> Policy | None:
        return M.get(pid) or self.policies.get(pid)

    def attached(self, ttype: str, tid: str | None, purpose: str) -> list[Policy]:
        if not tid:
            return []
        # Each as the kind it is attached for (a managed policy used as a boundary is a boundary).
        return [Policy(p.name, p.statements, kind=purpose, id=p.id)
                for p in (self.get(x) for x in self.attach.get((ttype, tid, purpose), [])) if p is not None]


class _Lru:
    def __init__(self, n: int):
        self.n, self.d, self.lock = n, OrderedDict(), threading.Lock()

    def get(self, k, default=None):
        with self.lock:
            if k in self.d:
                self.d.move_to_end(k)
                return self.d[k]
            return default

    def put(self, k, v):
        with self.lock:
            self.d[k] = v
            self.d.move_to_end(k)
            while len(self.d) > self.n:
                self.d.popitem(last=False)


_configs = _Lru(512)
_tokens = _Lru(4096)
_MISS = object()


def state(db, tenant_id: str | None) -> tuple[int, bool] | None:
    if not tenant_id:
        return None
    from ..models import IamOrgState

    row = db.execute(select(IamOrgState.generation, IamOrgState.active).where(IamOrgState.tenant_id == tenant_id)).first()
    return (row[0], bool(row[1])) if row else None


def bump(db, tenant_id: str) -> int:
    """After any IAM change (the caller commits): a new generation, and whether IAM is in force."""
    from sqlalchemy import func

    from ..models import IamAttachment, IamOrgState, IamTrustBinding

    st = db.get(IamOrgState, tenant_id)
    if st is None:
        st = IamOrgState(tenant_id=tenant_id, generation=0, active=False)
        db.add(st)
        db.flush()
    db.flush()
    n_att = db.scalar(select(func.count()).select_from(IamAttachment).where(IamAttachment.tenant_id == tenant_id))
    n_b = db.scalar(select(func.count()).select_from(IamTrustBinding).where(IamTrustBinding.tenant_id == tenant_id))
    st.generation = (st.generation or 0) + 1
    st.active = bool(n_att or n_b)
    return st.generation


def config(db, tenant_id: str, generation: int) -> OrgConfig:
    hit = _configs.get(tenant_id)
    if hit is not None and hit.generation == generation:
        return hit
    from ..models import IamAttachment, IamPolicy, IamTag, IamTrustBinding

    cfg = OrgConfig(generation=generation)
    for p in db.scalars(select(IamPolicy).where(IamPolicy.tenant_id == tenant_id)):
        cfg.policies[p.id] = Policy.from_doc(p.name, p.document or {}, id=p.id)
    for a in db.scalars(select(IamAttachment).where(IamAttachment.tenant_id == tenant_id)):
        cfg.attach.setdefault((a.target_type, a.target_id, a.purpose), []).append(a.policy_id)
    for t in db.scalars(select(IamTag).where(IamTag.tenant_id == tenant_id)):
        cfg.tags[(t.target_type, t.target_id)] = dict(t.tags or {})
    for b in db.scalars(select(IamTrustBinding).where(IamTrustBinding.tenant_id == tenant_id)):
        cfg.bindings[b.principal_id] = {"id": b.id, "name": b.name}
    g = cfg.attached("org", tenant_id, "guardrail")
    cfg.guardrails = [Policy(p.name, p.statements, kind="guardrail", id=p.id) for p in g] or None
    _configs.put(tenant_id, cfg)
    return cfg


def token_context(db, credential_id: str | None) -> dict | None:
    if not credential_id:
        return None
    hit = _tokens.get(credential_id, _MISS)
    if hit is not _MISS:
        return hit
    from ..models import IamTokenContext

    row = db.get(IamTokenContext, credential_id)
    out = None if row is None else {"source": row.source, "binding_id": row.binding_id, "arn": row.arn,
                                    "account": row.account, "userid": row.userid, "username": row.username,
                                    "mfa_at": row.mfa_at, "tenant_id": row.tenant_id}
    _tokens.put(credential_id, out)
    return out


def aws_session_owner(db, ctx) -> str | None:
    """Whose private data (assistant conversations, memories, events, approvals; terminal history)
    a request made with an AWS IAM sign-in's token is: the individual AWS session identity the
    token was issued to (its trust binding and aws:userid, the role's unique ID and session name or
    the IAM user's ID), never the binding's principal, which everyone signing in through the binding
    shares (TM-AI-6). A key of 32 characters that starts with the binding's (aws_session_prefix);
    None for every other caller."""
    import hashlib

    if ctx.kind != "service":
        return None
    tc = token_context(db, getattr(ctx, "credential_id", None))
    if tc is not None and tc.get("source") == "iam":
        who = f"{tc.get('binding_id')}\x00{tc.get('userid') or tc.get('arn')}"
        return aws_session_prefix(tc.get("binding_id")) + hashlib.sha256(who.encode()).hexdigest()[:20]
    from ..models import Principal

    p = db.get(Principal, ctx.principal_id) if ctx.principal_id else None
    if p is not None and p.auth_source == "aws":
        # A binding's identity whose sign-in record is gone: that one token's, nobody else's.
        return "aws_" + hashlib.sha256(f"credential\x00{ctx.credential_id}".encode()).hexdigest()[:28]
    return None


def aws_session_prefix(binding_id: str | None) -> str:
    """What every aws_session_owner key of one trust binding starts with (to purge them with it)."""
    import hashlib

    return "aws_" + hashlib.sha256(str(binding_id).encode()).hexdigest()[:8]


# ---- who, what, where ---------------------------------------------------------------------------------

@dataclass
class Subject:
    """The identities a request's policies come from."""
    principal_id: str | None
    ptype: str                              # member | agent | iam | service
    target: tuple[str, str] | None          # where its policies are attached
    person_target: tuple[str, str] | None = None   # delegated: the person's
    delegated: bool = False
    name: str | None = None


def subject_of(db, ctx, cfg: OrgConfig) -> Subject:
    from ..models import Principal

    if ctx.is_delegated:
        return Subject(ctx.agent_id, "agent", ("agent", ctx.agent_id), ("member", ctx.person_id), True,
                       _name(db, ctx.agent_id))
    pid = ctx.principal_id
    if ctx.kind == "agent":
        return Subject(pid, "agent", ("agent", pid), name=_name(db, pid))
    if pid in cfg.bindings:
        b = cfg.bindings[pid]
        return Subject(pid, "iam", ("binding", b["id"]), name=b["name"])
    if ctx.kind == "user":
        p = db.get(Principal, pid)
        return Subject(pid, "member", ("member", pid), name=(p.email or p.name) if p else None)
    return Subject(pid, PRINCIPAL_TYPES.get(ctx.kind, ctx.kind), ("member", pid) if pid else None,
                   name=_name(db, pid))


def _name(db, pid):
    from ..models import Principal

    p = db.get(Principal, pid) if pid else None
    return p.name if p else None


def resource_of(db, tenant_id: str, workspace_id: str | None, project_id: str | None):
    from ..models import Project, Tenant

    t = db.get(Tenant, tenant_id)
    proj = db.get(Project, project_id) if project_id else None
    region = (proj.region if proj else None) or (t.home_region if t else "")
    if proj is not None:
        return C.arn(region, tenant_id, "project", proj.id), t, proj
    if workspace_id:
        return C.arn(region, tenant_id, "workspace", workspace_id), t, None
    return C.arn(region, tenant_id, "organization", tenant_id), t, None


def clock_keys(now) -> dict:
    return {"strata:CurrentHour": now.hour, "strata:DayOfWeek": now.strftime("%a")}


def context_for(db, ctx, subj: Subject, cfg: OrgConfig, tc: dict | None, tenant, proj, *,
                extra: dict | None = None) -> Context:
    now = clock.now()
    v: dict = {"aws:CurrentTime": now, "aws:EpochTime": int(now.timestamp()), **clock_keys(now),
               "aws:SourceIp": getattr(ctx, "source_ip", None), "aws:SecureTransport": getattr(ctx, "secure", None),
               "strata:Client": ctx.client, "strata:OrgId": tenant.id if tenant else None,
               "strata:PrincipalId": subj.principal_id, "strata:PrincipalType": subj.ptype,
               "strata:PrincipalName": subj.name}
    if proj is not None:
        v["strata:ProjectId"] = proj.id
        v["strata:ProjectPlan"] = proj.plan or (tenant.plan if tenant else None)
        v["strata:RequestedRegion"] = proj.region
    elif tenant is not None:
        v["strata:ProjectPlan"] = tenant.plan
        v["strata:RequestedRegion"] = tenant.home_region
    if getattr(ctx, "environment_id", None):
        from ..models import Environment

        env = db.get(Environment, ctx.environment_id)
        v["strata:Environment"] = env.name if env else ctx.environment_id
    tags = cfg.tags.get(subj.target, {}) if subj.target else {}
    for k, val in tags.items():
        v[f"strata:PrincipalTag/{k}"] = val
    v["strata:PrincipalTagKeys"] = sorted(tags) if tags else None
    if tc and tc.get("source") == "iam":
        v.update({"aws:PrincipalArn": tc["arn"], "aws:PrincipalAccount": tc["account"], "aws:userid": tc["userid"],
                  "aws:username": tc["username"]})
    elif subj.ptype == "member":
        v["aws:username"] = subj.name
        if tc and tc.get("source") == "member":
            v["aws:MultiFactorAuthPresent"] = tc.get("mfa_at") is not None
            if tc.get("mfa_at") is not None:
                age = max(0, int((now - tc["mfa_at"]).total_seconds()))
                v["aws:MultiFactorAuthAge"] = age
                v["strata:MfaAge"] = age
    extra = dict(extra or {})
    t = extra.get("aws:CurrentTime")
    if hasattr(t, "hour"):  # the simulator's time: the time-of-day keys follow it
        v.update(clock_keys(t))
        v["aws:EpochTime"] = int(t.timestamp())
    v.update(extra)
    return Context(v)


# ---- deciding -------------------------------------------------------------------------------------------

def _evaluate(db, ctx, check: str, *, allowed: bool, level: int, tenant_id: str, workspace_id, project_id,
              st, tc, extra_ctx: dict | None = None, caps: list | None = None, cfg: OrgConfig | None = None) -> Decision:
    cfg = cfg or config(db, tenant_id, st[0])
    act = C.for_check(check)
    if act is None:
        return Decision(False, "unmapped-action", detail=check[:80])
    resource, tenant, proj = resource_of(db, tenant_id, workspace_id, project_id)
    subj = subject_of(db, ctx, cfg)
    context = context_for(db, ctx, subj, cfg, tc, tenant, proj, extra=extra_ctx)
    from ..authz import tenant_role

    base = None
    if allowed:
        role = tenant_role(db, ctx.person_id if subj.delegated else ctx.principal_id, tenant_id) \
            if level >= OWNER and (ctx.person_id or ctx.principal_id) else None
        base = M.baseline(level or VIEWER, tenant_admin_role=role)
    identity, boundary, capl = [], [], list(caps or [])
    if subj.delegated:
        # The person's policies can only narrow what the delegation gives (identity_may_allow=False
        # below), the agent token's own policies are a cap on it.
        identity = cfg.attached(*subj.person_target, "identity")
        boundary = cfg.attached(*subj.person_target, "boundary") + cfg.attached(*subj.target, "boundary")
        agent = cfg.attached(*subj.target, "identity")
        if agent:
            capl.append([Policy(p.name, p.statements, kind="cap", id=p.id) for p in agent])
    elif subj.target:
        identity = cfg.attached(*subj.target, "identity")
        boundary = cfg.attached(*subj.target, "boundary")
        agent_cap = cfg.attached(*subj.target, "cap")
        if agent_cap:
            capl.append(agent_cap)
    guard = None if act.name in C.NOT_GUARDED else cfg.guardrails
    return _decide(act.iam, resource, context, identity=identity, baseline=base, guardrails=guard,
                   boundary=boundary or None, caps=capl, identity_may_allow=not subj.delegated)


def decide(db, ctx, check: str, *, allowed: bool, level: int = 0, tenant_id: str | None,
           workspace_id: str | None = None, project_id: str | None = None,
           token_ctx: dict | None = None) -> Decision | None:
    """None: IAM isn't in force for this request, the role-binding verdict stands. Else the IAM
    decision (which already counts the role binding as the identity's managed policy).
    `token_ctx`: the credential's token context when the caller has no stored one (a dashboard
    session acting as its member, strata/accounts.member_ctx), else read from ctx.credential_id."""
    if ctx.kind in ("operator", "platform", "system", "publishable") or not tenant_id or ctx.tenant_id != tenant_id:
        return None
    st = state(db, tenant_id)
    if st is None or not st[1]:
        return None
    tc = token_ctx if token_ctx is not None else token_context(db, getattr(ctx, "credential_id", None))
    return _evaluate(db, ctx, check, allowed=allowed, level=level, tenant_id=tenant_id, workspace_id=workspace_id,
                     project_id=project_id, st=st, tc=tc)


def refuse(db, ctx, check: str, d: Decision, *, tenant_id, project_id=None, resource_id=None, hide: bool = False):
    """Audit the denial (the deciding statement's policy and Sid in `policy`) and raise."""
    from ..authz import deny

    deny(db, ctx, check, d.rule(), tenant_id, project_id, resource_id)
    if hide:
        raise errors.NotFound("not found")
    act = C.for_check(check)
    what = act.iam if act else check
    why = {"explicit-deny": "an explicit Deny in a policy",
           "guardrail-implicit-deny": "the organization's guardrails don't allow it",
           "boundary-implicit-deny": "it is outside the permissions boundary",
           "cap-implicit-deny": "the token's policy doesn't allow it",
           "no-identity-allow": "no policy allows it",
           "unmapped-action": "this check has no IAM action"}.get(d.reason, d.reason)
    raise errors.Forbidden(f"{what} is denied: {why}", scope=project_id or tenant_id, policy=d.rule(),
                           next_step="Ask an organization owner (Organization, Access, Policies; try the policy "
                                     "simulator).", iam_action=what,
                           **({"sid": d.deciding.sid} if d.deciding is not None and d.deciding.sid else {}))


def check(db, ctx, check_name: str, *, tenant_id: str, project_id: str | None = None, workspace_id: str | None = None,
          allowed: bool = True, level: int = EDITOR, token_ctx: dict | None = None) -> None:
    """For callers that already decided by role (MCP tools, the assistant, the terminal, the
    dashboard's Team page and organization settings): raise if IAM denies `check_name` (e.g.
    tool.execute_sql)."""
    d = decide(db, ctx, check_name, allowed=allowed, level=level, tenant_id=tenant_id, workspace_id=workspace_id,
               project_id=project_id, token_ctx=token_ctx)
    if d is not None and not d.allowed:
        refuse(db, ctx, check_name, d, tenant_id=tenant_id, project_id=project_id)


def tool_check(db, ctx, tool: str, *, tenant_id: str, project_id: str, level: int = EDITOR) -> None:
    act = C.for_tool(tool)
    name = "tool." + tool  # unmapped: refused while IAM is in force
    if act is not None:
        name = name if name in act.checks else act.checks[0]
    check(db, ctx, name, tenant_id=tenant_id, project_id=project_id, level=level)


def oauth_cap(platform, project, claims: dict, resource: str) -> None:
    """An OAuth app's tokens (strata/oauth_server/verify.check): the organization's guardrails, and
    the app's cap policy if it has one, must allow strata:CallDataApi / strata:CallMcpServer."""
    with platform.sessions() as db:
        st = state(db, project.tenant_id)
        if st is None or not st[1]:
            return
        cfg = config(db, project.tenant_id, st[0])
        cid = str(claims.get("client_id") or "")
        cap = cfg.attached("oauth_client", cid, "cap")
        if cfg.guardrails is None and not cap:
            return
        check_name = "oauth.mcp" if resource == "mcp" else "oauth.api"
        act = C.for_check(check_name)
        arn, tenant, proj = resource_of(db, project.tenant_id, None, project.id)
        scopes = str(claims.get("scope") or "").split()
        now = clock.now()
        context = Context({"aws:CurrentTime": now, "aws:EpochTime": int(now.timestamp()), **clock_keys(now),
                           "strata:OrgId": project.tenant_id, "strata:ProjectId": project.id,
                           "strata:ProjectPlan": proj.plan or (tenant.plan if tenant else None) if proj else None,
                           "strata:RequestedRegion": proj.region if proj else None, "strata:PrincipalType": "oauth",
                           "strata:PrincipalId": str(claims.get("sub") or "") or None, "strata:OAuthClientId": cid,
                           "strata:OAuthScopes": scopes or None, "strata:Client": "oauth"})
        d = _decide(act.iam, arn, context, identity=[], baseline=M.baseline(VIEWER), guardrails=cfg.guardrails,
                    caps=[cap] if cap else [])
        if d.allowed:
            return
        from ..authz import Ctx, audit

        audit(db, Ctx(principal_id=None, kind="system", tenant_id=project.tenant_id, client="oauth"),
              check_name, decision="deny", policy=d.rule(), tenant_id=project.tenant_id, project_id=project.id,
              result="denied", client_id=cid)
        db.commit()
    raise errors.Unauthorized(f"{act.iam} is denied for this app by the organization's IAM policies",
                              next_step="An organization owner reviews the app's policy or the guardrails.")


# ---- the simulator ---------------------------------------------------------------------------------------

def simulate(db, tenant_id: str, *, principal_type: str, principal_id: str, action: str, resource: str | None,
             context: dict | None = None, draft: dict | None = None) -> dict:
    """What `decide` would answer for this principal, action (strata:Name) and resource (an ARN), with
    `context` overriding condition keys. `draft`: a policy document evaluated as if attached to the
    principal (to try a change before saving it)."""
    from ..authz import Ctx, effective_level, tenant_role
    from ..models import IamTrustBinding, Principal, Project, StrataAgentToken, Tenant

    name = action.split(":", 1)[1] if action.lower().startswith(C.SERVICE + ":") else action
    act = C.BY_NAME.get(name) or next((a for a in C.ACTIONS if a.name.lower() == name.lower()), None)
    if act is None:
        raise errors.InvalidRequest(f"unknown action {action[:80]!r}", next_step="Pick one from the catalog.")
    t = db.get(Tenant, tenant_id)
    st = state(db, tenant_id) or (0, False)
    cfg = config(db, tenant_id, st[0])
    # The principal as a request context.
    if principal_type == "member":
        p = db.get(Principal, principal_id)
        if p is None or p.tenant_id != tenant_id:
            raise errors.NotFound("member not found")
        ctx = Ctx(principal_id=p.id, kind=p.kind if p.kind in ("user", "service") else "user", tenant_id=tenant_id,
                  person_id=p.id, client="console")
    elif principal_type == "agent":
        tok = db.scalars(select(StrataAgentToken).where(StrataAgentToken.tenant_id == tenant_id,
                                                        (StrataAgentToken.id == principal_id)
                                                        | (StrataAgentToken.agent_id == principal_id))).first()
        if tok is None:
            raise errors.NotFound("agent token not found")
        ctx = Ctx(principal_id=tok.agent_id, kind="agent", tenant_id=tenant_id, person_id=tok.person_id,
                  agent_id=tok.agent_id, delegation_id=tok.delegation_id, client="mcp")
    elif principal_type == "binding":
        b = db.get(IamTrustBinding, principal_id)
        if b is None or b.tenant_id != tenant_id:
            raise errors.NotFound("trust binding not found")
        ctx = Ctx(principal_id=b.principal_id, kind="service", tenant_id=tenant_id, client="api")
    else:
        raise errors.InvalidRequest("principal_type is member, agent or binding")
    # Which project / workspace the resource names.
    resource = resource or C.arn(t.home_region if t else "", tenant_id, "organization", tenant_id)
    parts = resource.split(":", 4)
    if len(parts) != 5 or parts[0:2] != ["arn", C.SERVICE] or parts[3] != tenant_id:
        raise errors.InvalidRequest("the resource is an ARN of this organization: "
                                    f"arn:strata:<region>:{tenant_id}:project/<project-id>")
    rtype, _, rid = parts[4].partition("/")
    rid = rid.split("/", 1)[0]
    project_id = rid if rtype == "project" else None
    workspace_id = rid if rtype == "workspace" else None
    if project_id:
        proj = db.get(Project, project_id)
        if proj is None or proj.tenant_id != tenant_id:
            raise errors.NotFound("project not found")
        workspace_id = proj.workspace_id
    # The role's verdict, at the catalog's level for the action.
    need = C.LEVEL_ORDER[act.level]
    if ctx.is_delegated:
        lvl = min(effective_level(db, Ctx(principal_id=ctx.person_id, kind="user", tenant_id=tenant_id), tenant_id,
                                  workspace_id, project_id)[0],
                  effective_level(db, Ctx(principal_id=ctx.agent_id, kind="agent", tenant_id=tenant_id), tenant_id,
                                  workspace_id, project_id)[0])
    else:
        lvl = effective_level(db, ctx, tenant_id, workspace_id, project_id)[0]
    if act.level in ("admin", "owner-only"):
        role = tenant_role(db, ctx.person_id if ctx.is_delegated else ctx.principal_id, tenant_id)
        ok = role == "owner" if act.level == "owner-only" else role in ("owner", "admin")
        lvl = OWNER if role in ("owner", "admin") else 0
    else:
        ok = lvl >= need
    tc = None
    if principal_type == "binding":
        b = db.get(IamTrustBinding, principal_id)
        tc = {"source": "iam", "arn": (b.principal_patterns or ["*"])[0], "account": b.account_id,
              "userid": None, "username": None}
    caps = []
    if draft is not None:
        dp = Policy.from_doc("(draft)", draft, id="draft")
        subj = subject_of(db, ctx, cfg)
        key = subj.target
        cfg = OrgConfig(generation=-1, policies={**cfg.policies, "draft": dp}, attach=dict(cfg.attach),
                        tags=cfg.tags, bindings=cfg.bindings, guardrails=cfg.guardrails)
        if key:
            k = (*key, "identity")
            cfg.attach[k] = list(cfg.attach.get(k, [])) + ["draft"]
    d = _evaluate(db, ctx, act.checks[0], allowed=ok, level=lvl, tenant_id=tenant_id, workspace_id=workspace_id,
                  project_id=project_id, st=(cfg.generation, True), tc=tc, extra_ctx=context or {}, caps=caps, cfg=cfg)
    out = d.view()
    out.update({"action": act.iam, "resource": resource, "role_allows": ok, "in_force": st[1],
                "managed_policy": M.for_level(lvl) if ok else None})
    return out
