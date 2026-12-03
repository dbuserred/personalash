"""Who may call each HTTP route: one declared access rule per (method, path template).

tests/test_access_matrix.py drives every route of the live app with every kind of caller below
and checks the outcome against the route's rule: a caller the rule refuses never gets a 2xx, is
refused the way the codebase refuses (401 without a usable credential, 404 across tenants, 403 or
404 inside one), and never sees another tenant's data; a caller the rule allows is never refused
with 401 or 403. A route without a rule fails CI, and so does a rule for a route that no longer
exists. docs/security-review.md ("Access rules") says how to add one.

The rule kinds:

  public()          no credential needed; every caller is answered alike (pages, metadata, the
                    sign-in starts whose result depends only on what the request carries)
  credential()      the credential is the request itself (a sign-in's password, an emailed link,
                    an OAuth code or a one-time token): with the matrix's made-up one, every
                    caller is refused, whatever headers it sends
  webhook()         a signed webhook: unsigned, every caller is refused
  nobody()          a credential none of the matrix's callers holds (the metrics scraper's token,
                    an MCP or agent token, the data plane's own service credential): all refused
  account()         a Strata dashboard session (any account)
  org(role)         a Strata session of a member of the organization (tenant A), with role
                    "member" (any), "manager" (owner or admin) or "owner"
  authenticated()   any management credential (/v1) that authenticates, of any tenant
  tenant(role)      a credential of tenant A whose tenant role is at least `role`: "credential"
                    (any of A's credentials but its publishable key), "member" (owner, admin,
                    member and billing roles), "billing" (owner, admin, billing), "admin" (owner,
                    admin) or "owner"; operator=True lets an operator with a grant on A in too,
                    platform=True the platform administrator
  project(level)    a credential with `level` ("viewer", "editor", "owner") on A's project:
                    members through the workspace, the agent (both delegations), the project's
                    service identity, an operator with a grant; env=True when an identity bound to
                    one environment may do it too (authz.ENV_ACTIONS)
  workspace(level)  the same on A's workspace (project-bound identities have no access there)
  platform()        the platform administrator token only
  dataplane(role)   a key of A's project: "anon" (the anon or service_role key, or an end user's
                    token), "service_role", or "user" (a signed-in end user); policy=True when
                    the project's own grants and row-level security then decide (a 403 or 404 for
                    an allowed key is the database's answer, not the API's)

Each kind takes plus=/minus= (callers added or removed, with the reason in a comment) and own=True
where the route acts in the caller's own tenant (B's owner does the same in B).
"""
from __future__ import annotations

from dataclasses import dataclass

# The kinds of caller the matrix tries on every route. Tenant A is the probed tenant.
CALLERS = {
    "anonymous": "no credentials at all (also: a webhook without a signature)",
    "a_owner": "A's owner: Strata org token (tenant role owner)",
    "a_admin": "A's administrator: org token (tenant role admin)",
    "a_developer": "A's developer: org token (tenant role member, editor on A's workspace)",
    "a_readonly": "A's read-only member: org token (tenant role member, viewer on A's workspace)",
    "a_billing": "A's billing member: /v1 token (tenant role billing, nothing on A's workspace)",
    "a_agent": "A's agent acting for A's owner under an unscoped delegation (agent: editor on the workspace)",
    "a_agent_scoped": "the same agent under a delegation scoped to A's project",
    "a_service": "A's service identity bound to the project (editor on the project)",
    "a_env": "A's service identity bound to the project's `staging` environment",
    "a_publishable": "A's project's publishable key (cpp_...)",
    "operator_granted": "a platform operator with an editor grant on A",
    "operator": "a platform operator with no grant",
    "platform": "the platform administrator token",
    "b_owner": "tenant B's owner (org token): the cross-tenant attacker",
    "a_owner_on_b": "A's owner, with every path id taken from tenant B (cross-tenant, the other way)",
    "a_owner_mixed": "A's owner on A's project naming B's objects (members, agents, dashboards...) in the path or "
                     "body; where no such id is in the request, the same as a_owner",
    "a_session_owner": "A's owner's Strata dashboard session (sts_)",
    "a_session_readonly": "A's read-only member's Strata session",
    "b_session": "B's owner's Strata session",
    "a_anon_key": "A's project's anon key (data plane)",
    "a_service_key": "A's project's service_role key (data plane)",
    "a_user": "an end user of A's project: anon key and their access token",
    "b_anon_key": "B's project's anon key, used on A's project",
    "b_service_key": "B's project's service_role key, used on A's project",
    "b_user": "an end user of B's project: A's anon key with B's user's access token",
}

ALL = frozenset(CALLERS)
SESSIONS = frozenset({"a_session_owner", "a_session_readonly", "b_session"})
DATA_PLANE = frozenset({"a_anon_key", "a_service_key", "a_user", "b_anon_key", "b_service_key", "b_user"})
CROSS = frozenset({"b_owner", "a_owner_on_b"})  # management credentials aimed at the other tenant
A_CREDENTIALS = frozenset({"a_owner", "a_admin", "a_developer", "a_readonly", "a_billing", "a_agent",
                           "a_agent_scoped", "a_service", "a_env", "a_publishable"})
MANAGEMENT = A_CREDENTIALS | CROSS | {"operator_granted", "operator", "platform"}

TENANT_ROLE = {"a_owner": "owner", "a_admin": "admin", "a_developer": "member", "a_readonly": "member",
               "a_billing": "billing"}
TENANT_RANKS = {"member": {"owner", "admin", "member", "billing"}, "billing": {"owner", "admin", "billing"},
                "admin": {"owner", "admin"}, "owner": {"owner"}}
LEVELS = {"viewer": 1, "editor": 2, "owner": 3}
# Levels on A's project, and on its workspace (project-bound identities have none there).
PROJECT_LEVEL = {"a_owner": 3, "a_admin": 3, "a_developer": 2, "a_readonly": 1, "a_agent": 2, "a_agent_scoped": 2,
                 "a_service": 2, "a_env": 2, "operator_granted": 2}
WORKSPACE_LEVEL = {"a_owner": 3, "a_admin": 3, "a_developer": 2, "a_readonly": 1, "a_agent": 2, "operator_granted": 2}
SESSION_ROLE = {"a_session_owner": "owner", "a_session_readonly": "read_only"}
ORG_RANKS = {"member": {"owner", "admin", "developer", "read_only"}, "manager": {"owner", "admin"},
             "owner": {"owner"}}

DENY = frozenset({401, 403, 404})
BAD_REQUEST = frozenset({400, 401, 403, 404, 409, 410, 422})


@dataclass(frozen=True)
class Rule:
    kind: str
    allowed: frozenset
    detail: str = ""
    # Statuses an allowed caller must not get: refused by the API itself.
    refused: frozenset = frozenset({401, 403})
    tenant_scoped: bool = False  # cross-tenant callers are hidden from (404, CX-07)
    needs_engine: bool = False   # only meaningful against a real Postgres (CP_TEST_MERCURY_URL)
    deny: frozenset = DENY
    discloses: bool = False      # the answer is the probed tenant's public data (a public file, a sign-in page)
    foreign_noop: bool = False   # another tenant's id in the request is answered as nothing to do (2xx)

    def __str__(self) -> str:
        return f"{self.kind}({self.detail})" if self.detail else f"{self.kind}()"

    def allows(self, caller: str) -> bool:
        return ("a_owner" if caller == "a_owner_mixed" else caller) in self.allowed

    def refusals(self, caller: str) -> frozenset:
        """The statuses that count as this rule refusing `caller`."""
        caller = "a_owner" if caller == "a_owner_mixed" else caller
        if self.deny is BAD_REQUEST:
            return BAD_REQUEST
        if self.kind in ("account", "org"):
            if caller not in SESSIONS:
                return frozenset({401})  # not a dashboard session
            return frozenset({404}) if caller == "b_session" and self.tenant_scoped else DENY
        if self.kind == "platform" and caller not in MANAGEMENT:
            # The standby-safe routes check the break-glass token itself: any other bearer is 403.
            return frozenset({401, 403})
        if caller == "anonymous" or (caller in SESSIONS and self.kind not in ("account", "org")) \
                or (caller in DATA_PLANE and not self.kind.startswith("dataplane")):
            return frozenset({401})  # no credential this route takes
        if self.kind.startswith("dataplane") and caller in DATA_PLANE:
            # Another project's keys and tokens are invalid here; A's own are refused by role.
            return frozenset({401}) if caller.startswith("b_") else frozenset({401, 403})
        if self.tenant_scoped and caller in CROSS:
            return frozenset({404})  # another tenant's objects aren't discoverable (CX-07)
        return self.deny


def _adjust(allowed, plus=(), minus=()) -> frozenset:
    return (frozenset(allowed) | frozenset(plus)) - frozenset(minus)


def public(detail="", *, discloses=False) -> Rule:
    return Rule("public", ALL, detail, discloses=discloses)


def credential(detail="", *, engine=False) -> Rule:
    return Rule("credential", frozenset(), detail, deny=BAD_REQUEST, needs_engine=engine)


def webhook(detail="") -> Rule:
    return Rule("webhook", frozenset(), detail, deny=BAD_REQUEST)


def nobody(detail="") -> Rule:
    return Rule("nobody", frozenset(), detail)


def account(plus=(), minus=()) -> Rule:
    return Rule("account", _adjust(SESSIONS, plus, minus))


def org(role="member", plus=(), minus=()) -> Rule:
    allowed = {c for c, r in SESSION_ROLE.items() if r in ORG_RANKS[role]}
    return Rule("org", _adjust(allowed, plus, minus), role, tenant_scoped=True)


def authenticated(plus=(), minus=()) -> Rule:
    return Rule("authenticated", _adjust(MANAGEMENT, plus, minus))


def platform() -> Rule:
    return Rule("platform", frozenset({"platform"}))


def tenant(role="member", *, operator=False, platform=False, own=False, plus=(), minus=(),
           refused=frozenset({401, 403})) -> Rule:
    if role == "credential":
        allowed = set(A_CREDENTIALS) - {"a_publishable"}
    else:
        allowed = {c for c, r in TENANT_ROLE.items() if r in TENANT_RANKS[role]}
    if operator:
        allowed.add("operator_granted")
    if platform:
        allowed.add("platform")
    if own and "a_owner" in allowed:
        allowed |= CROSS
    detail = role + (", operator" if operator else "") + (", platform" if platform else "") + (", own" if own else "")
    return Rule("tenant", _adjust(allowed, plus, minus), detail, tenant_scoped=not own, refused=frozenset(refused))


def project(level="viewer", *, env=False, operator=True, plus=(), minus=(), scoped=True, foreign_noop=False) -> Rule:
    allowed = {c for c, lv in PROJECT_LEVEL.items() if lv >= LEVELS[level]}
    if not env:
        allowed.discard("a_env")
    if not operator:
        allowed.discard("operator_granted")
    detail = level + (", env" if env else "") + ("" if operator else ", no operator")
    return Rule("project", _adjust(allowed, plus, minus), detail, tenant_scoped=scoped, foreign_noop=foreign_noop)


def workspace(level="viewer", *, operator=True, plus=(), minus=(), foreign_noop=False) -> Rule:
    allowed = {c for c, lv in WORKSPACE_LEVEL.items() if lv >= LEVELS[level]}
    if not operator:
        allowed.discard("operator_granted")
    return Rule("workspace", _adjust(allowed, plus, minus), level, tenant_scoped=True, foreign_noop=foreign_noop)


def dataplane(role="anon", *, policy=False, plus=(), minus=()) -> Rule:
    allowed = {"anon": {"a_anon_key", "a_service_key", "a_user"}, "service_role": {"a_service_key"},
               "user": {"a_user"}}[role]
    return Rule("dataplane", _adjust(allowed, plus, minus), role + (", policy" if policy else ""),
                refused=frozenset({401}) if policy else frozenset({401, 403}), needs_engine=True)


RULES: dict[tuple[str, str], Rule] = {}


def _add(rule: Rule, *routes: str, prefix: str = "") -> None:
    for spec in routes:
        method, path = spec.split(" ", 1)
        key = (method, prefix + path)
        assert key not in RULES, f"two rules for {key}"
        RULES[key] = rule


# Cases the matrix found and left for a decision: (method, path, caller) -> reason. Each runs as a
# strict xfail, so it fails the day the behaviour changes and the rule or the code is settled.
XFAIL: dict[tuple[str, str, str], str] = {}


# ==== the rules ==========================================================================================

PEOPLE_ONLY = ("a_agent", "a_agent_scoped", "a_service", "a_env", "operator_granted")  # identities that aren't a person
AGENTS = ("a_agent", "a_agent_scoped")

# ---- pages, metadata, health ------------------------------------------------------------------------------
_add(public("the website and the dashboard's pages"), "GET /", "GET /dashboard", "GET /dashboard/{rest:path}",
     "GET /strata-static/{name}", "GET /console", "GET /console.js")
_add(public("API documentation"), "GET /openapi.json", "GET /docs", "GET /docs/oauth2-redirect", "GET /redoc")
_add(public("probes and server metadata"), "GET /healthz", "GET /v1/meta", "GET /v1/alerting", "GET /v1/iam/actions",
     "GET /strata/v1/iam/actions", "GET /strata/v1/assistant", "GET /strata/v1/github/config",
     "GET /strata/v1/google/config", "GET /strata/v1/vercel/config", "GET /.well-known/oauth-protected-resource")
# The platform's status page (HA-06): which modes are degraded, for everyone (a standby serves it too).
_add(public("status"), "GET /v1/platform/degraded-modes")
_add(nobody("the metrics scraper's own token (CP_METRICS_TOKEN)"), "GET /metrics")

# ---- sign-up, sign-in, links (the request carries the credential) -------------------------------------------
_add(public("sign-up and sign-in starts"), "POST /v1/signup", "GET /v1/auth/git/start", "GET /v1/auth/sso/{tenant}/start",
     "POST /strata/v1/signup", "POST /strata/v1/signup/resend", "POST /strata/v1/password/forgot",
     "POST /strata/v1/signin/passkey/options", "POST /strata/v1/github/signin", "POST /strata/v1/google/signin")
# Signing out without a session is a no-op (204); with one it ends that session.
_add(public("sign-out"), "POST /strata/v1/signout")
_add(credential("token exchange, callbacks, emailed links, one-time tokens"),
     "POST /v1/oauth/token", "POST /v1/auth/git/callback", "POST /v1/auth/sso/callback", "GET /v1/auth/verify-email",
     "POST /v1/auth/verify-email", "GET /v1/exports/{token}", "POST /v1/iam/nonce", "POST /v1/iam/login",
     "POST /v1/dataplane/connect", "POST /strata/v1/verify", "POST /strata/v1/signin", "POST /strata/v1/signin/mfa",
     "POST /strata/v1/signin/passkey", "POST /strata/v1/password/reset", "POST /strata/v1/invitations/lookup",
     "POST /strata/v1/invitations/signup", "POST /strata/v1/github/callback", "POST /strata/v1/google/callback",
     "POST /strata/v1/vercel/callback", "POST /strata/v1/iam/nonce", "POST /strata/v1/iam/login")
_add(webhook("GitHub's and Vercel's signed deliveries"), "POST /strata/v1/github/webhook", "POST /strata/v1/vercel/webhook")
_add(nobody("the data plane's own credential (CP_DATAPLANE_TOKEN)"), "POST /v1/dataplane/activity",
     "POST /v1/dataplane/egress", "POST /v1/dataplane/logs", "POST /v1/dataplane/metrics", "POST /v1/dataplane/work")
_add(nobody("an access token issued for the MCP server (audience cp-mcp; tests/test_agents_mcp.py)"), "POST /mcp")

# ---- the platform ---------------------------------------------------------------------------------------------
_add(platform(), "POST /v1/tenants", "POST /v1/tenants/{tenant_id}/invoices/{period}:issue",
     *[f"{m} /v1/platform/{p}" for m, p in (
         ("GET", "availability"), ("POST", "billing/contracts"), ("GET", "compliance/controls"),
         ("GET", "compliance/evidence"), ("POST", "compliance/reports"), ("POST", "compute-designs:move"),
         ("POST", "drills"), ("POST", "failover:promote"), ("POST", "failures"), ("POST", "impairments"),
         ("POST", "incidents"), ("POST", "incidents/{incident_id}:resolve"), ("POST", "isolation-canary"), ("POST", "operator-grants"),
         ("POST", "operators"), ("GET", "recovery-tests"), ("GET", "regional-state"), ("POST", "restore-drills"),
         ("POST", "rollouts"), ("GET", "rollouts/{rollout_id}"), ("POST", "signing-keys/{kid}:revoke"),
         ("POST", "signing-keys:rotate"), ("POST", "templates"))])

# ---- the caller's own identity --------------------------------------------------------------------------------
# Lists answer with what the caller may see (the matrix checks no other tenant's data is in them).
_add(authenticated(), "GET /v1/whoami", "GET /v1/tenants", "GET /v1/workspaces", "GET /v1/projects", "GET /v1/templates",
     "GET /v1/delegations", "POST /strata/v1/iam/validate-aws-session-policy")
# A new API token for the caller itself: never from an exchanged (agent) token, a publishable key
# or the break-glass token.
_add(authenticated(minus=AGENTS + ("a_publishable", "platform")), "POST /v1/me/tokens")
_add(authenticated(minus=PEOPLE_ONLY + ("a_publishable", "operator", "platform")), "POST /v1/me/verification")
# The directory entry is the region serving the caller's own tenant (any of its credentials).
_add(tenant("credential", platform=True, plus=("a_publishable",)), "GET /v1/directory/tenants/{key}")

# ---- tenants (/v1/tenants/{tenant_id}) ----------------------------------------------------------------------
T = "/v1/tenants/{tenant_id}"
_add(tenant("member", operator=True, platform=True), f"GET {T}", f"GET {T}/budgets", f"GET {T}/limits",
     f"GET {T}/members")
# An operator may PATCH the tenant (the matrix's request changes nothing), but never its security settings:
# enforce_sso and management_access are refused to operators (authz.refuse_operator_lasting, TM-ACCESS-3).
_add(tenant("admin", operator=True, platform=True), f"PATCH {T}", f"GET {T}/audit", f"GET {T}/offboarding-plan")
_add(tenant("admin", operator=True), f"GET {T}/audit/export", f"GET {T}/compliance/reports",
     f"GET {T}/compliance/reports/{{report_id}}/download", f"GET {T}/keys", f"POST {T}/limit-requests",
     f"DELETE {T}/members/{{principal_id}}", f"GET {T}/notification-channels",
     f"DELETE {T}/notification-channels/{{channel_id}}", f"POST {T}/notification-channels/{{channel_id}}:test",
     f"GET {T}/placement", f"GET {T}/sso", f"POST {T}/templates", f"GET {T}/transfers",
     "POST /v1/alerts/{alert_id}/actions")
# What outlives an operator's grant is the tenant's own decision (authz.refuse_operator_lasting,
# TM-ACCESS-3): giving a project to another tenant, a new destination for its alerts, its plan.
_add(tenant("admin"), f"POST {T}/notification-channels", f"POST {T}:upgrade", "POST /v1/projects/{project_id}/transfers")
# Nor swapping its customer-managed key. A payg tenant is then refused the feature itself (403, plan
# entitlement), after authorization.
_add(tenant("admin", refused={401}), f"PUT {T}/keys")
# Creating identities and changing sign-in outlive an operator grant (authz.refuse_operator).
_add(tenant("admin"), f"POST {T}/agents", f"POST {T}/members", f"PUT {T}/sso", "POST /v1/transfers/{transfer_id}:cancel",
     "POST /v1/templates/{template_id}:deprecate", "DELETE /v1/delegations/{delegation_id}")
_add(tenant("owner", platform=True), f"POST {T}:offboard")
_add(tenant("billing", platform=True), f"GET {T}/usage", f"GET {T}/billing", f"POST {T}/billing/payment-method",
     f"GET {T}/invoices")
_add(tenant("billing", operator=True), f"POST {T}/budgets")
# Any credential of the tenant but its publishable key; each alert is shown to who may read its project.
_add(tenant("credential", operator=True, platform=True), f"GET {T}/alerts")
_add(tenant("credential", platform=True), f"GET {T}/availability")
_add(tenant("member"), "GET /v1/templates/{template_id}")
# A person delegates to an agent of their own tenant.
_add(tenant("member"), "POST /v1/delegations")
# Accepting is for the destination's administrators: tenant C, outside the matrix.
_add(nobody("an administrator of the destination tenant"), "POST /v1/transfers/{transfer_id}:accept")
# A tenant administrator, or a member who can create projects; in the caller's own tenant.
_add(tenant("admin", own=True, plus=("a_developer",)), "POST /v1/workspaces")

# ---- workspaces -------------------------------------------------------------------------------------------------
WS = "/v1/workspaces/{workspace_id}"
_add(workspace("viewer"), f"GET {WS}", f"GET {WS}/resources", f"GET {WS}/resources/{{resource_id}}/content")
_add(workspace("editor"), f"POST {WS}/resources", f"DELETE {WS}/resources/{{resource_id}}", "POST /v1/projects")
_add(workspace("owner"), f"POST {WS}/grants")
# Removing a grant is idempotent: any principal without one here (another tenant's included) is
# answered {"removed": false}, and nothing changes.
_add(workspace("owner", foreign_noop=True), f"DELETE {WS}/grants/{{principal_id}}")

# ---- projects (/v1/projects/{project_id}) -----------------------------------------------------------------------
PR = "/v1/projects/{project_id}"
_add(project("viewer", env=True), f"GET {PR}", f"GET {PR}/backup-coverage", f"GET {PR}/backups",
     f"GET {PR}/environments", f"GET {PR}/environments/{{env}}", f"GET {PR}/environments/{{env}}/secrets",
     f"GET {PR}/environments/{{env}}/usage", f"GET {PR}/health", f"GET {PR}/logs", f"GET {PR}/metrics",
     f"GET {PR}/metrics/series", f"GET {PR}/operations", f"GET {PR}/residency", f"GET {PR}/resources",
     f"GET {PR}/services", f"GET {PR}/usage")
# The main database isn't in the environment an environment-bound identity is limited to.
_add(project("viewer"), f"GET {PR}/resources/{{resource_id}}", f"GET {PR}/resources/{{resource_id}}/recovery-window",
     f"GET {PR}/alert-rules", f"GET {PR}/telemetry-exports", "GET /v1/operations/{op_id}",
     "GET /v1/operations/{op_id}/events")
# Approving is then for the delegating person or a project owner, once the operation waits for it
# (the matrix's operation doesn't: everyone past the gate gets 409; tests/test_agents_mcp.py).
_add(project("viewer"), "POST /v1/operations/{op_id}:approve")
_add(project("viewer", env=True, plus=("platform",)), "GET /v1/alerts/{alert_id}")
_add(project("editor", env=True), f"POST {PR}/resources",
     f"POST {PR}/backups/{{backup_id}}:restore", f"PUT {PR}/environments/{{env}}/secrets/{{name}}")
# Operators never read a tenant's credentials or secrets: a copy outlives the grant (TM-ACCESS-3). A
# backup's download is the whole database (its users' password hashes and tokens included).
_add(project("editor", env=True, minus=("operator_granted",)), f"GET {PR}/environments/{{env}}/secrets/{{name}}",
     f"POST {PR}/resources/{{resource_id}}/credentials:reveal", f"GET {PR}/backups/{{backup_id}}/download")
_add(project("editor"), f"DELETE {PR}/resources/{{resource_id}}", f"PATCH {PR}/resources/{{resource_id}}",
     f"POST {PR}/resources/{{resource_id}}:restore-to-point", f"POST {PR}/resources/{{resource_id}}:resume",
     f"POST {PR}/resources/{{resource_id}}:rotate-credentials", f"POST {PR}/resources/{{resource_id}}:suspend",
     f"POST {PR}/backups", f"POST {PR}/environments", f"POST {PR}/services", f"POST {PR}/alert-rules",
     f"DELETE {PR}/alert-rules/{{rule_id}}", f"POST {PR}:resume", f"POST {PR}:suspend",
     "POST /v1/operations/{op_id}:cancel", "POST /v1/operations/{op_id}:retry", "POST /v1/operations/{op_id}:reject")
_add(project("owner"), f"PATCH {PR}", f"DELETE {PR}", f"DELETE {PR}/environments/{{env}}",
     f"PATCH {PR}/environments/{{env}}", f"POST {PR}/grants",
     f"POST {PR}/resources/{{resource_id}}/data-grants", f"POST {PR}/service-identities",
     f"DELETE {PR}/services/{{service}}", f"POST {PR}/telemetry-exports", f"DELETE {PR}/telemetry-exports/{{export_id}}",
     f"POST {PR}/telemetry-exports/{{export_id}}:flush", f"POST {PR}:transfer")

# ---- Strata: the account (a dashboard session) ---------------------------------------------------------------
S = "/strata/v1"
_add(account(), f"GET {S}/me", f"GET {S}/mfa", f"POST {S}/mfa/totp", f"POST {S}/mfa/totp/confirm",
     f"POST {S}/mfa/disable", f"POST {S}/mfa/recovery-codes", f"POST {S}/account/password", f"POST {S}/account/email",
     f"GET {S}/account/passkeys", f"POST {S}/account/passkeys/options", f"POST {S}/account/passkeys",
     f"PATCH {S}/account/passkeys/{{passkey_id}}", f"DELETE {S}/account/passkeys/{{passkey_id}}",
     f"POST {S}/account/passkeys/reauth/options", f"POST {S}/account/passkeys/reauth", f"POST {S}/orgs",
     f"POST {S}/invitations/accept")

# ---- Strata: an organization's team (sessions of its members) -----------------------------------------------
O = "/strata/v1/orgs/{tenant_id}"
_add(org("member"), f"POST {O}/token", f"GET {O}/settings", f"GET {O}/members", f"POST {O}/leave")
_add(org("manager"), f"GET {O}/invitations", f"POST {O}/invitations", f"DELETE {O}/invitations/{{invitation_id}}",
     f"POST {O}/invitations/{{invitation_id}}/resend", f"PATCH {O}/members/{{account_id}}",
     f"DELETE {O}/members/{{account_id}}")
_add(org("owner"), f"PATCH {O}/settings")

# ---- Strata: an organization's IAM and Vercel installations (org tokens) --------------------------------------
_add(tenant("admin"), f"GET {O}/iam", f"GET {O}/iam/decisions", f"POST {O}/iam/simulate", f"POST {O}/iam/validate")
_add(tenant("owner"), f"POST {O}/iam/policies", f"PATCH {O}/iam/policies/{{policy_id}}",
     f"DELETE {O}/iam/policies/{{policy_id}}", f"POST {O}/iam/attachments", f"DELETE {O}/iam/attachments/{{attachment_id}}",
     f"POST {O}/iam/bindings", f"PATCH {O}/iam/bindings/{{binding_id}}", f"DELETE {O}/iam/bindings/{{binding_id}}",
     f"PUT {O}/iam/tags/{{target_type}}/{{target_id}}")
_add(tenant("member"), f"GET {O}/vercel")
_add(tenant("owner"), f"POST {O}/vercel:install", f"POST {O}/vercel/installations/{{inst_id}}:confirm",
     f"DELETE {O}/vercel/installations/{{inst_id}}", f"GET {O}/vercel/installations/{{inst_id}}/projects")

# ---- Strata: a project's dashboard API (/strata/v1/projects/{project_id}) -------------------------------------
SP = "/strata/v1/projects/{project_id}"
_add(project("viewer", env=True), *[f"GET {SP}/{p}" for p in (
    "agents", "auth/methods", "auth/providers", "auth/settings", "auth/sso/providers", "aws", "aws/guardrails",
    "database", "datasets", "ec/emcp", "ec/teradata", "ec/teradata/cloud", "fivetran", "functions", "functions/{name}",
    "github", "oauth", "oauth/grants", "pg-endpoint", "pipelines", "pipelines/{pipeline_id}",
    "pipelines/{pipeline_id}/runs", "terminal/history", "terminal/scripts", "terminal/scripts/{name}",
    "terminal/variables", "vercel")], f"DELETE {SP}/terminal/history")
_add(project("viewer"), *[f"GET {SP}/{p}" for p in (
    "analytics/{session_id}/tables", "dashboards", "dashboards/{dashboard_id}", "dbadmin/columns", "dbadmin/extensions",
    "dbadmin/functions", "dbadmin/graph", "dbadmin/indexes", "dbadmin/policies", "dbadmin/publications",
    "dbadmin/roles", "dbadmin/schemas", "dbadmin/settings", "dbadmin/tables", "dbadmin/triggers", "dbadmin/types",
    "dbt", "dbt/cloud/jobs", "dbt/cloud/runs", "dbt/cloud/runs/{run_id}", "dbt/jobs", "dbt/lineage", "dbt/rls",
    "dbt/runs", "dbt/runs/{run_id}", "notebooks", "notebooks/{notebook_id}", "notebooks/{notebook_id}/export")],
    # Running a notebook as a viewer runs it read-only and keeps no outputs (strata/notebooks.py).
    f"POST {SP}/notebooks/{{notebook_id}}:run", f"POST {SP}/notebooks/{{notebook_id}}/cells/{{cell_id}}:run")
_add(project("editor", env=True), f"POST {SP}/aws/role:inspect")
# Inactive Free projects (strata/inactivity.py): anyone who can see the project sees its pause state;
# restoring it takes an editor, as resuming does.
_add(project("viewer"), f"GET {SP}/inactivity")
_add(project("editor"), f"POST {SP}:restore")
_add(project("editor"), *[f"{m} {SP}/{p}" for m, p in (
    ("DELETE", "agents/{token_id}"), ("POST", "analytics/{session_id}/import"), ("POST", "analytics/{session_id}/query"),
    ("POST", "assistant"), ("GET", "assistant/conversations"),
    ("POST", "assistant/conversations"), ("DELETE", "assistant/conversations/{conversation_id}"),
    ("GET", "assistant/conversations/{conversation_id}"), ("DELETE", "assistant/events"), ("GET", "assistant/export"),
    ("DELETE", "assistant/memory"), ("GET", "assistant/memory"), ("DELETE", "assistant/memory/{memory_id}"),
    ("PUT", "assistant/memory/{memory_id}"), ("PATCH", "auth/providers"), ("DELETE", "auth/providers/{provider}"),
    ("PUT", "auth/providers/{provider}"), ("PATCH", "auth/settings"), ("POST", "aws/call"), ("POST", "aws/import"),
    ("POST", "aws/resources"), ("DELETE", "aws/resources/{resource_id}"), ("POST", "aws/storage"), ("POST", "aws:verify"),
    ("POST", "dashboards"), ("DELETE", "dashboards/{dashboard_id}"), ("PATCH", "dashboards/{dashboard_id}"),
    ("POST", "dashboards/{dashboard_id}/widgets"), ("DELETE", "dashboards/{dashboard_id}/widgets/{widget_id}"),
    ("PATCH", "dashboards/{dashboard_id}/widgets/{widget_id}"),
    ("POST", "dashboards/{dashboard_id}/widgets/{widget_id}:refresh"), ("POST", "dashboards/{dashboard_id}:refresh"),
    ("POST", "dashboards:from-query"), ("POST", "dashboards:from-table"), ("POST", "datasets/copy"),
    ("POST", "dbadmin/extensions"), ("POST", "dbadmin/functions"), ("GET", "dbadmin/functions/{oid}"),
    ("POST", "dbadmin/functions:drop"), ("POST", "dbadmin/indexes"), ("POST", "dbadmin/indexes:drop"),
    ("GET", "dbadmin/migrations"), ("POST", "dbadmin/policies"), ("POST", "dbadmin/policies:drop"),
    ("POST", "dbadmin/policies:rls"), ("POST", "dbadmin/publications"), ("POST", "dbadmin/publications:drop"),
    ("POST", "dbadmin/publications:update"), ("POST", "dbadmin/roles"), ("POST", "dbadmin/roles:drop"),
    ("PATCH", "dbadmin/settings"), ("POST", "dbadmin/triggers"), ("POST", "dbadmin/triggers:drop"),
    ("POST", "dbadmin/triggers:toggle"), ("POST", "dbadmin/types"), ("POST", "dbadmin/types:add-value"),
    ("POST", "dbadmin/types:drop"), ("POST", "dbadmin/types:rename-value"), ("GET", "dbt/archive"),
    ("POST", "dbt/cloud/jobs/{job_id}:run"), ("POST", "dbt/jobs"), ("DELETE", "dbt/jobs/{job_id}"),
    ("PATCH", "dbt/jobs/{job_id}"), ("POST", "dbt/runs"), ("POST", "dbt/runs/{run_id}:cancel"),
    ("GET", "ec/emcp/prompts"), ("POST", "ec/emcp/prompts/{name}:get"), ("GET", "ec/emcp/tools"),
    ("POST", "ec/emcp/tools/{name}:call"), ("POST", "ec/emcp:check"), ("GET", "ec/teradata/cloud/environments"),
    ("POST", "ec/teradata/cloud/environments/{name}:start"), ("POST", "ec/teradata/cloud/environments/{name}:stop"),
    ("POST", "ec/teradata/query"), ("POST", "ec/teradata:check"), ("POST", "fivetran/source:sync"),
    ("POST", "functions"), ("DELETE", "functions/{name}"), ("PATCH", "functions/{name}"),
    ("GET", "functions/{name}/logs"), ("POST", "functions/{name}:deploy"), ("POST", "functions/{name}:invoke"),
    ("POST", "notebooks"), ("DELETE", "notebooks/{notebook_id}"), ("PATCH", "notebooks/{notebook_id}"),
    ("PUT", "notebooks/{notebook_id}"), ("POST", "notebooks/{notebook_id}:clear-outputs"),
    ("POST", "notebooks/{notebook_id}:duplicate"), ("POST", "notebooks:import"), ("PATCH", "oauth"),
    ("DELETE", "oauth/clients/{client_id}"), ("PATCH", "oauth/clients/{client_id}"),
    ("DELETE", "oauth/grants"), ("POST", "oauth/keys/rotate"),
    ("DELETE", "oauth/keys/{kid}"), ("GET", "pipelines/tables"), ("POST", "pipelines/{pipeline_id}:run"),
    ("DELETE", "terminal/scripts/{name}"), ("PUT", "terminal/scripts/{name}"), ("DELETE", "terminal/variables/{name}"),
    ("PUT", "terminal/variables/{name}"))])
# A new OAuth app, or a new secret for one: a credential that outlives an operator's grant (PATCH
# keeps operators, but refuses them a change of redirect URIs: oauth_server/console.py).
_add(project("editor", minus=("operator_granted",)), f"POST {SP}/oauth/clients",
     f"POST {SP}/oauth/clients/{{client_id}}/secret")
# The project's API keys (the service_role key reads and writes everything, and doesn't expire).
_add(project("editor", minus=("operator_granted",)), f"GET {SP}/api", f"POST {SP}/api:rotate")
# Agent tokens are made by a person (the token acts for them).
_add(project("editor", minus=PEOPLE_ONLY), f"POST {SP}/agents")
# An assistant's proposed action is decided by the person who asked.
_add(project("editor", minus=PEOPLE_ONLY),
     f"POST {SP}/assistant/conversations/{{conversation_id}}/actions/{{action_id}}/decision")
_add(project("owner"), *[f"{m} {SP}/{p}" for m, p in (
    ("PATCH", "auth/methods"), ("POST", "auth/phone/test"), ("POST", "auth/sso/providers"),
    ("DELETE", "auth/sso/providers/{provider_id}"), ("PATCH", "auth/sso/providers/{provider_id}"), ("DELETE", "aws"),
    ("PUT", "aws"), ("POST", "aws/console"), ("GET", "aws/template"), ("POST", "aws:setup"), ("PUT", "dbt"),
    ("DELETE", "dbt/cloud"), ("PUT", "dbt/cloud"), ("DELETE", "dbt/rls"), ("POST", "dbt/rls"), ("POST", "dbt/starter"),
    ("POST", "dbt/upload"), ("DELETE", "ec/emcp"), ("PUT", "ec/emcp"), ("DELETE", "ec/teradata"), ("PUT", "ec/teradata"),
    ("DELETE", "ec/teradata/cloud"), ("PATCH", "ec/teradata/cloud"), ("PUT", "ec/teradata/cloud"),
    ("POST", "ec/teradata/cloud/environments"), ("POST", "ec/teradata/cloud/environments/{name}:use"),
    ("DELETE", "fivetran"), ("PUT", "fivetran"), ("DELETE", "fivetran/destination"), ("POST", "fivetran/destination"),
    ("POST", "fivetran/destination:rotate"), ("POST", "fivetran/destination:test"), ("GET", "fivetran/groups"),
    ("DELETE", "fivetran/source"), ("POST", "fivetran/source"), ("POST", "fivetran/source:rotate"), ("DELETE", "github"),
    ("PUT", "github"), ("POST", "github:connect"), ("PUT", "pg-endpoint/allow-list"), ("POST", "pg-endpoint/password:reveal"),
    ("POST", "pg-endpoint:disable"), ("POST", "pg-endpoint:enable"), ("POST", "pg-endpoint:rotate"), ("POST", "pipelines"),
    ("DELETE", "pipelines/{pipeline_id}"), ("PATCH", "pipelines/{pipeline_id}"))])
_add(project("owner", foreign_noop=True), f"DELETE {PR}/grants/{{principal_id}}")  # as for workspaces
# ---- Strata Cache (strata/cache/routes.py): anyone who sees the project sees its cache page (no
# secret on it); direct Redis access, its allow-list and its password are the owners', as the
# Postgres endpoint's are. Enabling and disabling the cache is the services API (/v1).
_add(project("viewer", env=True), f"GET {SP}/cache")
_add(project("owner"), *[f"{m} {SP}/{p}" for m, p in (
    ("POST", "cache/direct:enable"), ("POST", "cache/direct:disable"), ("POST", "cache/direct:rotate"),
    ("PUT", "cache/direct/allow-list"), ("POST", "cache/direct/password:reveal"))])
# ---- end Strata Cache
# Vercel links: the organization's owners, who install the integration (strata/vercel/routes.py).
_add(project("owner", minus=("a_admin",)), f"POST {SP}/vercel/links", f"DELETE {SP}/vercel/links/{{link_id}}",
     f"POST {SP}/vercel/links/{{link_id}}:sync")
# The terminal is a person's (its commands run with their access). The WebSocket refuses with one
# close code (4403) whether the project is another tenant's or out of reach, so not 404 there.
_add(project("viewer", minus=PEOPLE_ONLY), f"POST {SP}/terminal/exec", f"POST {SP}/terminal/complete")
_add(project("viewer", minus=PEOPLE_ONLY, scoped=False), f"WS {SP}/terminal")
# ---- the customer's AWS account (bug hunt 3): the editor rules above stand; with IAM policies in force
# these are their own actions, never strata:GetProject (TM-IAM-12): POST aws/call and aws:verify are
# strata:CallAws (a call that changes something also takes the editor role), POST aws/storage with
# "put" strata:WriteAwsStorage, POST functions/{name}:invoke strata:InvokeFunction, GET
# functions/{name}/logs strata:ReadFunctionLogs, and POST ec/emcp/tools/{name}:call of a tool that
# isn't read-only also strata:InvokeEnterpriseMcpWriteTool.
# ---- end the customer's AWS account

# ---- the data plane (/p/{ref}) ---------------------------------------------------------------------------------
P = "/p/{ref}"
_add(public("OAuth and OIDC discovery, keys, and the project's sign-in pages"),
     "GET /.well-known/oauth-authorization-server/p/{ref}/auth/v1", "GET /.well-known/openid-configuration/p/{ref}/auth/v1",
     f"GET {P}/.well-known/oauth-authorization-server", f"GET {P}/.well-known/openid-configuration",
     f"GET {P}/auth/v1/.well-known/oauth-authorization-server", f"GET {P}/auth/v1/.well-known/openid-configuration",
     f"GET {P}/auth/v1/oauth/jwks", f"GET {P}/auth/v1/sso/saml/metadata", f"GET {P}/auth/v1/sso/saml/start",
     f"GET {P}/auth/v1/authorize", f"GET {P}/auth/v1/oauth/authorize", f"GET {P}/auth/v1/oauth/signin",
     f"GET {P}/auth/v1/oauth/signin/provider", f"POST {P}/auth/v1/oauth/register",
     # Without a file path there is nothing to serve: 404 to everyone.
     f"GET {P}/storage/v1/object/{{bucket}}", f"POST {P}/storage/v1/object/{{bucket}}",
     f"PUT {P}/storage/v1/object/{{bucket}}")
# Protected-resource metadata (RFC 9728) names the project's API: its name is public.
_add(public("protected-resource metadata", discloses=True), "GET /.well-known/oauth-protected-resource/p/{ref}",
     "GET /.well-known/oauth-protected-resource/p/{ref}/mcp", f"GET {P}/.well-known/oauth-protected-resource",
     f"GET {P}/mcp/.well-known/oauth-protected-resource")
_add(public("a public bucket's files", discloses=True), f"GET {P}/storage/v1/object/public/{{bucket}}/{{path:path}}")
_add(credential("an end user's codes, links, OAuth codes and client credentials", engine=True),
     f"GET {P}/auth/v1/callback", f"POST {P}/auth/v1/callback", f"GET {P}/auth/v1/verify", f"POST {P}/auth/v1/verify",
     f"POST {P}/auth/v1/sso/saml/acs", f"POST {P}/auth/v1/oauth/signin", f"POST {P}/auth/v1/oauth/signin/mfa",
     f"POST {P}/auth/v1/oauth/signin/email", f"GET {P}/auth/v1/oauth/signin/return", f"GET {P}/auth/v1/oauth/consent",
     f"POST {P}/auth/v1/oauth/consent", f"POST {P}/auth/v1/oauth/token", f"POST {P}/auth/v1/oauth/revoke",
     f"POST {P}/auth/v1/oauth/introspect", f"GET {P}/auth/v1/oauth/userinfo", f"POST {P}/auth/v1/oauth/userinfo")
_add(nobody("a Strata agent token, or an end user's OAuth token, for the project"), f"POST {P}/mcp")
_add(dataplane("anon"), f"GET {P}/rest/v1/", f"POST {P}/auth/v1/signup", f"POST {P}/auth/v1/token",
     f"POST {P}/auth/v1/resend", f"POST {P}/auth/v1/otp", f"POST {P}/auth/v1/sso",
     f"POST {P}/auth/v1/passkeys/authenticate/options", f"POST {P}/auth/v1/passkeys/authenticate/verify")
_add(dataplane("anon", policy=True), f"GET {P}/rest/v1/{{table}}", f"POST {P}/rest/v1/{{table}}",
     f"PATCH {P}/rest/v1/{{table}}", f"DELETE {P}/rest/v1/{{table}}", f"POST {P}/rest/v1/rpc/{{fn}}",
     f"GET {P}/storage/v1/bucket", f"POST {P}/storage/v1/bucket", f"DELETE {P}/storage/v1/bucket/{{bucket}}",
     f"POST {P}/storage/v1/object/list/{{bucket}}", f"DELETE {P}/storage/v1/object/{{bucket}}",
     f"GET {P}/storage/v1/object/{{bucket}}/{{path:path}}", f"POST {P}/storage/v1/object/{{bucket}}/{{path:path}}",
     f"PUT {P}/storage/v1/object/{{bucket}}/{{path:path}}", f"DELETE {P}/storage/v1/object/{{bucket}}/{{path:path}}")
_add(dataplane("user"), f"GET {P}/auth/v1/user", f"PUT {P}/auth/v1/user", f"POST {P}/auth/v1/logout",
     f"GET {P}/auth/v1/factors", f"POST {P}/auth/v1/factors", f"DELETE {P}/auth/v1/factors/{{factor_id}}",
     f"POST {P}/auth/v1/factors/{{factor_id}}/challenge", f"POST {P}/auth/v1/factors/{{factor_id}}/verify",
     f"GET {P}/auth/v1/passkeys", f"POST {P}/auth/v1/passkeys/register/options",
     f"POST {P}/auth/v1/passkeys/register/verify", f"PATCH {P}/auth/v1/passkeys/{{passkey_id}}",
     f"DELETE {P}/auth/v1/passkeys/{{passkey_id}}", f"GET {P}/auth/v1/oauth/grants", f"DELETE {P}/auth/v1/oauth/grants",
     f"GET {P}/auth/v1/oauth/authorizations/{{authorization_id}}",
     f"POST {P}/auth/v1/oauth/authorizations/{{authorization_id}}/consent")
_add(dataplane("service_role"), f"GET {P}/auth/v1/admin/users", f"POST {P}/auth/v1/admin/users",
     f"DELETE {P}/auth/v1/admin/users/{{user_id}}", f"GET {P}/pg/v1/tables", f"POST {P}/pg/v1/query")
# Strata Cache's HTTP API: the service_role key only. The anon key and end users' tokens are refused
# (403): the cache has no per-user rules, so a browser key would read and write every key.
_add(dataplane("service_role"), f"POST {P}/cache/v1", f"POST {P}/cache/v1/pipeline", f"POST {P}/cache/v1/multi-exec")


# ==== operators and secrets =================================================================================
# Decided: operators never read a tenant's credentials or secrets (authz.refuse_operator_secrets: keys,
# passwords, secret values, a backup's download), and never do anything that outlives their time-limited
# grant (authz.refuse_operator for identities and sign-in, authz.refuse_operator_lasting for transfers,
# the customer-managed key, new alert destinations and telemetry exports, security settings and the
# plan). The rules above exclude operator_granted for these routes, and the code refuses them
# (TM-ACCESS-3).
