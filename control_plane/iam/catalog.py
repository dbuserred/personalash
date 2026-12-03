"""The `strata:` action catalog: every permission check Strata makes, as one IAM action.

Each control-plane action string (what `authz.authorize` and `authz.require_tenant_admin` are called
with, and the MCP / assistant / terminal tool checks) maps to exactly one IAM action here. An action
string that isn't in this table is refused whenever IAM policies are in force for the organization
(`enforce.decide`), and tests/test_strata_iam.py walks every call site and every tool so none is
left out. docs/iam-actions.md is generated from this file (`python -m control_plane.iam.catalog`).

Levels say what each built-in role holds (and so what the managed policies contain):
viewer < editor < owner on a project, workspace or the organization; `admin` is an organization
owner or administrator (owner-only actions say `owner`).

Resources (ARNs) Strata can enforce at, and where:
    arn:strata:<region>:<org-id>:organization/<org-id>    organization-wide actions
    arn:strata:<region>:<org-id>:workspace/<workspace-id> actions on a workspace (creating a project)
    arn:strata:<region>:<org-id>:project/<project-id>     everything inside a project
Every check names the project, workspace or organization it is about; none names a table, branch or
bucket, so policies on Strata's management actions can't be finer than a project. The one place a
finer resource is known is not covered either: row-level security (Postgres policies) is how a
project limits rows and tables for its own end users.
"""
from __future__ import annotations

import json
import sys
from dataclasses import dataclass

from .policy import Catalog, KeySpec

SERVICE = "strata"


@dataclass(frozen=True)
class Action:
    name: str          # without the prefix: CreateProject
    level: str         # viewer | editor | owner | admin | owner-only
    resource: str      # organization | workspace | project
    description: str
    checks: tuple      # the control-plane action strings that map here
    where: str = "API (/v1, /strata/v1)"

    @property
    def iam(self) -> str:
        return f"{SERVICE}:{self.name}"


API = "API (/v1, /strata/v1)"
_A = Action

ACTIONS: list[Action] = [
    # ---- organization
    _A("GetOrganization", "admin", "organization", "Read the organization's settings and offboarding plan",
       ("tenant.read", "tenant.offboarding_plan")),
    _A("UpdateOrganization", "admin", "organization", "Change the organization's name and policy (and its settings: "
                                                       "Require MFA)", ("tenant.update",)),
    _A("ChangePlan", "admin", "organization", "Upgrade the organization's plan", ("tenant.upgrade",)),
    _A("DeleteOrganization", "admin", "organization", "Offboard (delete) the organization", ("tenant.offboard",)),
    _A("RequestLimitIncrease", "admin", "organization", "Ask for higher limits", ("limits.request",)),
    _A("ReadAuditLog", "admin", "organization", "Read and export the audit log", ("audit.read", "audit.export")),
    _A("GetPlacement", "viewer", "project", "See where data is stored (placement, residency)",
       ("placement.read", "residency.read")),
    _A("ManageBudgets", "admin", "organization", "Create budgets", ("budget.create",)),
    _A("GetUsage", "viewer", "project", "Read usage and spend", ("usage.read",)),
    _A("ManageMembers", "admin", "organization", "Add and remove members, invite people and change members' roles "
                                                  "(API and the Team page)",
       ("member.add", "member.remove", "member.invite", "member.change_role")),
    _A("ManageOwners", "owner-only", "organization", "Add and remove owners, or make a member an owner (API and the "
                                                     "Team page)", ("member.add_owner", "member.remove_owner")),
    _A("ManageAgents", "admin", "organization", "Register AI agents in the organization", ("agent.register",)),
    _A("ManageServiceIdentities", "owner", "project", "Create service identities for a project",
       ("service_identity.create",)),
    _A("ManageAccessGrants", "owner", "project", "Share a workspace or project with someone, or stop sharing",
       ("workspace.share", "workspace.unshare", "project.share", "project.unshare")),
    _A("GetWorkspace", "viewer", "workspace", "Read a workspace", ("workspace.read",)),
    _A("CreateWorkspace", "editor", "organization", "Create a workspace (its creator owns it)",
       ("workspace.create",)),
    _A("ManageWorkspaceResources", "editor", "workspace", "Create and delete workspace-level resources",
       ("workspace_resource.create", "workspace_resource.delete")),
    _A("ReadWorkspaceResources", "viewer", "workspace", "List and read workspace-level resources",
       ("workspace_resource.list", "workspace_resource.read")),
    _A("ConfigureSso", "admin", "organization", "Configure enterprise SSO for the organization", ("sso.configure",)),
    _A("GetSsoConfiguration", "admin", "organization", "Read the SSO configuration", ("sso.read",)),
    _A("ManageEncryptionKeys", "admin", "organization", "Connect customer-managed encryption keys", ("key.connect",)),
    _A("GetEncryptionKeys", "admin", "organization", "Read the encryption key configuration", ("key.read",)),
    _A("PublishTemplate", "admin", "organization", "Publish and deprecate project templates",
       ("template.publish", "template.deprecate")),
    _A("ManageNotificationChannels", "admin", "organization", "Create, delete and test notification channels",
       ("notification_channel.create", "notification_channel.delete", "notification_channel.test")),
    _A("ListNotificationChannels", "admin", "organization", "List notification channels", ("notification_channel.list",)),
    _A("GetAlerts", "viewer", "project", "Read alerts and alert rules", ("alert.read", "alert_rule.list")),
    _A("ManageAlerts", "admin", "organization", "Acknowledge, assign and resolve alerts",
       ("alert.acknowledge", "alert.assign", "alert.resolve")),
    _A("ManageAlertRules", "editor", "project", "Create and delete alert rules", ("alert_rule.create", "alert_rule.delete")),
    _A("GetComplianceReports", "admin", "organization", "List and download compliance reports",
       ("compliance.report.list", "compliance.report.download")),
    _A("ManageTelemetryExports", "editor", "project", "Create, delete and flush telemetry exports",
       ("telemetry_export.create", "telemetry_export.delete", "telemetry_export.flush")),
    _A("GetTelemetryExports", "viewer", "project", "List telemetry exports", ("telemetry_export.list",)),
    _A("TransferProject", "editor", "workspace", "Move a project to another workspace or organization",
       ("project.transfer", "project.transfer.offer", "project.transfer.accept", "project.transfer.cancel",
        "project.transfer.list")),
    # ---- projects
    _A("CreateProject", "editor", "workspace", "Create a project", ("project.create",)),
    _A("GetProject", "viewer", "project", "Read a project, its health and settings (and open its terminal)",
       ("project.read", "project.health", "tool.get_project_info"), API + "; MCP; assistant; terminal"),
    _A("UpdateProject", "editor", "project", "Change a project (and its integrations: AWS, GitHub, Teradata)",
       ("project.update",)),
    _A("SuspendProject", "editor", "project", "Pause a project", ("project.suspend",)),
    _A("ResumeProject", "editor", "project", "Resume a paused project, or restore one paused for inactivity",
       ("project.resume", "project.restore")),
    _A("DeleteProject", "owner", "project", "Delete a project", ("project.delete",)),
    _A("ManageAuthSettings", "editor", "project", "Change the project's end-user auth settings and methods",
       ("project.auth_settings", "project.auth_methods")),
    _A("ManageDashboards", "editor", "project", "Create and change dashboards", ("dashboard.write",)),
    _A("GetNotebook", "viewer", "project", "List, open and export notebooks (and the list_notebooks and get_notebook "
                                           "tools)", ("notebook.read", "tool.list_notebooks", "tool.get_notebook"),
       API + "; MCP; assistant"),
    _A("ManageNotebooks", "editor", "project", "Create, change, duplicate, import and delete notebooks, and clear "
                                               "their saved outputs", ("notebook.write",)),
    _A("RunNotebook", "viewer", "project", "Run notebook cells. Each cell also needs its engine's action: "
                                           "strata:ExecuteSql (read-only SQL), strata:RevealKeys (SQL that writes, "
                                           "as in the SQL editor), strata:QueryTeradata or "
                                           "strata:ExecuteTeradataStatement", ("notebook.run",)),
    _A("ListServices", "viewer", "project", "List a project's services", ("service.list",)),
    _A("ManageServices", "editor", "project", "Enable and disable a project's services",
       ("service.enable", "service.disable")),
    _A("DescribeResources", "viewer", "project", "List and read databases, branches and other resources",
       ("resource.list", "resource.read")),
    _A("ManageResources", "editor", "project", "Create, change and delete databases, branches and other resources",
       ("resource.create", "resource.update", "resource.delete")),
    _A("StartStopResources", "editor", "project", "Suspend and resume resources",
       ("resource.suspend", "resource.resume", "resource.start", "resource.stop")),
    _A("RotateKeys", "editor", "project", "Rotate a project's API keys or a resource's credentials",
       ("resource.rotate_credentials",)),
    _A("RevealKeys", "editor", "project", "Reveal a project's API keys and create AI agent tokens",
       ("credentials.reveal",)),
    _A("ExecuteSql", "viewer", "project", "Run SQL (MCP execute_sql, the assistant, the terminal's sql, /v1 data queries)",
       ("data.query", "tool.execute_sql", "terminal.sql"), "API (/v1 MCP data.query); MCP; assistant; terminal"),
    _A("ManageDataGrants", "owner", "project", "Grant access to data", ("data_grant.create",)),
    _A("GetLogs", "viewer", "project", "Read logs", ("logs.read", "tool.get_logs"), API + "; MCP; assistant"),
    _A("GetMetrics", "viewer", "project", "Read metrics", ("metrics.read",)),
    _A("ListBackups", "viewer", "project", "List backups and their coverage", ("backup.list", "backup.coverage")),
    _A("CreateBackup", "editor", "project", "Take a backup", ("backup.create",)),
    _A("RestoreBackup", "owner", "project", "Restore a backup or recover to a point in time",
       ("backup.restore", "backup.pitr")),
    _A("DownloadBackup", "owner", "project", "Download a backup", ("backup.download",)),
    _A("ManageEnvironments", "editor", "project", "Create, change and delete environments",
       ("environment.create", "environment.update", "environment.delete")),
    _A("GetEnvironment", "viewer", "project", "Read environments", ("environment.read",)),
    _A("ReadEnvironmentSecrets", "editor", "project", "Read environment secrets", ("environment.secret.read",)),
    _A("WriteEnvironmentSecrets", "editor", "project", "Write environment secrets", ("environment.secret.write",)),
    _A("GetOperation", "viewer", "project", "Read and list operations", ("operation.read", "operation.list")),
    _A("ManageOperations", "editor", "project", "Cancel and retry operations", ("operation.cancel", "operation.retry")),
    _A("ApproveOperations", "owner", "project", "Approve or reject operations that need approval",
       ("operation.approve", "operation.reject")),
    # ---- the project's MCP tools (agents), the dashboard assistant, the terminal
    _A("ListTables", "viewer", "project", "List tables and generate types (MCP, assistant)",
       ("tool.list_tables", "tool.generate_typescript_types"), "MCP; assistant"),
    _A("ListMigrations", "viewer", "project", "List migrations (MCP, assistant)", ("tool.list_migrations",), "MCP; assistant"),
    _A("GetAdvisors", "viewer", "project", "Read the security and performance advisors (MCP, assistant)",
       ("tool.get_advisors",), "MCP; assistant"),
    _A("ListStorageBuckets", "viewer", "project", "List storage buckets (MCP, assistant)",
       ("tool.list_storage_buckets",), "MCP; assistant"),
    _A("ApplyMigration", "editor", "project", "Apply a schema migration (MCP read-write tokens)",
       ("tool.apply_migration",), "MCP"),
    _A("QueryTeradata", "viewer", "project", "Use the Teradata tools: syntax help, read-only queries (MCP, assistant, dashboard, terminal)",
       ("tool.teradata", "ec.teradata.query"), "MCP; assistant; console; terminal"),
    _A("ExecuteTeradataStatement", "editor", "project", "Run a Teradata statement that may write (MCP, assistant, dashboard, terminal)",
       ("tool.teradata_execute_statement", "ec.teradata.statement"), "MCP; assistant; console; terminal"),
    _A("InvokeEnterpriseMcpTool", "viewer", "project", "Call the project's Teradata Enterprise MCP tools (tdmcp_*; MCP, assistant, dashboard, terminal)",
       ("tool.tdmcp", "ec.emcp.tool"), "MCP; assistant; console; terminal"),
    _A("UseAssistantMemory", "editor", "project", "Let the assistant remember things (its memory tool), and change its memories by hand",
       ("tool.memory", "assistant.memory.write"), "assistant; console (Settings, Memory)"),
    _A("ProposeSql", "viewer", "project", "Let the assistant propose SQL for you to review", ("tool.propose_sql",),
       "assistant"),
    _A("UseTerminal", "viewer", "project", "Open the project's terminal", ("terminal.open",), "terminal"),
    # ---- Transformations (dbt) and the Vercel integration
    _A("ManageTransformations", "editor", "project", "Set up dbt for the project and manage its jobs",
       ("dbt.write",), "console; terminal"),
    _A("RunTransformations", "editor", "project", "Start a dbt run (console, terminal, or the assistant after approval)",
       ("dbt.run", "tool.dbt_trigger_run"), "console; terminal; assistant"),
    _A("ReadTransformations", "viewer", "project", "Read dbt jobs, runs and lineage (assistant)",
       ("tool.dbt_list_jobs", "tool.dbt_last_run", "tool.dbt_model_lineage"), "assistant"),
    _A("ManageVercelLinks", "owner", "project", "Link and unlink Vercel projects (writes the project's keys into Vercel)",
       ("strata.vercel.link", "strata.vercel.unlink"), "console (/strata/v1/projects/{id}/vercel)"),
    # ---- what Strata does in the customer's own AWS account (the AWS integration, Functions) and on
    # the project's Enterprise MCP server: never a viewer-level read (TM-IAM-12)
    _A("CallAws", "editor", "project", "Call an AWS operation with the project's role (/aws/call, the terminal's aws "
                                       "command; any operation, reads too) and verify the role. Operations that "
                                       "change something also need the editor role itself",
       ("aws.call", "aws.verify"), "console; terminal (/strata/v1/projects/{id}/aws)"),
    _A("WriteAwsStorage", "editor", "project", "Write a file into a linked S3 bucket (storage put)",
       ("aws.storage.write",), "console; terminal (/strata/v1/projects/{id}/aws/storage)"),
    _A("ListFunctions", "viewer", "project", "List the project's functions (the list_functions tool)",
       ("tool.list_functions",), "assistant"),
    _A("InvokeFunction", "editor", "project", "Invoke a function (runs code in the customer's AWS account)",
       ("functions.invoke", "tool.invoke_function"), "console; terminal; assistant"),
    _A("ReadFunctionLogs", "editor", "project", "Read a function's CloudWatch logs",
       ("functions.logs", "tool.get_function_logs"), "console; terminal; assistant"),
    _A("InvokeEnterpriseMcpWriteTool", "editor", "project", "Call an Enterprise MCP tool that isn't read-only (also "
                                                            "needs strata:InvokeEnterpriseMcpTool)",
       ("tool.tdmcp_write", "ec.emcp.write_tool"), "MCP; assistant; console; terminal"),
    # ---- end: the customer's AWS account
    # ---- the project's data plane, for OAuth apps (caps attached to an OAuth app)
    _A("CallDataApi", "viewer", "project", "An OAuth app's tokens call the project's REST API and storage",
       ("oauth.api",), "data plane (OAuth access tokens)"),
    _A("CallMcpServer", "viewer", "project", "An OAuth app's tokens call the project's MCP server",
       ("oauth.mcp",), "data plane (OAuth access tokens)"),
    # ---- IAM itself (owners only, always)
    _A("ListPolicies", "admin", "organization", "Read policies, attachments, guardrails and trust bindings (never "
                                                "limited by guardrails)",
       ("iam.read",), "console (/strata/v1/orgs/{id}/iam)"),
    _A("ManagePolicies", "owner-only", "organization", "Create, change and delete policies",
       ("iam.policy.write",), "console (/strata/v1/orgs/{id}/iam)"),
    _A("AttachPolicy", "owner-only", "organization", "Attach and detach policies, boundaries and tags",
       ("iam.attach",), "console (/strata/v1/orgs/{id}/iam)"),
    _A("ManageGuardrails", "owner-only", "organization", "Turn guardrails on and off (never limited by guardrails)",
       ("iam.guardrail.write",), "console (/strata/v1/orgs/{id}/iam)"),
    _A("ManageTrustBindings", "owner-only", "organization", "Create and change AWS IAM trust bindings",
       ("iam.binding.write",), "console (/strata/v1/orgs/{id}/iam)"),
    _A("SimulatePolicy", "admin", "organization", "Use the policy simulator (never limited by guardrails)", ("iam.simulate",),
       "console (/strata/v1/orgs/{id}/iam)"),
]

BY_NAME = {a.name: a for a in ACTIONS}
BY_CHECK: dict[str, Action] = {}
for _a in ACTIONS:
    for _c in _a.checks:
        assert _c not in BY_CHECK, f"{_c} maps to two actions"
        BY_CHECK[_c] = _a

# Actions guardrails never limit: an owner can always see and change guardrails, and try the
# simulator (no lock-out). Explicit Denies in identity policies still apply to them.
NOT_GUARDED = frozenset({"ManageGuardrails", "ListPolicies", "SimulatePolicy"})


def for_check(check: str) -> Action | None:
    return BY_CHECK.get(check)


def for_tool(tool: str) -> Action | None:
    """MCP, assistant: the action a tool call needs."""
    if tool in ("teradata_execute_statement",):
        return BY_CHECK["tool.teradata_execute_statement"]
    if tool.startswith("teradata_"):
        return BY_CHECK["tool.teradata"]
    if tool.startswith("tdmcp_"):
        return BY_CHECK["tool.tdmcp"]
    if tool in TOOL_CHECKS:
        return BY_CHECK[TOOL_CHECKS[tool]]
    return BY_CHECK.get("tool." + tool)


# Tools that need the same action as a route does (deploying a function is changing the project, as
# POST .../functions and :deploy are).
TOOL_CHECKS = {"deploy_function": "project.update"}


# ---- condition keys Strata evaluates ------------------------------------------------------------------

KEYS: list[KeySpec] = [
    KeySpec("aws:SourceIp", "IpAddress"),
    KeySpec("aws:CurrentTime", "Date"),
    KeySpec("aws:EpochTime", "Numeric"),
    KeySpec("aws:SecureTransport", "Bool"),
    KeySpec("strata:CurrentHour", "Numeric"),
    KeySpec("strata:DayOfWeek", "String"),
    KeySpec("aws:MultiFactorAuthPresent", "Bool"),
    KeySpec("aws:MultiFactorAuthAge", "Numeric"),
    KeySpec("strata:MfaAge", "Numeric"),
    KeySpec("aws:PrincipalArn", "Arn"),
    KeySpec("aws:PrincipalAccount", "String"),
    KeySpec("aws:userid", "String"),
    KeySpec("aws:username", "String"),
    KeySpec("strata:PrincipalId", "String"),
    KeySpec("strata:PrincipalName", "String"),
    KeySpec("strata:PrincipalType", "String"),
    KeySpec("strata:PrincipalTag/", "String", prefix=True),
    KeySpec("strata:PrincipalTagKeys", "String", multi=True),
    KeySpec("strata:OrgId", "String"),
    KeySpec("strata:ProjectId", "String"),
    KeySpec("strata:Environment", "String"),
    KeySpec("strata:ProjectPlan", "String"),
    KeySpec("strata:RequestedRegion", "String"),
    KeySpec("strata:Client", "String"),
    KeySpec("strata:OAuthClientId", "String"),
    KeySpec("strata:OAuthScopes", "String", multi=True),
]

KEY_DOCS = {
    "aws:SourceIp": "The caller's IP address (the trusted client address: behind the load balancer and CloudFront, "
                    "the real client's). Absent for OAuth-token checks on the data plane.",
    "aws:CurrentTime": "The time of the request (UTC).",
    "aws:EpochTime": "The time of the request, in seconds since 1970.",
    "aws:SecureTransport": "true when the request came over HTTPS.",
    "strata:CurrentHour": "The hour of the request, 0-23, UTC (for business hours: AWS has no time-of-day key).",
    "strata:DayOfWeek": "The day of the request, UTC: Mon, Tue, Wed, Thu, Fri, Sat, Sun.",
    "aws:MultiFactorAuthPresent": "Dashboard members: true when the account signs in with two-factor authentication "
                                  "(every session of such an account passed it). Absent for agent tokens and AWS IAM "
                                  "sign-ins (Strata can't see whether the AWS session used MFA).",
    "aws:MultiFactorAuthAge": "Seconds since the member's two-factor sign-in (the age of the session).",
    "strata:MfaAge": "The same as aws:MultiFactorAuthAge.",
    "aws:PrincipalArn": "AWS IAM sign-ins: the role ARN (assumed-role sessions normalized to "
                        "arn:aws:iam::<account>:role/<name>, without a path) or the user ARN.",
    "aws:PrincipalAccount": "AWS IAM sign-ins: the AWS account ID.",
    "aws:userid": "AWS IAM sign-ins: the unique ID (AROA…:<session name> for a role).",
    "aws:username": "AWS IAM sign-ins: the role session name or the user name. Members: their email address.",
    "strata:PrincipalId": "The Strata principal ID (member, agent, IAM binding identity).",
    "strata:PrincipalName": "The principal's name (a member's email, an agent's name, the binding's name).",
    "strata:PrincipalType": "member, agent, iam or service.",
    "strata:PrincipalTag/": "Tags an owner set on the member, agent token or IAM trust binding (strata:PrincipalTag/team).",
    "strata:PrincipalTagKeys": "The keys of those tags (multi-valued).",
    "strata:OrgId": "The organization's ID.",
    "strata:ProjectId": "The project's ID, when the request is about a project.",
    "strata:Environment": "The environment a service identity is bound to (its name), when it is.",
    "strata:ProjectPlan": "The project's plan (free, payg, ...).",
    "strata:RequestedRegion": "The region of the project (or the organization's home region).",
    "strata:Client": "The client: api, console, cli, sdk, mcp, terminal, ...",
    "strata:OAuthClientId": "OAuth app caps: the app's client ID.",
    "strata:OAuthScopes": "OAuth app caps: the token's scopes (multi-valued).",
}

RESOURCE_TYPES = ["organization", "workspace", "project"]


def catalog() -> Catalog:
    return Catalog(service=SERVICE, actions=[a.name for a in ACTIONS], keys=KEYS, resource_types=RESOURCE_TYPES)


def aws_catalog() -> Catalog:
    """For AWS session policies (Part C): any service's actions and keys; structure only."""
    return Catalog(service="aws", actions=[], keys=[], resource_types=[], arn_prefix="arn:", other_services_ok=True)


def arn(region: str, org: str, rtype: str, rid: str) -> str:
    return f"arn:{SERVICE}:{region or ''}:{org}:{rtype}/{rid}"


LEVEL_ORDER = {"viewer": 1, "editor": 2, "owner": 3, "admin": 3, "owner-only": 4}


def as_json() -> dict:
    return {"service": SERVICE, "arn_format": "arn:strata:<region>:<org-id>:<type>/<id>",
            "resource_types": RESOURCE_TYPES,
            "actions": [{"action": a.iam, "level": a.level, "resource": a.resource, "description": a.description,
                         "checks": list(a.checks), "enforced_at": a.where} for a in ACTIONS],
            "condition_keys": [{"key": k.name + ("<tag-key>" if k.prefix else ""), "type": k.type,
                                "multi_valued": k.multi, "description": KEY_DOCS.get(k.name, "")} for k in KEYS]}


def markdown() -> str:
    out = ["# Strata IAM actions", "",
           "Generated from `control_plane/iam/catalog.py` (`python -m control_plane.iam.catalog > docs/iam-actions.md`).",
           "Every permission check Strata makes maps to exactly one action. See \"AWS IAM\" in docs/strata.md.", "",
           "Resource ARNs: `arn:strata:<region>:<org-id>:organization/<org-id>`, "
           "`arn:strata:<region>:<org-id>:workspace/<workspace-id>`, `arn:strata:<region>:<org-id>:project/<project-id>`. "
           "Policies can't be finer than a project: no check names a table, branch or bucket.", "",
           "Level: the least built-in role that holds the action (viewer < editor < owner; admin = organization "
           "owner or administrator; owner-only = organization owner).", "",
           "| Action | Level | Resource | What | Checks | Enforced at |", "|---|---|---|---|---|---|"]
    for a in ACTIONS:
        out.append(f"| `{a.iam}` | {a.level} | {a.resource} | {a.description} | "
                   f"{', '.join('`' + c + '`' for c in a.checks)} | {a.where} |")
    out += ["", "## Condition keys", "", "| Key | Type | Description |", "|---|---|---|"]
    for k in KEYS:
        out.append(f"| `{k.name}{'<tag-key>' if k.prefix else ''}` | {k.type}{' (multi-valued)' if k.multi else ''} | "
                   f"{KEY_DOCS.get(k.name, '')} |")
    out += ["", "Operators: StringEquals, StringNotEquals, StringEqualsIgnoreCase, StringNotEqualsIgnoreCase, "
            "StringLike, StringNotLike, NumericEquals, NumericNotEquals, NumericLessThan(Equals), "
            "NumericGreaterThan(Equals), DateEquals, DateNotEquals, DateLessThan(Equals), DateGreaterThan(Equals), "
            "Bool, IpAddress, NotIpAddress, ArnEquals, ArnLike, ArnNotEquals, ArnNotLike, Null; each (but Null) "
            "with the IfExists suffix; ForAllValues: and ForAnyValue: for multi-valued keys.", "",
            "Policy variables: `${strata:PrincipalId}`, `${strata:PrincipalName}`, `${strata:OrgId}`, "
            "`${strata:ProjectId}`, `${strata:PrincipalTag/<key>}`, `${aws:username}`, `${aws:userid}`, "
            "`${aws:PrincipalAccount}`, `${aws:SourceIp}`, with a default as `${key, 'default'}`, and `${*}`, "
            "`${?}`, `${$}` for the literal characters.", ""]
    return "\n".join(out)


if __name__ == "__main__":
    if sys.argv[1:] == ["--json"]:
        print(json.dumps(as_json(), indent=2))
    else:
        print(markdown(), end="")
