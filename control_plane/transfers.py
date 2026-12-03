"""Project transfer between tenants (PRJ-07), for example from a developer's personal tenant to
their company's.

An administrator of the source tenant offers the project; an administrator of the destination
accepts it into one of its workspaces. The move is one durable operation:

  1. cut and move (one transaction)
              running compute is metered up to a recorded instant T, under the source tenant;
              operations still in flight on the project are cancelled (they were the source's);
              the source's own configuration and credentials are revoked (below); the project and
              everything that is the project's change owner; compute admitted from T on is the
              destination's;
  2. revoke   the source tenant's access ends: project grants, data grants and project-bound
              service identities are removed, the publishable key, every endpoint password and the
              Strata API-key secret (service_role and anon keys, end users' sessions) are
              replaced, the Postgres endpoint's logins are dropped, and the data plane drops the
              old passwords;
  3. finish   backups (and parked analytics sessions) held under the source's customer-managed
              key are re-encrypted under the destination's key, or the platform's; the offer is
              completed and both tenants' audit logs record it.

Usage up to T stays on the source tenant's ledger; from T it is the destination's. Every interval
is metered once, so there is no gap and no duplicate.

What moves, what is revoked, what stays. Every table that carries a project_id is classified in
TRANSFER_RULES (a test walks the models and fails on one that isn't, so a new table can't be
forgotten):

  move    the project's own data and definitions, and the configuration its end users depend on
          (sign-in providers, the OAuth server, auth settings): re-owned by the destination
          (tenant_id, workspace_id, and the tenant in secret references). Secrets stored for them
          move with them; the destination should replace any it did not create.
  revoke  the source's configuration and credentials: links into accounts the source controls
          (AWS, GitHub, Vercel, Teradata, Enterprise MCP, Fivetran, dbt Cloud, its OTLP collector,
          the Postgres endpoint's logins and allow-list), its people's private assistant
          conversations, memories and terminal history, its agent tokens and service identities.
          Removed or disabled at the move (their secrets retired), never handed to the destination.
  source  history that stays the source's: operations, logs, audit events, usage and ledger,
          alerts, budgets, notification channels, IAM trust bindings, the transfer record. Kept
          under the source tenant; every reader filters by the project's current tenant, so the
          destination never sees the source's history and the source no longer reaches the project.
"""
from __future__ import annotations

from datetime import datetime
from pathlib import Path

from sqlalchemy import delete, select, update

from . import clock, errors, models
from .authz import SYSTEM, audit
from .models import (Alert, AlertRule, Backup, Credential, Delegation, Operation, Principal, Project,
                     ProjectTransfer, Resource, RoleBinding, Secret, Tenant, TelemetryExport)
from .operations import Step, W, workflow
from .states import ACTIVE_COMPUTE

OFFER_TTL_S = 7 * 24 * 3600

MOVE, REVOKE, SOURCE = "move", "revoke", "source"

# Every model with a project_id column: what a transfer does with its rows (see the module's docstring).
TRANSFER_RULES: dict[str, tuple[str, str]] = {
    # -- move: the project's own data, definitions and end-user configuration
    "Resource": (MOVE, "services, branches, endpoints, sessions; analytics session files move folder"),
    "Secret": (MOVE, "live secrets of what moves (those of revoked links are retired first and stay)"),
    "Backup": (MOVE, "re-encrypted under the destination's key or the platform's (finish step)"),
    "Environment": (MOVE, "environments and their limits"),
    "AlertRule": (MOVE, "metric rules start over; the source's open alerts from them are resolved"),
    "MetricPoint": (MOVE, "the project's per-minute performance series"),
    "StrataAuthSettings": (MOVE, "end-user auth settings"),
    "StrataProjectKey": (MOVE, "the API-key signing secret: rotated in the revoke step"),
    "StrataDashboard": (MOVE, "dashboards"),
    "StrataWidget": (MOVE, "dashboard widgets"),
    "StrataNotebook": (MOVE, "notebooks"),
    "StrataNotebookCell": (MOVE, "notebook cells"),
    "StrataTerminalScript": (MOVE, "saved terminal scripts"),
    "StrataTerminalVariable": (MOVE, "terminal script variables (never secret)"),
    "StrataAuthProvider": (MOVE, "end users' sign-in providers"),
    "StrataOauthState": (MOVE, "end-user sign-ins in flight (no tenant)"),
    "StrataAuthMethods": (MOVE, "end users' passkey, phone and SSO settings"),
    "StrataSamlProvider": (MOVE, "end users' SAML identity providers"),
    "StrataSamlDomain": (MOVE, "SAML domain routing"),
    "StrataSmsUsage": (MOVE, "the daily SMS counter"),
    "StrataOauthServer": (MOVE, "the project's OAuth server settings"),
    "StrataOauthClient": (MOVE, "apps registered with the project's OAuth server"),
    "StrataOauthKey": (MOVE, "the OAuth server's signing keys (never revealed to anyone)"),
    "StrataFunction": (MOVE, "function definitions; their environment secret and AWS deployment are dropped"),
    "StrataPipeline": (MOVE, "pipeline definitions, paused for the new owner to review"),
    "StrataPipelineRun": (MOVE, "pipeline run history; runs in flight end"),
    "StrataDbtProject": (MOVE, "the dbt set-up"),
    "StrataDbtJob": (MOVE, "dbt jobs"),
    "StrataDbtRun": (MOVE, "dbt run history; runs in flight end"),
    "StrataProjectActivity": (MOVE, "the activity clock (auto-pause); a project paused for inactivity isn't transferred"),
    "StrataCache": (MOVE, "the cache and its keys; every way in is reset in the revoke step (new internal "
                          "password, customer password cleared, direct access off, allow-list cleared, "
                          "connections closed)"),
    # -- revoke: the source's configuration and credentials
    "Principal": (REVOKE, "project-bound service identities: disabled, credentials revoked"),
    "TelemetryExport": (REVOKE, "the source's OTLP collector: deleted, header secret retired"),
    "StrataAgentToken": (REVOKE, "the source's people's agent tokens: revoked"),
    "StrataTeradataConnection": (REVOKE, "the source's Teradata system and password"),
    "StrataTeradataCloudAccount": (REVOKE, "the source's Teradata cloud account token"),
    "StrataTeradataEmcp": (REVOKE, "the source's Enterprise MCP server token"),
    "StrataGithubState": (REVOKE, "GitHub round trips in flight"),
    "StrataGithubConnection": (REVOKE, "the source's GitHub installation and repository"),
    "StrataGithubPull": (REVOKE, "pull requests of that repository"),
    "StrataGithubRun": (REVOKE, "webhook runs of that repository"),
    "StrataGithubDelivery": (REVOKE, "webhook deliveries of that repository"),
    "StrataAiConversation": (REVOKE, "the source's people's private assistant conversations: deleted"),
    "StrataAiTurn": (REVOKE, "their messages: deleted"),
    "StrataAiToolCall": (REVOKE, "their tool calls: deleted"),
    "StrataAiMemory": (REVOKE, "the assistant's memories written under the source: deleted"),
    "StrataAiEvent": (REVOKE, "what was summarized from those conversations: deleted"),
    "StrataTerminalHistory": (REVOKE, "the source's people's command history: deleted"),
    "StrataAwsConnection": (REVOKE, "the source's AWS account and role"),
    "StrataAwsResource": (REVOKE, "resources linked in that account"),
    "StrataVercelLink": (REVOKE, "links to the source's Vercel projects"),
    "StrataPgEndpoint": (REVOKE, "the Postgres endpoint (its login dropped, allow-list cleared)"),
    "StrataFivetran": (REVOKE, "the source's Fivetran account (its logins dropped)"),
    "StrataDbtCloud": (REVOKE, "the source's dbt Cloud token"),
    # -- source: history that stays the source's (readers filter by the project's tenant)
    "Operation": (SOURCE, "the source's operations; those in flight are cancelled"),
    "Event": (SOURCE, "events the source's operations raised"),
    "AuditEvent": (SOURCE, "the source's audit log"),
    "LogEntry": (SOURCE, "the source's logs"),
    "Alert": (SOURCE, "the source's alerts; open ones are resolved"),
    "UsageEvent": (SOURCE, "usage up to T"),
    "LedgerEntry": (SOURCE, "the ledger up to T"),
    "Budget": (SOURCE, "the source's budgets (over its own spend)"),
    "NotificationChannel": (SOURCE, "the source's channels"),
    "IamTrustBinding": (SOURCE, "the source's IAM bindings; their identities reach nothing of the project"),
    "ProjectTransfer": (SOURCE, "the transfer record (both sides read it)"),
}

# Moved with special handling of their own in _move; every other MOVE model is re-owned generically.
_SPECIAL_MOVE = ("Resource", "Secret")


def view(x: ProjectTransfer) -> dict:
    return {"id": x.id, "project_id": x.project_id, "from_tenant_id": x.from_tenant_id,
            "to_tenant_id": x.to_tenant_id, "to_workspace_id": x.to_workspace_id, "state": x.state,
            "offered_by": x.offered_by, "accepted_by": x.accepted_by, "expires_at": x.expires_at.isoformat(),
            "transferred_at": x.transferred_at.isoformat() if x.transferred_at else None,
            "operation_id": x.operation_id, "result": x.result, "created_at": x.created_at.isoformat()}


def check_destination(db, platform, x: ProjectTransfer, proj: Project, dest: Tenant) -> None:
    """Everything the destination must allow, checked before anything moves."""
    from .limits import check, count_live, override
    from .metering import tenant_plan
    from .models import TenantKey

    if dest.state != "ready":
        raise errors.Conflict(f"the destination tenant is {dest.state}", scope=dest.id)
    allowed = dest.policy.get("allowed_regions") or [dest.home_region]
    if proj.region not in allowed:
        raise errors.Forbidden(f"the destination tenant does not allow region {proj.region}", scope=dest.id,
                               next_step="Allow the region in the destination tenant's policy first.")
    plan = tenant_plan(dest)
    if proj.isolation not in plan.isolation:
        raise errors.Forbidden(f"the destination's {plan.name} plan does not offer {proj.isolation} isolation",
                               scope=dest.id)
    services = {r.service for r in db.scalars(select(Resource).where(
        Resource.project_id == proj.id, Resource.kind == "service", Resource.deleted_at.is_(None)))}
    missing = services - set(plan.services)
    if missing:
        raise errors.Forbidden(f"the destination's {plan.name} plan does not include {sorted(missing)}",
                               scope=dest.id)
    check(count_live(db, Project, Project.tenant_id == dest.id, Project.deleted_at.is_(None)),
          override(dest, "max_projects", plan.max_projects), name="projects", scope=f"tenant:{dest.id}",
          plan=plan.name)
    clash = db.scalars(select(Project.id).where(Project.tenant_id == dest.id, Project.uniq_key == proj.name)).first()
    if clash:
        raise errors.Conflict(f"the destination already has a project named {proj.name}", scope=dest.id,
                              next_step="Rename one of them, then accept again.")
    if proj.state not in ("ready", "suspended"):
        raise errors.Conflict(f"the project is {proj.state}", scope=proj.id,
                              next_step="Wait until the project is ready or suspended.")
    from .api.projects import _refuse_transfer_if_paused

    _refuse_transfer_if_paused(db, proj)  # paused for inactivity: restored first
    # Backups under a customer-managed key are re-encrypted for the new owner: both keys must work.
    # (Named without the other tenant's ID.)
    for tid, whose in ((proj.tenant_id, "the project's current owner"), (dest.id, "the destination")):
        k = db.get(TenantKey, tid)
        if k is not None and k.state not in ("active", "disabled"):
            raise errors.Conflict(f"the customer-managed key of {whose} is {k.state}", scope=proj.id,
                                  next_step="Wait until the key is available again, then accept.")


# ---- workflow ------------------------------------------------------------------------------------------

def _x(w: W) -> ProjectTransfer:
    return w.db.get(ProjectTransfer, w.op.request["transfer_id"])


def _compute(w: W, proj_id: str) -> list[Resource]:
    return [r for r in w.db.scalars(select(Resource).where(Resource.project_id == proj_id,
                                                           Resource.deleted_at.is_(None)))
            if w.p.is_compute(r)]


def _still_this_offer(x: ProjectTransfer, proj: Project) -> None:
    """A transfer operation acts only for its own offer, while it is accepted, on a project that is
    still the offering tenant's (or already moved by an earlier attempt of this operation). A stale
    operation (its offer failed, and the project was offered elsewhere since) never moves it."""
    if x.state != "accepted":
        raise errors.PermanentStepError(f"the transfer is {x.state}", "conflict",
                                        next_step="Make and accept a new offer.")
    if proj is None or proj.tenant_id not in (x.from_tenant_id, x.to_tenant_id):
        raise errors.PermanentStepError("the project no longer belongs to the tenant that offered it", "conflict",
                                        next_step="Make and accept a new offer.")


def _cut_and_move(w: W):
    """One transaction, so nothing can meter the project between the cut and the change of owner."""
    out = _cut(w)
    _move(w)
    return out


def _cut(w: W):
    x = _x(w)
    proj = w.db.get(Project, x.project_id)
    _still_this_offer(x, proj)
    if x.transferred_at is None:
        x.transferred_at = clock.now()
    at: datetime = x.transferred_at
    if proj.tenant_id == x.from_tenant_id:
        for r in _compute(w, proj.id):
            if r.current_cu > 0 and r.state in ACTIVE_COMPUTE:
                w.p.meter(w.db, r, until=at)  # the source pays up to T, not a moment after
            w.p.admission.release(w.db, r)  # and its allowance is no longer held for this project
    return {"transferred_at": at.isoformat()}


def _ref(value, src: str, dst: str):
    """A secret reference (secret://<region>/<tenant>/<id>#v<n>) re-pointed at the new owner."""
    return value.replace(f"/{src}/", f"/{dst}/") if isinstance(value, str) else value


def _move(w: W):
    from .metering import issue_allowances

    x = _x(w)
    proj = w.db.get(Project, x.project_id)
    _still_this_offer(x, proj)
    if proj.tenant_id == x.to_tenant_id:
        return None  # already moved by an earlier attempt
    src, dst, ws = x.from_tenant_id, x.to_tenant_id, x.to_workspace_id
    # What was the source's: its work in flight, its open alerts, its links and private content.
    stopped = _stop_operations(w, proj)
    _resolve_source_alerts(w, proj, src)
    revoked = {name: fn(w, proj) for name, fn in _REVOKE_AT_MOVE}
    _prepare_definitions(w, proj)
    # The project and what is the project's change owner.
    proj.tenant_id, proj.workspace_id = dst, ws
    for r in w.db.scalars(select(Resource).where(Resource.project_id == proj.id)):
        r.tenant_id, r.workspace_id = dst, ws
        refs = r.outputs.get("secret_refs")
        if refs:
            r.outputs = {**r.outputs, "secret_refs": {k: _ref(v, src, dst) for k, v in refs.items()}}
    for sec in w.db.scalars(select(Secret).where(Secret.project_id == proj.id, Secret.tenant_id == src,
                                                 Secret.deleted_at.is_(None))):
        sec.tenant_id = dst
    for name, (rule, _) in TRANSFER_RULES.items():
        if rule != MOVE or name in _SPECIAL_MOVE:
            continue
        model = getattr(models, name)
        cols = model.__table__.columns
        if "tenant_id" not in cols:
            continue
        values = {"tenant_id": dst, **({"workspace_id": ws} if "workspace_id" in cols else {})}
        w.db.execute(update(model).where(model.project_id == proj.id).values(**values)
                     .execution_options(synchronize_session="fetch"))
        refs = [c.name for c in cols if c.name.endswith("_ref")]
        for c in refs:
            for row in w.db.scalars(select(model).where(model.project_id == proj.id,
                                                        getattr(model, c).like(f"%/{src}/%"))):
                setattr(row, c, _ref(getattr(row, c), src, dst))
    w.db.flush()
    _move_session_files(w, proj, src, dst)
    x.result = {**x.result, "operations_cancelled": stopped,
                "revoked": sorted(k for k, v in revoked.items() if v),
                "drop_endpoint_logins": bool(revoked.get("postgres_endpoint") or revoked.get("fivetran")
                                             or x.result.get("drop_endpoint_logins"))}
    issue_allowances(w.db, w.db.get(Tenant, dst), w.p.settings)
    # From T on, the destination admits and pays for the running compute.
    need = w.p.settings.admission_window_s
    for r in _compute(w, proj.id):
        if r.current_cu > 0 and r.state in ACTIVE_COMPUTE:
            w.p.admission.reserve(w.db, r, r.current_cu * need)
    return None


def _stop_operations(w: W, proj: Project) -> int:
    """The source's operations still in flight on the project end: none of them runs for the
    destination (the engine also refuses any whose tenant no longer owns its project)."""
    from .api.projects import _revert_pending

    now = clock.now()
    n = 0
    for op in w.db.scalars(select(Operation).where(Operation.project_id == proj.id, Operation.id != w.op.id,
                                                   Operation.state.in_(("accepted", "running", "awaiting_approval")))):
        if op.state == "awaiting_approval" or (op.state == "accepted" and op.current_step == 0):
            op.state, op.failure_class, op.finished_at = "cancelled", "cancelled", now
            op.failure_reason = "cancelled: the project was transferred to another tenant"
            _revert_pending(w.db, op)
        else:
            op.cancel_requested = True
        n += 1
    from .models import StrataDbtRun, StrataPipelineRun

    for run in w.db.scalars(select(StrataDbtRun).where(StrataDbtRun.project_id == proj.id,
                                                       StrataDbtRun.status.in_(("queued", "running")))):
        run.status, run.finished_at, run.lease_owner, run.lease_until = "cancelled", now, None, None
        run.summary = "cancelled: the project was transferred to another organization"
    for run in w.db.scalars(select(StrataPipelineRun).where(StrataPipelineRun.project_id == proj.id,
                                                            StrataPipelineRun.status.in_(("queued", "running")))):
        run.status, run.finished_at = "failed", now
        run.error = "the project was transferred to another organization"
    return n


def _resolve_source_alerts(w: W, proj: Project, src: str) -> None:
    """The source's alerts on the project can no longer be acted on by it: resolved (its channels
    are told). Rules move with the project and start over for the new owner."""
    from .notify import enqueue, resolve

    for a in w.db.scalars(select(Alert).where(Alert.tenant_id == src, Alert.project_id == proj.id,
                                              Alert.state != "resolved")):
        if resolve(a, note="the project was transferred to another tenant"):
            enqueue(w.db, a, "resolved")
    for rule in w.db.scalars(select(AlertRule).where(AlertRule.project_id == proj.id)):
        rule.state, rule.last_value, rule.last_evaluated_at = "ok", None, None  # (breaches kept: alert keys stay unique)


def _prepare_definitions(w: W, proj: Project) -> None:
    """Definitions that move, without what tied them to the source: a function's environment
    variables (the source's values) and its deployment in the source's AWS account; a pipeline's
    schedule (it sends the project's data out: the new owner reviews and resumes it); leases."""
    from .models import StrataDbtProject, StrataFunction, StrataPipeline
    from .strata.functions.workflow import retire_env

    for fn in w.db.scalars(select(StrataFunction).where(StrataFunction.project_id == proj.id)):
        retire_env(w.db, fn)
        fn.env_secret_ref, fn.env_names = None, []
        fn.arn = fn.url = fn.url_auth_live = fn.schedule_rule_arn = fn.deployed_sha256 = None
        fn.status = "pending"
        fn.status_detail = "transferred from another organization: deploy it to this one's AWS account"
    for p in w.db.scalars(select(StrataPipeline).where(StrataPipeline.project_id == proj.id)):
        p.state, p.next_run_at, p.lease_owner, p.lease_until = "paused", None, None, None
        p.last_note = "paused: the project was transferred from another organization; check the destination"
    for d in w.db.scalars(select(StrataDbtProject).where(StrataDbtProject.project_id == proj.id)):
        d.lease_owner, d.lease_until = None, None


def _analytics(w: W):
    """The analytics adapter, when this platform runs one that keeps session files."""
    if "analytics" not in w.p.registry.names():
        return None
    a = w.p.registry.get("analytics")
    return a if hasattr(a, "move_session") and hasattr(a, "_sealed_path") else None


def _move_session_files(w: W, proj: Project, src: str, dst: str) -> None:
    """Analytics session files live under <data_dir>/analytics/<tenant>/: they follow the session."""
    adapter = _analytics(w)
    if adapter is None:
        return
    for r in w.db.scalars(select(Resource).where(Resource.project_id == proj.id, Resource.service == "analytics",
                                                 Resource.kind == "session")):
        new = adapter.move_session(r.id, src, dst)
        if r.outputs.get("path"):
            r.outputs = {**r.outputs, "path": str(new), "uri": f"duckdb:///{new}"}


# -- revoked at the move: the source's links and private content (rows deleted, secrets retired) --------

def _drop_exports(w: W, proj: Project) -> int:
    now, n = clock.now(), 0
    for exp in w.db.scalars(select(TelemetryExport).where(TelemetryExport.project_id == proj.id,
                                                          TelemetryExport.deleted_at.is_(None))):
        exp.enabled, exp.deleted_at = False, now
        if exp.headers_ref:
            sec = w.db.get(Secret, exp.headers_ref.split("/")[-1].split("#")[0])
            if sec is not None and sec.deleted_at is None:
                sec.deleted_at = now
        n += 1
    return n


def _drop_aws(w: W, proj: Project) -> bool:
    from .strata.aws.routes import remove

    return remove(w.db, proj.id)  # also drops the project's cached AWS credentials


def _drop_github(w: W, proj: Project) -> bool:
    from .models import StrataGithubConnection, StrataGithubState
    from .strata.github.sync import purge

    had = w.db.scalars(select(StrataGithubConnection.id).where(StrataGithubConnection.project_id == proj.id)).first()
    purge(w.db, proj.id)
    w.db.execute(delete(StrataGithubState).where(StrataGithubState.project_id == proj.id))
    return had is not None


def _drop_vercel(w: W, proj: Project) -> int:
    """The links (the variables Strata set in the source's Vercel projects hold keys and passwords
    the revoke step replaces, so they stop working; the source removes them there)."""
    from .models import StrataVercelLink

    return w.db.execute(delete(StrataVercelLink).where(StrataVercelLink.project_id == proj.id)).rowcount or 0


def _drop_teradata(w: W, proj: Project) -> bool:
    from .strata.teradata import remove

    return remove(w.db, proj.id)


def _drop_teradata_cloud(w: W, proj: Project) -> bool:
    from .strata.teradata.cloud import remove

    return remove(w.db, proj.id)


def _drop_emcp(w: W, proj: Project) -> bool:
    from .strata.teradata.emcp import remove

    return remove(w.db, proj.id)


def _drop_fivetran(w: W, proj: Project) -> bool:
    from .models import StrataFivetran
    from .strata.fivetran.core import purge

    had = w.db.get(StrataFivetran, proj.id) is not None
    purge(w.db, proj.id)  # (its logins on the engine are dropped in the revoke step)
    return had


def _drop_dbt_cloud(w: W, proj: Project) -> bool:
    from .strata.dbt.cloud import remove

    return remove(w.db, proj.id)


def _drop_pg_endpoint(w: W, proj: Project) -> bool:
    from .models import StrataPgEndpoint
    from .strata.pipelines.endpoint import purge

    had = w.db.get(StrataPgEndpoint, proj.id) is not None
    purge(w.db, w.p, proj.id)  # (its login on the engine is dropped in the revoke step)
    return had


def _revoke_agent_tokens(w: W, proj: Project) -> int:
    from .models import StrataAgentToken

    now, n = clock.now(), 0
    for t in w.db.scalars(select(StrataAgentToken).where(StrataAgentToken.project_id == proj.id,
                                                         StrataAgentToken.revoked_at.is_(None))):
        t.revoked_at = now
        n += 1
    return n


def _drop_assistant(w: W, proj: Project) -> bool:
    """The assistant's conversations, memories and events on the project were written by and for
    the source's people (prompts, answers, query results, what they asked it to remember): private
    to the source, so they are deleted, not handed to the new owner. The destination starts with an
    empty assistant memory; what it writes from then on is its own."""
    from .strata.assistant import purge_project

    purge_project(w.db, proj.id)
    return True


def _drop_terminal_history(w: W, proj: Project) -> bool:
    from .models import StrataTerminalHistory

    w.db.execute(delete(StrataTerminalHistory).where(StrataTerminalHistory.project_id == proj.id)
                 .execution_options(synchronize_session=False))
    return True


_REVOKE_AT_MOVE: tuple = (
    ("telemetry_exports", _drop_exports),
    ("aws", _drop_aws),
    ("github", _drop_github),
    ("vercel", _drop_vercel),
    ("teradata", _drop_teradata),
    ("teradata_cloud", _drop_teradata_cloud),
    ("enterprise_mcp", _drop_emcp),
    ("fivetran", _drop_fivetran),
    ("dbt_cloud", _drop_dbt_cloud),
    ("postgres_endpoint", _drop_pg_endpoint),
    ("agent_tokens", _revoke_agent_tokens),
    ("assistant", _drop_assistant),
    ("terminal_history", _drop_terminal_history),
)

# Which REVOKE models each handler covers (the revoke step disables the service identities).
REVOKED_BY = {
    "telemetry_exports": ("TelemetryExport",),
    "aws": ("StrataAwsConnection", "StrataAwsResource"),
    "github": ("StrataGithubState", "StrataGithubConnection", "StrataGithubPull", "StrataGithubRun",
               "StrataGithubDelivery"),
    "vercel": ("StrataVercelLink",),
    "teradata": ("StrataTeradataConnection",),
    "teradata_cloud": ("StrataTeradataCloudAccount",),
    "enterprise_mcp": ("StrataTeradataEmcp",),
    "fivetran": ("StrataFivetran",),
    "dbt_cloud": ("StrataDbtCloud",),
    "postgres_endpoint": ("StrataPgEndpoint",),
    "agent_tokens": ("StrataAgentToken",),
    "assistant": ("StrataAiConversation", "StrataAiTurn", "StrataAiToolCall", "StrataAiMemory", "StrataAiEvent"),
    "terminal_history": ("StrataTerminalHistory",),
    "service_identities": ("Principal",),
}


def _revoke(w: W):
    from .crypto import new_publishable_key
    from .workflows import _push_revocation

    x = _x(w)
    proj = w.db.get(Project, x.project_id)
    if proj.tenant_id != x.to_tenant_id:
        raise errors.PermanentStepError("the project is not the destination's", "conflict")
    now = clock.now()
    resource_ids = list(w.db.scalars(select(Resource.id).where(Resource.project_id == proj.id)))
    removed = 0
    for rb in w.db.scalars(select(RoleBinding).where(RoleBinding.tenant_id == x.from_tenant_id)):
        if (rb.scope_type == "project" and rb.scope_id == proj.id) or \
                (rb.scope_type == "data_endpoint" and rb.scope_id in resource_ids):
            w.db.delete(rb)
            removed += 1
    disabled = 0
    for sp in w.db.scalars(select(Principal).where(Principal.project_id == proj.id,
                                                   Principal.tenant_id == x.from_tenant_id)):
        sp.status = "disabled"
        for c in w.db.scalars(select(Credential).where(Credential.principal_id == sp.id,
                                                       Credential.revoked_at.is_(None))):
            c.revoked_at = now
        disabled += 1
    for d in w.db.scalars(select(Delegation).where(Delegation.tenant_id == x.from_tenant_id,
                                                   Delegation.revoked_at.is_(None))):
        if proj.id in (d.scopes or []):
            rest = [s for s in d.scopes if s != proj.id]
            if rest:
                d.scopes = rest
            else:
                d.revoked_at = now
    if not x.result.get("publishable_key_replaced"):
        proj.publishable_key = new_publishable_key()
    if not x.result.get("strata_keys_rotated"):
        _rotate_strata_keys(w, proj)
    if x.result.get("drop_endpoint_logins") and not x.result.get("endpoint_logins_dropped"):
        _drop_endpoint_logins(w, proj)
    if not x.result.get("cache_reset"):
        # Strata Cache: the source's ways in (its direct password, connections) end; a failure
        # fails the step, which is retried (strata/cache/service.py transfer_reset).
        from .strata.cache.service import transfer_reset

        transfer_reset(w.db, w.p, proj)
    rotated = list(x.result.get("rotated", []))
    for r in w.db.scalars(select(Resource).where(Resource.project_id == proj.id, Resource.deleted_at.is_(None))):
        if r.id in rotated or "password" not in r.outputs.get("secret_refs", {}):
            continue
        kind = w.adapter(r).manifest.kinds.get(r.kind)
        if kind is None or "rotate_credentials" not in kind.actions:
            continue
        _push_revocation(w, r)  # the data plane drops the old password before it changes
        w.apply(r, "rotate_credentials")
        rotated.append(r.id)
        w.emit("credentials.rotated", r)
    x.result = {**x.result, "publishable_key_replaced": True, "strata_keys_rotated": True,
                "endpoint_logins_dropped": bool(x.result.get("drop_endpoint_logins")), "rotated": rotated,
                "cache_reset": True,
                "grants_removed": removed, "service_identities_disabled": disabled}
    return None


def _rotate_strata_keys(w: W, proj: Project) -> None:
    """The project's Strata API keys (service_role, anon) and every end user's session are signed
    with one secret: a new secret and generation, as rotating the keys does, so nothing the source
    held still works. End users sign in again."""
    import secrets as pysecrets

    from .crypto import put_secret, rotate_secret, secret_ref
    from .models import StrataProjectKey

    row = w.db.get(StrataProjectKey, proj.id)
    if row is None:
        return
    value = pysecrets.token_urlsafe(48)
    sec = w.db.get(Secret, row.secret_ref.split("/")[-1].split("#")[0])
    if sec is not None and sec.deleted_at is None and sec.tenant_id == proj.tenant_id:
        sec = rotate_secret(w.db, w.p.vault, sec, value)
    else:
        sec = put_secret(w.db, w.p.vault, tenant_id=proj.tenant_id, project_id=proj.id, region=proj.region,
                         name="strata-jwt-secret", value=value)
    row.tenant_id, row.secret_ref, row.generation = proj.tenant_id, secret_ref(sec), row.generation + 1


def _drop_endpoint_logins(w: W, proj: Project) -> None:
    """The Postgres endpoint's logins (the person's, Fivetran's loader and reader): their passwords
    were the source's (revealed to it, or sent to its Fivetran account). The new owner turns the
    endpoint on again for a new login."""
    from .strata.pipelines import endpoint as E

    try:
        backend = E.engine(w.p)
    except errors.Unavailable:
        return  # a simulated engine: no logins exist
    database, owner = E.main_database(w.db, proj)
    for role in E.role_names(owner).values():
        E.drop_login(backend, role, database, owner)


def _finish(w: W):
    x = _x(w)
    proj = w.db.get(Project, x.project_id)
    reencrypted = _reencrypt(w, proj, x.to_tenant_id)
    x.state = "completed"
    x.result = {**x.result, "reencrypted": reencrypted}
    for tid, role in ((x.from_tenant_id, "source"), (x.to_tenant_id, "destination")):
        audit(w.db, SYSTEM, "project.transfer.completed", tenant_id=tid, project_id=proj.id, operation_id=w.op.id,
              result="ok", transfer_id=x.id, role=role, transferred_at=x.transferred_at.isoformat(),
              from_tenant=x.from_tenant_id, to_tenant=x.to_tenant_id)
    w.log(f"project transferred from tenant {x.from_tenant_id} to {x.to_tenant_id} at "
          f"{x.transferred_at.isoformat()}")
    return {"project_id": proj.id, "transferred_at": x.transferred_at.isoformat()}


def _reencrypt(w: W, proj: Project, dst: str) -> int:
    """Backups and parked analytics sessions encrypted under another tenant's customer-managed key
    (the source's) are re-encrypted under the destination's own key, or the platform's: the source
    no longer decides whether the new owner can read them. Idempotent. Errors name no tenant."""
    from .keys import HEADER

    kr = w.p.vault.keyring
    dst_cmk = kr is not None and kr.uses_cmk(dst)

    def redo(path: Path, plain_to: Path | None = None) -> bool:
        blob = path.read_bytes()
        owner = blob[len(HEADER):].partition(b":")[0].decode() if blob.startswith(HEADER) else None
        if owner == dst or (owner is None and not dst_cmk):
            return False
        try:
            data = w.p.vault.decrypt(blob)
            out = w.p.vault.encrypt_for(dst, data) if plain_to is None or dst_cmk else data
        except errors.ControlPlaneError:
            raise errors.StepError("the project's backups are encrypted under the previous owner's customer-managed "
                                   "key, which is unavailable; the transfer finishes once it is available again",
                                   "dependency", next_step="Retry the operation once the key is available.") from None
        target = plain_to if (plain_to is not None and not dst_cmk) else path
        tmp = target.with_name(target.name + ".xfer")
        tmp.write_bytes(out)
        tmp.replace(target)
        if target != path:
            path.unlink(missing_ok=True)
        return True

    n = 0
    for b in w.db.scalars(select(Backup).where(Backup.project_id == proj.id)):
        path = Path((b.artifact or {}).get("path") or "")
        if not path.name or not path.is_file():
            continue
        if redo(path):
            b.artifact = {**b.artifact, "key": "customer" if dst_cmk else "platform"}
            n += 1
    adapter = _analytics(w)
    if adapter is not None:
        for r in w.db.scalars(select(Resource).where(Resource.project_id == proj.id, Resource.service == "analytics",
                                                     Resource.kind == "session", Resource.deleted_at.is_(None))):
            path = adapter.path_for(w.snapshot(r))
            sealed = adapter._sealed_path(path)
            if sealed.is_file() and not path.exists() and redo(sealed, plain_to=path):
                n += 1
    return n


def _failed(w: W, exc: Exception):
    x = w.db.get(ProjectTransfer, w.op.request.get("transfer_id"))
    if x is None or x.state != "accepted":
        return
    proj = w.db.get(Project, x.project_id)
    if proj is not None and proj.tenant_id == x.to_tenant_id:
        # It moved: the offer stays accepted, so retrying the operation finishes revoking.
        x.result = {**x.result, "error": str(exc)[:500]}
        return
    x.state = "failed"
    x.result = {**x.result, "error": str(exc)[:500]}


def _retry(w: W) -> None:
    """Only a transfer still under way can be retried (one that moved and must finish revoking).
    A transfer whose offer failed, or was cancelled, is offered and accepted again: a stale
    operation never moves the project (it may have been offered elsewhere since)."""
    x = w.db.get(ProjectTransfer, w.op.request.get("transfer_id"))
    proj = w.db.get(Project, x.project_id) if x is not None else None
    if x is None or x.state != "accepted" or proj is None or proj.tenant_id != x.to_tenant_id:
        raise errors.Conflict(f"the transfer is {x.state if x is not None else 'gone'}; it can't be retried",
                              scope=w.op.id, next_step="Make and accept a new offer.")


def withdraw_unstarted(db, op) -> None:
    """A transfer operation cancelled before the project moved ends its offer as `cancelled`, so the
    project is not held by an `accepted` offer forever and a new offer can be made."""
    x = db.get(ProjectTransfer, op.request.get("transfer_id"))
    if x is None or x.state != "accepted":
        return
    proj = db.get(Project, x.project_id)
    if proj is not None and proj.tenant_id != x.from_tenant_id:
        return  # it moved: the cancel cannot undo that
    x.state, x.transferred_at = "cancelled", None
    x.result = {**x.result, "cancelled": "the transfer operation was cancelled before the project moved"}


workflow("project.transfer_tenant", Step("cut_and_move", _cut_and_move), Step("revoke", _revoke),
         Step("finish", _finish), on_fail=_failed, on_cancel=lambda w: withdraw_unstarted(w.db, w.op),
         on_retry=_retry)
