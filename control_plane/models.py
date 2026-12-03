"""Control-plane data model.

Hierarchy (TEN-07, PRJ-01, PRJ-02, PRJ-04): tenant > workspace > project > service > entity >
branch > endpoint. Every row that belongs to a tenant carries `tenant_id` (TEN-01), and
project-scoped rows carry `workspace_id` and `project_id` too.
"""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import (JSON, BigInteger, Boolean, Float, ForeignKey, Index, Integer, String, Text, event,
                        UniqueConstraint, text)
from sqlalchemy.orm import Mapped, mapped_column

from . import clock
from .db import Base, UTCDateTime, new_id


def _now():
    return clock.now()


def _id(prefix: str):
    return lambda: new_id(prefix)


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now, onupdate=_now)


# ---- tenancy -------------------------------------------------------------------------------

class Tenant(TimestampMixin, Base):
    __tablename__ = "tenants"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("tnt"))
    slug: Mapped[str] = mapped_column(String(63), unique=True)
    name: Mapped[str] = mapped_column(String(200))
    home_region: Mapped[str] = mapped_column(String(32))
    plan: Mapped[str] = mapped_column(String(32), default="free")
    paid_opt_in: Mapped[bool] = mapped_column(Boolean, default=False)
    billing_ref: Mapped[str | None] = mapped_column(String(100), nullable=True)
    # onboarding -> ready -> suspended / offboarding -> deleted
    state: Mapped[str] = mapped_column(String(16), default="onboarding")
    state_reason: Mapped[str | None] = mapped_column(String(500), nullable=True)
    state_changed_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now)
    verified: Mapped[bool] = mapped_column(Boolean, default=False)
    # Tenant policy: allowed regions, isolation choices, regulated rules, limit overrides.
    policy: Mapped[dict] = mapped_column(JSON, default=dict)
    onboarding_checks: Mapped[dict] = mapped_column(JSON, default=dict)
    # The cell that serves this tenant within its home region (HA-07).
    cell: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    # Who created it, for the per-account cap on Free organizations (limits.check_free_orgs): the
    # Strata account (console), and the address it was created with (the account's at the time, or
    # the one given to POST /v1/signup or Git sign-up, lower case). Neither changes when ownership
    # does. Both None for tenants a platform administrator onboarded (POST /v1/tenants).
    created_by_account: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    created_by_email: Mapped[str | None] = mapped_column(String(320), nullable=True, index=True)


class Workspace(TimestampMixin, Base):
    __tablename__ = "workspaces"
    __table_args__ = (UniqueConstraint("tenant_id", "name", name="uq_workspace_name"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("wsp"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    name: Mapped[str] = mapped_column(String(100))
    owner_id: Mapped[str] = mapped_column(String(32))
    is_default: Mapped[bool] = mapped_column(Boolean, default=False)


class Project(TimestampMixin, Base):
    __tablename__ = "projects"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("prj"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    workspace_id: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), index=True)
    name: Mapped[str] = mapped_column(String(63))
    region: Mapped[str] = mapped_column(String(32))
    isolation: Mapped[str] = mapped_column(String(16), default="shared")
    plan: Mapped[str | None] = mapped_column(String(32), nullable=True)  # None = tenant's plan
    state: Mapped[str] = mapped_column(String(16), default="creating")
    state_reason: Mapped[str | None] = mapped_column(String(500), nullable=True)
    state_changed_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now)
    publishable_key: Mapped[str] = mapped_column(String(64), unique=True)
    regulated: Mapped[bool] = mapped_column(Boolean, default=False)
    # Approval rules for delegated agent calls, idle window override, etc.
    policy: Mapped[dict] = mapped_column(JSON, default=dict)
    # Unique per tenant while live; cleared on delete so the name can be reused.
    uniq_key: Mapped[str | None] = mapped_column(String(200), nullable=True)
    deleted_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    # The template it was created from, if any: {publisher, name, version} (PRJ-05).
    template: Mapped[dict] = mapped_column(JSON, default=dict)
    __table_args__ = (UniqueConstraint("tenant_id", "uniq_key", name="uq_project_name"),)


class Resource(TimestampMixin, Base):
    """Every managed thing below the project, plus workspace resources (project_id NULL).

    kind: service | database | branch | endpoint | session | bucket | notebook | sql_file | dataset
    `spec` is what the customer asked for, `observed` what the engine reports (API-08).
    """
    __tablename__ = "resources"
    __table_args__ = (
        UniqueConstraint("tenant_id", "uniq_key", name="uq_resource_name"),
        Index("ix_resources_project_kind", "project_id", "kind"),
        Index("ix_resources_kind_updated", "kind", "updated_at"),  # the gateway's incremental sync
        # Only the running computes (current_cu > 0), a few hundred among a million rows: placement,
        # metering and the idle sweep read them on every wake and every pass.
        Index("ix_resources_running", "region", postgresql_where=text("current_cu > 0"),
              sqlite_where=text("current_cu > 0")),
    )
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("res"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    workspace_id: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), index=True)
    project_id: Mapped[str | None] = mapped_column(ForeignKey("projects.id"), nullable=True)
    parent_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    service: Mapped[str] = mapped_column(String(32))
    kind: Mapped[str] = mapped_column(String(32))
    name: Mapped[str] = mapped_column(String(63))
    spec: Mapped[dict] = mapped_column(JSON, default=dict)
    observed: Mapped[dict] = mapped_column(JSON, default=dict)
    outputs: Mapped[dict] = mapped_column(JSON, default=dict)
    state: Mapped[str] = mapped_column(String(16), default="creating")
    internal_state: Mapped[str | None] = mapped_column(String(32), nullable=True)
    state_reason: Mapped[str | None] = mapped_column(String(500), nullable=True)
    state_changed_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now)
    observed_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    generation: Mapped[int] = mapped_column(Integer, default=1)
    observed_generation: Mapped[int] = mapped_column(Integer, default=0)
    region: Mapped[str] = mapped_column(String(32))
    isolation: Mapped[str] = mapped_column(String(16), default="shared")
    current_cu: Mapped[float] = mapped_column(Float, default=0.0)
    # Internal placement (cell, host, software version). Never returned by the public API (SUB-01).
    placement: Mapped[dict] = mapped_column(JSON, default=dict)
    adapter_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    last_operation_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    last_activity_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    metered_until: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    reserved_cu_s: Mapped[float] = mapped_column(Float, default=0.0)
    expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    uniq_key: Mapped[str | None] = mapped_column(String(300), nullable=True)
    deleted_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    # The project environment this resource belongs to (PRJ-06). None for services and databases,
    # which every environment shares.
    environment_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)


# ---- identity --------------------------------------------------------------------------------

class Principal(TimestampMixin, Base):
    """A user, service identity, agent or platform operator."""
    __tablename__ = "principals"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("usr"))
    tenant_id: Mapped[str | None] = mapped_column(ForeignKey("tenants.id"), nullable=True, index=True)
    kind: Mapped[str] = mapped_column(String(16))  # user | service | agent | operator
    name: Mapped[str] = mapped_column(String(200))
    email: Mapped[str | None] = mapped_column(String(200), nullable=True)
    # Service identities are bound to one project.
    project_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="active")
    auth_source: Mapped[str] = mapped_column(String(16), default="email")  # email | sso | git | token
    # A service identity may be bound to one environment of its project (PRJ-06).
    environment_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    # The identity at an external provider: "<issuer>|<subject>" for SSO, "github|<id>" for Git
    # sign-in (TEN-02). Unique within a tenant, so one external identity is one principal there: a
    # person at an identity provider several tenants use is a member of each. A Git identity is
    # one principal in all (Git sign-in finds it without a tenant); SSO issuers are https URLs,
    # so "github|" is only ever Git sign-in's.
    external_id: Mapped[str | None] = mapped_column(String(300), nullable=True)
    __table_args__ = (UniqueConstraint("tenant_id", "external_id", name="uq_principal_tenant_external_id"),
                      Index("uq_principal_git_external_id", "external_id", unique=True,
                            postgresql_where=text("external_id LIKE 'github|%'"),
                            sqlite_where=text("external_id LIKE 'github|%'")))


class Credential(TimestampMixin, Base):
    """Opaque API tokens (`cpk_<prefix>_<secret>`), stored as SHA-256 only."""
    __tablename__ = "credentials"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("cred"))
    principal_id: Mapped[str] = mapped_column(ForeignKey("principals.id"), index=True)
    tenant_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    name: Mapped[str] = mapped_column(String(100))
    prefix: Mapped[str] = mapped_column(String(16), unique=True)
    secret_hash: Mapped[str] = mapped_column(String(64))
    expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class RoleBinding(TimestampMixin, Base):
    """Grants flow down and add up (TEN-07): tenant > workspace > project."""
    __tablename__ = "role_bindings"
    __table_args__ = (UniqueConstraint("principal_id", "scope_type", "scope_id", name="uq_binding"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("rb"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    principal_id: Mapped[str] = mapped_column(ForeignKey("principals.id"), index=True)
    scope_type: Mapped[str] = mapped_column(String(16))  # tenant | workspace | project
    scope_id: Mapped[str] = mapped_column(String(32), index=True)
    role: Mapped[str] = mapped_column(String(16))  # tenant: owner|admin|billing|member; else owner|editor|viewer
    granted_by: Mapped[str | None] = mapped_column(String(32), nullable=True)


class OperatorGrant(TimestampMixin, Base):
    """Time-limited, scoped, logged operator access to one tenant (TEN-02)."""
    __tablename__ = "operator_grants"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("opg"))
    operator_id: Mapped[str] = mapped_column(ForeignKey("principals.id"), index=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    role: Mapped[str] = mapped_column(String(16))  # viewer | editor
    reason: Mapped[str] = mapped_column(String(500))
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime())
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class Delegation(TimestampMixin, Base):
    """A person's grant to an agent, revocable independently of the person's own access (TEN-03)."""
    __tablename__ = "delegations"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("dlg"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    person_id: Mapped[str] = mapped_column(ForeignKey("principals.id"))
    agent_id: Mapped[str] = mapped_column(ForeignKey("principals.id"))
    # Optional narrowing: list of project/workspace ids the delegation covers. Empty = all the person may reach.
    scopes: Mapped[list] = mapped_column(JSON, default=list)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class SigningKey(TimestampMixin, Base):
    """Token signing keys. Rotation keeps the previous key valid for verification until
    `verify_until`; revocation invalidates it at once (TEN-06)."""
    __tablename__ = "signing_keys"
    kid: Mapped[str] = mapped_column(String(32), primary_key=True)
    secret_enc: Mapped[str] = mapped_column(Text)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    verify_until: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class Secret(TimestampMixin, Base):
    """Regional secret storage. Everything else holds only the reference (TEN-06)."""
    __tablename__ = "secrets"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("sec"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    project_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    region: Mapped[str] = mapped_column(String(32))
    name: Mapped[str] = mapped_column(String(100))
    version: Mapped[int] = mapped_column(Integer, default=1)
    value_enc: Mapped[str] = mapped_column(Text)
    deleted_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    environment_id: Mapped[str | None] = mapped_column(String(32), nullable=True)


# ---- operations, workflows, events -----------------------------------------------------------

class Operation(TimestampMixin, Base):
    """Every accepted mutation, and every workflow, is an operation (API-03, API-06)."""
    __tablename__ = "operations"
    __table_args__ = (Index("ix_operations_runnable", "state", "next_attempt_at"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("op"))
    tenant_id: Mapped[str | None] = mapped_column(String(32), index=True, nullable=True)
    workspace_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    project_id: Mapped[str | None] = mapped_column(String(32), index=True, nullable=True)
    resource_id: Mapped[str | None] = mapped_column(String(32), index=True, nullable=True)
    type: Mapped[str] = mapped_column(String(64))
    # awaiting_approval | accepted | running | succeeded | failed | cancelled
    state: Mapped[str] = mapped_column(String(24), default="accepted")
    progress: Mapped[int] = mapped_column(Integer, default=0)
    steps: Mapped[list] = mapped_column(JSON, default=list)
    current_step: Mapped[int] = mapped_column(Integer, default=0)
    request: Mapped[dict] = mapped_column(JSON, default=dict)
    result: Mapped[dict] = mapped_column(JSON, default=dict)
    trigger: Mapped[str] = mapped_column(String(16), default="api")  # api | event | schedule | failure
    requester_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    on_behalf_of: Mapped[str | None] = mapped_column(String(32), nullable=True)  # delegating person
    actor_id: Mapped[str | None] = mapped_column(String(32), nullable=True)  # agent
    delegation_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    client: Mapped[str] = mapped_column(String(16), default="api")
    correlation_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    idempotency_key: Mapped[str | None] = mapped_column(String(200), nullable=True)
    failure_class: Mapped[str | None] = mapped_column(String(32), nullable=True)
    failure_reason: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    next_step: Mapped[str | None] = mapped_column(String(500), nullable=True)
    estimate: Mapped[dict] = mapped_column(JSON, default=dict)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    next_attempt_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    lease_owner: Mapped[str | None] = mapped_column(String(64), nullable=True)
    lease_until: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    approved_by: Mapped[str | None] = mapped_column(String(32), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class IdempotencyKey(Base):
    """Scoped to the tenant and the workspace or project acted in, not the client (API-02)."""
    __tablename__ = "idempotency_keys"
    __table_args__ = (UniqueConstraint("tenant_scope", "scope_id", "key", name="uq_idempotency"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_scope: Mapped[str] = mapped_column(String(64))
    scope_id: Mapped[str] = mapped_column(String(64))
    key: Mapped[str] = mapped_column(String(200))
    request_hash: Mapped[str] = mapped_column(String(64))
    operation_id: Mapped[str] = mapped_column(String(32))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), index=True)


class Event(Base):
    """Resource and failure events that start workflows (API-06)."""
    __tablename__ = "events"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("evt"))
    tenant_id: Mapped[str | None] = mapped_column(String(32), index=True, nullable=True)
    project_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    resource_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    service: Mapped[str | None] = mapped_column(String(32), nullable=True)
    type: Mapped[str] = mapped_column(String(64))  # e.g. resource.created, credentials.rotated, failure.host_lost
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now)
    processed_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True, index=True)


class Schedule(Base):
    __tablename__ = "schedules"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    workflow: Mapped[str] = mapped_column(String(64))
    tenant_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    resource_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    interval_s: Mapped[int] = mapped_column(Integer)
    next_run_at: Mapped[datetime] = mapped_column(UTCDateTime())
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)


# ---- audit, observability ----------------------------------------------------------------------

class AuditEvent(Base):
    """Requester, policy decision, resource and result (TEN-02). Kept after deletion."""
    __tablename__ = "audit_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[str | None] = mapped_column(String(32), index=True, nullable=True)
    workspace_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    project_id: Mapped[str | None] = mapped_column(String(32), index=True, nullable=True)
    requester_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    on_behalf_of: Mapped[str | None] = mapped_column(String(32), nullable=True)
    actor_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    action: Mapped[str] = mapped_column(String(64))
    resource_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    operation_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    decision: Mapped[str] = mapped_column(String(8))  # allow | deny
    policy: Mapped[str | None] = mapped_column(String(200), nullable=True)
    result: Mapped[str | None] = mapped_column(String(32), nullable=True)
    client: Mapped[str | None] = mapped_column(String(16), nullable=True)
    correlation_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now, index=True)


class LogEntry(Base):
    """Project logs, tenant-scoped, kept in the project's region, redacted (OBS-02)."""
    __tablename__ = "log_entries"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    project_id: Mapped[str | None] = mapped_column(String(32), index=True, nullable=True)
    region: Mapped[str] = mapped_column(String(32))
    service: Mapped[str] = mapped_column(String(32))
    resource_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    request_id: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    level: Mapped[str] = mapped_column(String(8))
    message: Mapped[str] = mapped_column(Text)
    attrs: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now, index=True)


class Alert(TimestampMixin, Base):
    """A durable record an administrator can acknowledge, assign and resolve (OBS-04)."""
    __tablename__ = "alerts"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("alr"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    project_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    resource_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    kind: Mapped[str] = mapped_column(String(32))  # cap | budget | deployment_failed | recovery | incident
    severity: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str] = mapped_column(String(500))
    action_required: Mapped[str | None] = mapped_column(String(500), nullable=True)
    state: Mapped[str] = mapped_column(String(16), default="open")  # open | acknowledged | resolved
    assignee_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    dedupe_key: Mapped[str | None] = mapped_column(String(200), nullable=True, unique=True)
    history: Mapped[list] = mapped_column(JSON, default=list)


class Incident(TimestampMixin, Base):
    """A platform incident shown on affected projects' health (OBS-01)."""
    __tablename__ = "incidents"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("inc"))
    region: Mapped[str] = mapped_column(String(32))
    services: Mapped[list] = mapped_column(JSON, default=list)
    title: Mapped[str] = mapped_column(String(300))
    resolved_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


# ---- metering and spend ------------------------------------------------------------------------

class UsageEvent(Base):
    """Raw usage, append-only, recorded once per event_id (FIN-01). The ledger is derived."""
    __tablename__ = "usage_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String(200), unique=True)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    workspace_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    project_id: Mapped[str | None] = mapped_column(String(32), index=True, nullable=True)
    service: Mapped[str] = mapped_column(String(32))
    resource_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    operation_id: Mapped[str | None] = mapped_column(String(32), index=True, nullable=True)
    environment_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    unit: Mapped[str] = mapped_column(String(32))
    quantity: Mapped[float] = mapped_column(Float)
    region: Mapped[str] = mapped_column(String(32))
    isolation: Mapped[str] = mapped_column(String(16))
    occurred_at: Mapped[datetime] = mapped_column(UTCDateTime())
    received_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now)


class LedgerEntry(Base):
    """One billing effect per usage event, rated at the approved price version."""
    __tablename__ = "ledger_entries"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String(200), unique=True)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    workspace_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    project_id: Mapped[str | None] = mapped_column(String(32), index=True, nullable=True)
    service: Mapped[str] = mapped_column(String(32))
    resource_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    operation_id: Mapped[str | None] = mapped_column(String(32), index=True, nullable=True)
    environment_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    unit: Mapped[str] = mapped_column(String(32))
    quantity: Mapped[float] = mapped_column(Float)
    region: Mapped[str] = mapped_column(String(32))
    isolation: Mapped[str] = mapped_column(String(16))
    plan: Mapped[str] = mapped_column(String(32))
    price_version: Mapped[str] = mapped_column(String(32))
    unit_price: Mapped[float] = mapped_column(Float)
    amount: Mapped[float] = mapped_column(Float)
    period: Mapped[str] = mapped_column(String(7), index=True)  # billed period, YYYY-MM
    usage_period: Mapped[str] = mapped_column(String(7))  # when usage occurred
    adjustment: Mapped[bool] = mapped_column(Boolean, default=False)
    adjustment_label: Mapped[str | None] = mapped_column(String(200), nullable=True)
    skew_flagged: Mapped[bool] = mapped_column(Boolean, default=False)
    occurred_at: Mapped[datetime] = mapped_column(UTCDateTime())


class BillingPeriod(Base):
    __tablename__ = "billing_periods"
    __table_args__ = (UniqueConstraint("tenant_id", "period", name="uq_billing_period"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[str] = mapped_column(String(32))
    period: Mapped[str] = mapped_column(String(7))
    finalized_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class Allowance(Base):
    """A tenant's cap, divided among regions in advance (FIN-02). Admission in a region only
    ever touches that region's row, so no admission waits on another region."""
    __tablename__ = "allowances"
    __table_args__ = (UniqueConstraint("tenant_id", "region", "period", name="uq_allowance"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    region: Mapped[str] = mapped_column(String(32))
    period: Mapped[str] = mapped_column(String(7))
    granted_cu_s: Mapped[float] = mapped_column(Float)
    consumed_cu_s: Mapped[float] = mapped_column(Float, default=0.0)
    reserved_cu_s: Mapped[float] = mapped_column(Float, default=0.0)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now, onupdate=_now)


class Budget(TimestampMixin, Base):
    __tablename__ = "budgets"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("bdg"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    project_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    amount: Mapped[float] = mapped_column(Float)  # currency per period
    block: Mapped[bool] = mapped_column(Boolean, default=False)
    thresholds: Mapped[list] = mapped_column(JSON, default=lambda: [0.5, 0.8, 1.0])


# ---- backups -----------------------------------------------------------------------------------

class Backup(TimestampMixin, Base):
    __tablename__ = "backups"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("bkp"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    workspace_id: Mapped[str] = mapped_column(String(32))
    project_id: Mapped[str] = mapped_column(String(32), index=True)
    resource_id: Mapped[str] = mapped_column(String(32), index=True)
    service: Mapped[str] = mapped_column(String(32))
    kind: Mapped[str] = mapped_column(String(16))  # automatic | manual
    state: Mapped[str] = mapped_column(String(16), default="creating")
    region: Mapped[str] = mapped_column(String(32))
    size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    artifact: Mapped[dict] = mapped_column(JSON, default=dict)  # internal location, never returned
    encrypted: Mapped[bool] = mapped_column(Boolean, default=True)
    expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    legal_hold: Mapped[bool] = mapped_column(Boolean, default=False)
    operation_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    deleted_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


# ---- Phase 1: regional state, availability, safe change ---------------------------------------

class WriterLease(Base):
    """Who may write a home region's records, at which epoch (REC-01, HA-05).

    The authoritative copy lives in the recovery region's store. Every confirmed Tier 0 write
    checks it there, so once failover bumps the epoch the old writer can confirm nothing more.
    """
    __tablename__ = "writer_leases"
    home_region: Mapped[str] = mapped_column(String(32), primary_key=True)
    writer_region: Mapped[str] = mapped_column(String(32))
    epoch: Mapped[int] = mapped_column(Integer, default=1)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now, onupdate=_now)


class ReplicationWatermark(Base):
    """How far asynchronous (Tier 1 and 2) shipping has got, per table. `value` is the forward
    position's watermark-column value; `cursors` holds the full keyset positions (watermark value
    and primary key) of the forward and the settling pass, and the marks the settling pass trails
    (replication.Replicator.ship)."""
    __tablename__ = "replication_watermarks"
    table_name: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(String(64))
    cursors: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    shipped_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now, onupdate=_now)


class ReplicationDelete(Base):
    """A row of a shipped (Tier 1 or 2) table deleted on the writer, not yet applied to the recovery
    store. Written in the deleting transaction; shipping removes the row from the copy (unless the
    writer has a row under that key again) and then forgets the entry. Local only."""
    __tablename__ = "replication_deletes"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    table_name: Mapped[str] = mapped_column(String(64), index=True)
    pk: Mapped[str] = mapped_column(Text)  # the key: its value, or a JSON list for a composite key
    deleted_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now)


class DirectoryMove(Base):
    """A move of a home region's tenants in the global directory that promotion could not make (the
    directory was unavailable). Each controller pass of the new writer retries it until it is made."""
    __tablename__ = "directory_moves"
    home_region: Mapped[str] = mapped_column(String(32), primary_key=True)
    to_region: Mapped[str] = mapped_column(String(32))
    requested_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    last_error: Mapped[str | None] = mapped_column(String(300), nullable=True)


class RecoveryTest(Base):
    """A recovery drill and its result against the targets (HA-09)."""
    __tablename__ = "recovery_tests"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("drl"))
    region: Mapped[str] = mapped_column(String(32), index=True)
    scenario: Mapped[str] = mapped_column(String(64))
    started_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now)
    duration_s: Mapped[float] = mapped_column(Float, default=0.0)
    passed: Mapped[bool] = mapped_column(Boolean, default=False)
    targets: Mapped[dict] = mapped_column(JSON, default=dict)
    measured: Mapped[dict] = mapped_column(JSON, default=dict)
    details: Mapped[dict] = mapped_column(JSON, default=dict)


class ControllerHeartbeat(Base):
    """When each controller replica last finished a pass, so an operator (and an alert) can tell a
    working controller from a stopped or stuck one. Local to the region: a promoted standby's
    controllers write their own."""
    __tablename__ = "controller_heartbeats"
    replica: Mapped[str] = mapped_column(String(80), primary_key=True)
    region: Mapped[str] = mapped_column(String(32), index=True)
    role: Mapped[str] = mapped_column(String(16), default="writer")  # writer | standby | fenced
    last_pass_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now)
    last_pass_s: Mapped[float] = mapped_column(Float, default=0.0)
    passes: Mapped[int] = mapped_column(Integer, default=0)
    failures: Mapped[int] = mapped_column(Integer, default=0)


class SliCounter(Base):
    """Requests per region, function class and minute, and how many met their target (HA-01)."""
    __tablename__ = "sli_counters"
    __table_args__ = (UniqueConstraint("region", "function_class", "minute", name="uq_sli_minute"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    region: Mapped[str] = mapped_column(String(32))
    function_class: Mapped[str] = mapped_column(String(16))  # critical | standard
    minute: Mapped[datetime] = mapped_column(UTCDateTime(), index=True)
    total: Mapped[int] = mapped_column(Integer, default=0)
    good: Mapped[int] = mapped_column(Integer, default=0)


class CellConfig(TimestampMixin, Base):
    """Configuration applied per cell, so a bad change reaches one cell first (HA-07, HA-08)."""
    __tablename__ = "cell_configs"
    cell: Mapped[str] = mapped_column(String(32), primary_key=True)
    version: Mapped[int] = mapped_column(Integer, default=0)
    config: Mapped[dict] = mapped_column(JSON, default=dict)
    previous: Mapped[dict] = mapped_column(JSON, default=dict)


class Rollout(TimestampMixin, Base):
    """A staged change: control-plane configuration or an engine version (HA-08)."""
    __tablename__ = "rollouts"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("rol"))
    kind: Mapped[str] = mapped_column(String(16))  # config | engine
    target: Mapped[dict] = mapped_column(JSON, default=dict)
    stages: Mapped[list] = mapped_column(JSON, default=list)
    state: Mapped[str] = mapped_column(String(16), default="pending")  # running | completed | rolled_back
    current_stage: Mapped[int] = mapped_column(Integer, default=0)
    history: Mapped[list] = mapped_column(JSON, default=list)
    operation_id: Mapped[str | None] = mapped_column(String(32), nullable=True)


class UsageOutbox(Base):
    """Usage held while the metering store is impaired; recorded once when it recovers (HA-06)."""
    __tablename__ = "usage_outbox"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String(200), unique=True)
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now)


# ---- public free tier ----------------------------------------------------------------------------

class Template(TimestampMixin, Base):
    """A versioned project template (PRJ-05), published by the platform or by a tenant.
    A published version never changes; publishing again makes the next version."""
    __tablename__ = "templates"
    __table_args__ = (UniqueConstraint("publisher", "name", "version", name="uq_template_version"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("tpl"))
    publisher: Mapped[str] = mapped_column(String(32), index=True)  # "platform" or a tenant ID
    name: Mapped[str] = mapped_column(String(63))
    version: Mapped[int] = mapped_column(Integer)
    description: Mapped[str] = mapped_column(String(500), default="")
    spec: Mapped[dict] = mapped_column(JSON, default=dict)
    published_by: Mapped[str | None] = mapped_column(String(32), nullable=True)
    deprecated: Mapped[bool] = mapped_column(Boolean, default=False)


class Environment(TimestampMixin, Base):
    """A project environment (PRJ-06): its own branch, endpoint, secrets, identities and limits."""
    __tablename__ = "environments"
    __table_args__ = (UniqueConstraint("project_id", "uniq_key", name="uq_environment_name"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("env"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    workspace_id: Mapped[str] = mapped_column(String(32))
    project_id: Mapped[str] = mapped_column(String(32), index=True)
    name: Mapped[str] = mapped_column(String(63))
    tier: Mapped[str] = mapped_column(String(16), default="development")  # development | staging | production
    branch_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    endpoint_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    # max_cu per endpoint, compute_cap_cu_s per period
    limits: Mapped[dict] = mapped_column(JSON, default=dict)
    state: Mapped[str] = mapped_column(String(16), default="creating")
    uniq_key: Mapped[str | None] = mapped_column(String(100), nullable=True)
    deleted_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class ProjectTransfer(TimestampMixin, Base):
    """A project offered by one tenant and accepted by another (PRJ-07)."""
    __tablename__ = "project_transfers"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("xfr"))
    project_id: Mapped[str] = mapped_column(String(32), index=True)
    from_tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    to_tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    to_workspace_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    # offered | accepted | completed | cancelled | expired | failed
    state: Mapped[str] = mapped_column(String(16), default="offered")
    offered_by: Mapped[str] = mapped_column(String(32))
    accepted_by: Mapped[str | None] = mapped_column(String(32), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime())
    transferred_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    operation_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    result: Mapped[dict] = mapped_column(JSON, default=dict)


class PlanChange(Base):
    """When a tenant's plan changed (FIN-04). Usage is rated at the plan in effect when it occurred,
    so a replay after an upgrade gives the same ledger."""
    __tablename__ = "plan_changes"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    plan: Mapped[str] = mapped_column(String(32))
    paid_opt_in: Mapped[bool] = mapped_column(Boolean, default=False)
    effective_at: Mapped[datetime] = mapped_column(UTCDateTime())
    reason: Mapped[str] = mapped_column(String(200), default="")
    contract_ref: Mapped[str | None] = mapped_column(String(100), nullable=True)


class BillingAccount(TimestampMixin, Base):
    """The tenant's identity in the billing system (FIN-04). Card numbers never reach the control
    plane: it holds the provider's customer and payment-method references only."""
    __tablename__ = "billing_accounts"
    tenant_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    provider: Mapped[str] = mapped_column(String(32))
    customer_ref: Mapped[str] = mapped_column(String(100))
    payment_method: Mapped[dict] = mapped_column(JSON, default=dict)  # ref, brand, last4, exp
    billing_address: Mapped[dict] = mapped_column(JSON, default=dict)
    tax_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    contract: Mapped[dict] = mapped_column(JSON, default=dict)
    risk: Mapped[dict] = mapped_column(JSON, default=dict)


class Invoice(TimestampMixin, Base):
    __tablename__ = "invoices"
    __table_args__ = (UniqueConstraint("tenant_id", "period", name="uq_invoice_period"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("inv"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    period: Mapped[str] = mapped_column(String(7))
    provider_ref: Mapped[str | None] = mapped_column(String(100), nullable=True)
    state: Mapped[str] = mapped_column(String(16), default="draft")  # draft | issued | paid | failed
    lines: Mapped[list] = mapped_column(JSON, default=list)
    subtotal: Mapped[float] = mapped_column(Float, default=0.0)
    tax: Mapped[float] = mapped_column(Float, default=0.0)
    total: Mapped[float] = mapped_column(Float, default=0.0)
    currency: Mapped[str] = mapped_column(String(3), default="USD")
    issued_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class NotificationChannel(TimestampMixin, Base):
    """Where a tenant's alerts are sent (OBS-04): an email address, a signed webhook, or a chat or
    ticketing integration (control_plane/integrations.py)."""
    __tablename__ = "notification_channels"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("nch"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    # email | webhook | slack | slack_bot | teams | servicenow | freshservice | jira
    kind: Mapped[str] = mapped_column(String(16))
    # email/webhook: the address. Integrations: what is safe to show (a host, a masked URL).
    target: Mapped[str] = mapped_column(String(500))
    secret_ref: Mapped[str | None] = mapped_column(String(200), nullable=True)  # webhook signing key
    # Integrations: non-secret settings (instance host, channel ID, project key, ...) ...
    config: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    # ... and a vault reference to the write-only part (webhook URL, token, password, API key).
    credentials_ref: Mapped[str | None] = mapped_column(String(200), nullable=True)
    alert_kinds: Mapped[list] = mapped_column(JSON, default=list)  # empty = every kind
    min_severity: Mapped[str] = mapped_column(String(16), default="info")
    project_id: Mapped[str | None] = mapped_column(String(32), nullable=True)  # None = every project
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    deleted_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class AlertRule(TimestampMixin, Base):
    """A developer's threshold on a project metric (OBS-04)."""
    __tablename__ = "alert_rules"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("arl"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    project_id: Mapped[str] = mapped_column(String(32), index=True)
    environment_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    name: Mapped[str] = mapped_column(String(100))
    metric: Mapped[str] = mapped_column(String(64))
    comparator: Mapped[str] = mapped_column(String(4))  # > >= < <=
    threshold: Mapped[float] = mapped_column(Float)
    # For metrics over a window (notify.WINDOWED): how many minutes; none means the default, 5.
    window_minutes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    severity: Mapped[str] = mapped_column(String(16), default="warning")
    state: Mapped[str] = mapped_column(String(16), default="ok")  # ok | firing
    last_value: Mapped[float | None] = mapped_column(Float, nullable=True)
    last_evaluated_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    breaches: Mapped[int] = mapped_column(Integer, default=0)
    deleted_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class Notification(TimestampMixin, Base):
    """One alert's delivery to one channel, retried until delivered or out of attempts."""
    __tablename__ = "notifications"
    __table_args__ = (UniqueConstraint("alert_id", "channel_id", "event", name="uq_notification"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("ntf"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    alert_id: Mapped[str] = mapped_column(String(32), index=True)
    channel_id: Mapped[str] = mapped_column(String(32))
    event: Mapped[str] = mapped_column(String(16), default="raised")
    state: Mapped[str] = mapped_column(String(16), default="pending", index=True)  # pending | delivered | failed
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    next_attempt_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now)
    last_error: Mapped[str | None] = mapped_column(String(500), nullable=True)
    last_status: Mapped[int | None] = mapped_column(Integer, nullable=True)  # HTTP status of the last attempt
    delivered_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    latency_s: Mapped[float | None] = mapped_column(Float, nullable=True)


class AlertLink(TimestampMixin, Base):
    """What an alert became elsewhere: a ticket in ServiceNow, Freshservice or Jira, or the Slack
    message later updates reply to. One per alert and channel, so a ticket is opened once."""
    __tablename__ = "alert_links"
    __table_args__ = (UniqueConstraint("alert_id", "channel_id", name="uq_alert_link"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("alk"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    alert_id: Mapped[str] = mapped_column(String(32), index=True)
    channel_id: Mapped[str] = mapped_column(String(32))
    provider: Mapped[str] = mapped_column(String(16))
    correlation_id: Mapped[str] = mapped_column(String(100))
    external_id: Mapped[str] = mapped_column(String(200))  # sys_id, ticket number, issue key, message ts
    external_key: Mapped[str | None] = mapped_column(String(100), nullable=True)  # INC0010001, OPS-12, #123
    url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    state: Mapped[str] = mapped_column(String(16), default="open")  # open | resolved
    data: Mapped[dict] = mapped_column(JSON, default=dict)


class TelemetryExport(TimestampMixin, Base):
    """A project's OpenTelemetry export to the customer's own collector (OBS-05)."""
    __tablename__ = "telemetry_exports"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("otl"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    project_id: Mapped[str] = mapped_column(String(32), index=True)
    endpoint: Mapped[str] = mapped_column(String(500))
    headers_ref: Mapped[str | None] = mapped_column(String(200), nullable=True)
    signals: Mapped[list] = mapped_column(JSON, default=lambda: ["logs", "metrics", "traces"])
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    # How far each signal has been exported: last log ID, last finished operation time.
    watermarks: Mapped[dict] = mapped_column(JSON, default=dict)
    exported: Mapped[dict] = mapped_column(JSON, default=dict)
    last_export_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(500), nullable=True)
    deleted_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class ComplianceReport(TimestampMixin, Base):
    """A compliance report the platform publishes for tenant administrators (CMP-06)."""
    __tablename__ = "compliance_reports"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("rpt"))
    framework: Mapped[str] = mapped_column(String(32))  # soc2 | iso27001 | pentest | controls
    title: Mapped[str] = mapped_column(String(200))
    period: Mapped[str] = mapped_column(String(64))
    filename: Mapped[str] = mapped_column(String(200))
    media_type: Mapped[str] = mapped_column(String(100))
    artifact: Mapped[dict] = mapped_column(JSON, default=dict)  # internal location, never returned
    sha256: Mapped[str] = mapped_column(String(64))
    size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    published_by: Mapped[str | None] = mapped_column(String(32), nullable=True)
    superseded_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


# ---- sign-in (TEN-02) ------------------------------------------------------------------------------

class IdentityProvider(TimestampMixin, Base):
    """A tenant's OIDC identity provider for SSO."""
    __tablename__ = "identity_providers"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("idp"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True, unique=True)
    issuer: Mapped[str] = mapped_column(String(500))
    client_id: Mapped[str] = mapped_column(String(200))
    client_secret_ref: Mapped[str] = mapped_column(String(200))
    authorization_endpoint: Mapped[str] = mapped_column(String(500))
    token_endpoint: Mapped[str] = mapped_column(String(500))
    jwks_uri: Mapped[str] = mapped_column(String(500))
    allowed_domains: Mapped[list] = mapped_column(JSON, default=list)
    default_role: Mapped[str] = mapped_column(String(16), default="member")
    jit: Mapped[bool] = mapped_column(Boolean, default=True)  # create members on first sign-in
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)


class LoginState(Base):
    """One sign-in in progress: state, nonce and PKCE verifier, used once."""
    __tablename__ = "login_states"
    state: Mapped[str] = mapped_column(String(64), primary_key=True)
    kind: Mapped[str] = mapped_column(String(16))  # sso | git
    tenant_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    nonce: Mapped[str] = mapped_column(String(64))
    code_verifier: Mapped[str] = mapped_column(String(128))
    redirect_uri: Mapped[str] = mapped_column(String(500))
    region: Mapped[str | None] = mapped_column(String(32), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime())
    consumed_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class RateBucket(Base):
    """A management-API token bucket, shared by every replica of this regional control plane (LIM-01)."""
    __tablename__ = "rate_buckets"
    key: Mapped[str] = mapped_column(String(120), primary_key=True)  # tenant | region | class
    tokens: Mapped[float] = mapped_column(Float)
    updated_at: Mapped[float] = mapped_column(Float)  # epoch seconds, at sub-millisecond precision


class EmailVerification(Base):
    """A pending email verification (FIN-03: unverified accounts have restricted egress)."""
    __tablename__ = "email_verifications"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    principal_id: Mapped[str] = mapped_column(String(32), index=True)
    tenant_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    email: Mapped[str] = mapped_column(String(200))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime())
    used_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class MetricPoint(Base):
    """One minute of one performance metric for one project (OBS-03)."""
    __tablename__ = "metric_points"
    __table_args__ = (UniqueConstraint("project_id", "metric", "minute", name="uq_metric_minute"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    project_id: Mapped[str] = mapped_column(String(32))
    metric: Mapped[str] = mapped_column(String(64))
    minute: Mapped[datetime] = mapped_column(UTCDateTime(), index=True)
    count: Mapped[int] = mapped_column(Integer, default=0)
    errors: Mapped[int] = mapped_column(Integer, default=0)
    sum_ms: Mapped[float] = mapped_column(Float, default=0.0)
    max_ms: Mapped[float] = mapped_column(Float, default=0.0)
    histogram: Mapped[dict] = mapped_column(JSON, default=dict)  # bucket index -> count


class TenantKey(TimestampMixin, Base):
    """A tenant's customer-managed key (CMP-02): where it lives, the data key it wraps, its state."""
    __tablename__ = "tenant_keys"
    tenant_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    provider: Mapped[str] = mapped_column(String(32))
    address: Mapped[str] = mapped_column(String(500))
    key_name: Mapped[str] = mapped_column(String(200))
    mount: Mapped[str] = mapped_column(String(100), default="transit")
    namespace: Mapped[str | None] = mapped_column(String(200), nullable=True)
    token_ref: Mapped[str] = mapped_column(String(200))  # the credential for the key service
    wrapped_dek: Mapped[str] = mapped_column(Text)  # the data key, wrapped by the customer's key
    # active | revoked | sealing | sealed | restoring | disabled
    state: Mapped[str] = mapped_column(String(16), default="active")
    state_reason: Mapped[str | None] = mapped_column(String(500), nullable=True)
    last_check_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    last_ok_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    refused_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    sealed_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    restored_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    history: Mapped[list] = mapped_column(JSON, default=list)


# ---- Strata: the developer product built on the control plane (strata/) ----------------------------
# A Strata account is a person: one email and password, across any number of organizations.
# An organization is a control-plane tenant; the account acts in it as that tenant's principal.

class StrataAccount(TimestampMixin, Base):
    __tablename__ = "strata_accounts"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("acc"))
    email: Mapped[str] = mapped_column(String(320), unique=True)
    password_hash: Mapped[str] = mapped_column(String(300))
    verified_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    failed_signins: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class StrataSession(Base):
    __tablename__ = "strata_sessions"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    account_id: Mapped[str] = mapped_column(String(32), index=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime())


class StrataEmailToken(Base):
    """A link sent by email: confirming a new account's address (purpose `signup`), a new
    address for an existing account (`email_change`, with the address in `new_email`), or
    resetting a forgotten password (`password_reset`). A reset link is bound to the account as it
    was when the link was sent: `bound_to` is a fingerprint of its ID, email and password hash, so
    a change of either makes the link useless. `reset_notice` rows record (already used) the
    notices sent instead of a reset link to accounts without a password, for the hourly quota."""
    __tablename__ = "strata_email_tokens"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    account_id: Mapped[str] = mapped_column(String(32), index=True)
    purpose: Mapped[str] = mapped_column(String(16), default="signup")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now, index=True)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime())
    used_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    new_email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    bound_to: Mapped[str | None] = mapped_column(String(64), nullable=True)


class StrataMfaFactor(TimestampMixin, Base):
    """An account's authenticator app (TOTP, strata/mfa.py). The shared secret is encrypted with
    the platform master key and never shown again after enrolment. `confirmed_at` is set once a
    code from the app has been checked: until then the factor is pending and changes nothing.
    `last_step` is the last 30-second step a code was accepted for (no code is accepted twice)."""
    __tablename__ = "strata_mfa_factors"
    account_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    secret_enc: Mapped[str] = mapped_column(Text)
    confirmed_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    last_step: Mapped[int | None] = mapped_column(BigInteger, nullable=True)


class StrataRecoveryCode(Base):
    """One single-use recovery code, kept as an HMAC under a key derived from the master key."""
    __tablename__ = "strata_recovery_codes"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("rcv"))
    account_id: Mapped[str] = mapped_column(String(32), index=True)
    code_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now)
    used_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class StrataMfaChallenge(Base):
    """The second step of a sign-in: issued once the password is right, for five minutes, used once."""
    __tablename__ = "strata_mfa_challenges"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    account_id: Mapped[str] = mapped_column(String(32), index=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime())
    used_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class StrataOrgSettings(TimestampMixin, Base):
    """An organization's Strata settings: whether every member must use two-factor sign-in."""
    __tablename__ = "strata_org_settings"
    tenant_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    require_mfa: Mapped[bool] = mapped_column(Boolean, default=False)
    updated_by: Mapped[str | None] = mapped_column(String(32), nullable=True)


class StrataAuthSettings(TimestampMixin, Base):
    """A project's end-user auth settings. No row means a project made after these settings
    existed: confirmation emails on. Migration 0014 wrote a row with them off for every project
    that existed before, so their sign-up keeps working as it did."""
    __tablename__ = "strata_auth_settings"
    project_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    confirm_email: Mapped[bool] = mapped_column(Boolean, default=True)
    site_url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    # Origins (scheme://host[:port]) a confirmation link may send the user back to.
    redirect_urls: Mapped[list] = mapped_column(JSON, default=list)
    # Sign-in providers may hand tokens back in the URL fragment (the implicit flow) only when this
    # is on; the default is the PKCE code flow (strata/oauth).
    allow_implicit_flow: Mapped[bool] = mapped_column(Boolean, default=False)


class StrataProjectActivity(TimestampMixin, Base):
    """A Strata project's activity clock and auto-pause state (strata/inactivity.py): when a person or
    their app last did something with it, and where it is in warning, pause, restore and expiry.
    One row per project, written at most every few minutes per project and process."""
    __tablename__ = "strata_project_activity"
    project_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    last_activity_at: Mapped[datetime] = mapped_column(UTCDateTime(), index=True)
    last_source: Mapped[str | None] = mapped_column(String(32), nullable=True)
    # active | warned | pausing | paused | restoring | expired
    state: Mapped[str] = mapped_column(String(16), default="active", index=True)
    warned_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    pause_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    paused_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    restore_until: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    paused_notice_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    reminded_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    expired_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    restored_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    # Backups taken just before the pause (kept for download), the operation in flight, and how many
    # times the project has been paused (each pause is its own operation key).
    backup_ids: Mapped[list] = mapped_column(JSON, default=list)
    operation_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    cycle: Mapped[int] = mapped_column(Integer, default=0)
    last_error: Mapped[str | None] = mapped_column(String(500), nullable=True)
    # The latest notices sent (kind, when, how many recipients, subject, text): never a secret.
    notices: Mapped[list] = mapped_column(JSON, default=list)


class StrataMembership(TimestampMixin, Base):
    """An account's place in an organization (a tenant), as that tenant's principal."""
    __tablename__ = "strata_memberships"
    __table_args__ = (UniqueConstraint("account_id", "tenant_id", name="uq_strata_membership"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("mem"))
    account_id: Mapped[str] = mapped_column(String(32), index=True)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    principal_id: Mapped[str] = mapped_column(String(32))
    role: Mapped[str] = mapped_column(String(16), default="owner")
    # Optional answers given when the organization was created ("who is it for", ...).
    profile: Mapped[dict] = mapped_column(JSON, default=dict)


class StrataInvitation(TimestampMixin, Base):
    """An invitation to join an organization (strata/team.py): one address, one role, a
    single-use link (its token stored as SHA-256 only) that expires after 7 days. Kept after it is
    accepted or revoked, for the record."""
    __tablename__ = "strata_invitations"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("inv"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    email: Mapped[str] = mapped_column(String(200), index=True)  # lower case
    role: Mapped[str] = mapped_column(String(16))  # owner | admin | developer | read_only
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    invited_by: Mapped[str] = mapped_column(String(32))  # account id
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime())
    last_sent_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now)
    sends: Mapped[int] = mapped_column(Integer, default=1)
    accepted_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    accepted_by: Mapped[str | None] = mapped_column(String(32), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class StrataProjectKey(TimestampMixin, Base):
    """A project's API-key signing secret (held in the regional secret store, by reference)."""
    __tablename__ = "strata_project_keys"
    project_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    secret_ref: Mapped[str] = mapped_column(String(200))
    generation: Mapped[int] = mapped_column(Integer, default=1)


class StrataAgentToken(TimestampMixin, Base):
    """An AI agent's credential for one Strata project's MCP server.

    The agent is a control-plane agent principal; the person who created the token delegated
    their access on the project to it (a Delegation). Revoking the token, the delegation, or the
    person's own access stops the agent's next call."""
    __tablename__ = "strata_agent_tokens"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("sat"))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    project_id: Mapped[str] = mapped_column(String(32), index=True)
    agent_id: Mapped[str] = mapped_column(String(32))
    delegation_id: Mapped[str] = mapped_column(String(32))
    person_id: Mapped[str] = mapped_column(String(32))
    name: Mapped[str] = mapped_column(String(100))
    mode: Mapped[str] = mapped_column(String(16), default="read_only")  # read_only | read_write
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime())
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    calls: Mapped[int] = mapped_column(Integer, default=0)


class StrataDashboard(TimestampMixin, Base):
    """A project's dashboard (strata/dashboards.py): widgets over the project's main Postgres or
    an analytics session, refreshed on demand or on a schedule by the controller.

    Kept in the control plane, not in the project's database: a branch reset or a restore of
    main doesn't take the definitions back in time (nor copy them into every branch), the
    controller finds due dashboards with one indexed query instead of connecting to every
    (possibly sleeping) database, and the schedule and lease aren't the tenant's SQL to edit."""
    __tablename__ = "strata_dashboards"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("dsh"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    project_id: Mapped[str] = mapped_column(String(32), index=True)
    title: Mapped[str] = mapped_column(String(200))
    source_kind: Mapped[str] = mapped_column(String(16), default="postgres")  # postgres | analytics
    source_id: Mapped[str | None] = mapped_column(String(32), nullable=True)  # the analytics session
    refresh_every_s: Mapped[int] = mapped_column(Integer, default=0)  # 0: off
    next_refresh_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True, index=True)
    # A controller replica's claim on a scheduled refresh; another replica skips it until it ends.
    lease_owner: Mapped[str | None] = mapped_column(String(64), nullable=True)
    lease_until: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    last_refreshed_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    last_status: Mapped[str | None] = mapped_column(String(16), nullable=True)  # ok | partial | error | paused
    last_note: Mapped[str | None] = mapped_column(String(300), nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(32), nullable=True)


class StrataWidget(TimestampMixin, Base):
    """One widget of a dashboard: its SQL, chart and column mapping, and its latest result
    (bounded: at most 2,000 rows and 1 MB of JSON)."""
    __tablename__ = "strata_widgets"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("wdg"))
    dashboard_id: Mapped[str] = mapped_column(String(32), index=True)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    project_id: Mapped[str] = mapped_column(String(32))
    title: Mapped[str] = mapped_column(String(200))
    query: Mapped[str] = mapped_column(Text)
    chart: Mapped[str] = mapped_column(String(16), default="table")  # number | line | bar | table
    x: Mapped[str | None] = mapped_column(String(63), nullable=True)
    y: Mapped[str | None] = mapped_column(String(63), nullable=True)
    group_by: Mapped[str | None] = mapped_column(String(63), nullable=True)
    position: Mapped[int] = mapped_column(Integer, default=0)
    options: Mapped[dict] = mapped_column(JSON, default=dict)  # e.g. {"format": "bytes", "wide": true}
    result: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    refreshed_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    duration_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    error: Mapped[str | None] = mapped_column(String(500), nullable=True)


class StrataNotebook(TimestampMixin, Base):
    """A project's notebook (strata/notebooks.py): an ordered list of SQL, Analytics (DuckDB),
    Teradata and Markdown cells, with `{{name}}` parameters bound as query parameters.

    Kept in the control plane like dashboards: a branch reset or restore of main doesn't take a
    notebook back in time. `version` is the optimistic-concurrency counter: every save names the
    version it started from, and a stale one is refused (409) instead of overwriting."""
    __tablename__ = "strata_notebooks"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("nbk"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    project_id: Mapped[str] = mapped_column(String(32), index=True)
    title: Mapped[str] = mapped_column(String(200))
    params: Mapped[list] = mapped_column(JSON, default=list)  # [{"name", "type", "default"}]
    save_outputs: Mapped[bool] = mapped_column(Boolean, default=True)
    version: Mapped[int] = mapped_column(Integer, default=1)
    created_by: Mapped[str | None] = mapped_column(String(32), nullable=True)
    updated_by: Mapped[str | None] = mapped_column(String(32), nullable=True)


class StrataNotebookCell(TimestampMixin, Base):
    """One cell of a notebook: its kind, source and options, and (when the notebook saves
    outputs) its last result, capped at 100 rows and 256 KB of JSON."""
    __tablename__ = "strata_notebook_cells"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("nbc"))
    notebook_id: Mapped[str] = mapped_column(String(32), index=True)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    project_id: Mapped[str] = mapped_column(String(32))
    position: Mapped[int] = mapped_column(Integer, default=0)
    kind: Mapped[str] = mapped_column(String(16), default="sql")  # sql | analytics | teradata | markdown
    source: Mapped[str] = mapped_column(Text, default="")
    options: Mapped[dict] = mapped_column(JSON, default=dict)  # {"writes", "session_id", "chart", "x", "y"}
    output: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    output_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    output_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    output_error: Mapped[str | None] = mapped_column(String(500), nullable=True)


class StrataTeradataConnection(TimestampMixin, Base):
    """The Teradata Database system a Strata project's Elastic Compute runs on, when its owner
    attached one. The password is in the regional secret store (by reference); nothing here is
    secret. `status` is the last readiness check: unchecked | ok | error."""
    __tablename__ = "strata_teradata_connections"
    project_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    host: Mapped[str] = mapped_column(String(253))
    port: Mapped[int] = mapped_column(Integer, default=1025)
    username: Mapped[str] = mapped_column(String(128))
    database: Mapped[str | None] = mapped_column(String(128), nullable=True)
    params: Mapped[dict] = mapped_column(JSON, default=dict)  # logmech, sslmode, encryptdata
    secret_ref: Mapped[str] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(String(16), default="unchecked")
    status_detail: Mapped[str | None] = mapped_column(String(300), nullable=True)
    checked_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(32), nullable=True)


class StrataTeradataCloudAccount(TimestampMixin, Base):
    """A project's Teradata cloud account (strata/teradata/cloud.py): the API token of a ClearScape
    Analytics Experience account, by reference to the regional secret store (write-only), used only
    for this project. `auto_start`: a query that finds the attached environment stopped starts it.
    status: ok | error (the last call with the token)."""
    __tablename__ = "strata_teradata_cloud_accounts"
    project_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    provider: Mapped[str] = mapped_column(String(32), default="clearscape")
    secret_ref: Mapped[str] = mapped_column(String(200))
    auto_start: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(16), default="ok")
    status_detail: Mapped[str | None] = mapped_column(String(300), nullable=True)
    verified_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(32), nullable=True)


class StrataTeradataEmcp(TimestampMixin, Base):
    """A project's Teradata Enterprise MCP server (strata/teradata/emcp.py): its base URL, version,
    optional namespace or connection ID, and its access token by reference to the regional secret
    store (write-only). `params`: the owner's read-only allow-list, whether the project's OAuth MCP
    users get the read-only tools, and what the last check saw (server name and version, tool
    counts). status: unchecked | ok | error."""
    __tablename__ = "strata_teradata_emcp"
    project_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    base_url: Mapped[str] = mapped_column(String(300))
    version: Mapped[str] = mapped_column(String(16), default="4.0.0")
    namespace: Mapped[str | None] = mapped_column(String(64), nullable=True)
    connection_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    params: Mapped[dict] = mapped_column(JSON, default=dict)
    secret_ref: Mapped[str] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(String(16), default="unchecked")
    status_detail: Mapped[str | None] = mapped_column(String(300), nullable=True)
    checked_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(32), nullable=True)


# ---- Strata's GitHub integration (control_plane/strata/github) -----------------------------------------

class StrataGithubIdentity(TimestampMixin, Base):
    """A GitHub user linked to a Strata account by signing in with GitHub (one each way)."""
    __tablename__ = "strata_github_identities"
    github_user_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    account_id: Mapped[str] = mapped_column(String(32), unique=True)
    login: Mapped[str | None] = mapped_column(String(100), nullable=True)


class StrataGithubState(Base):
    """One GitHub round trip in progress (installing the app, authorizing): single use, bound to the
    account that started it, with its PKCE verifier. Only the state's SHA-256 is kept."""
    __tablename__ = "strata_github_states"
    state_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    purpose: Mapped[str] = mapped_column(String(16))  # install | authorize
    account_id: Mapped[str] = mapped_column(String(32))
    principal_id: Mapped[str] = mapped_column(String(32))
    tenant_id: Mapped[str] = mapped_column(String(32))
    project_id: Mapped[str] = mapped_column(String(32))
    installation_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    code_verifier: Mapped[str] = mapped_column(String(128))
    redirect_uri: Mapped[str] = mapped_column(String(500))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime())
    consumed_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class StrataGithubConnection(TimestampMixin, Base):
    """A project's GitHub repository, through the platform's GitHub App installation. Nothing here
    is secret: installation tokens are minted per call and kept only in memory.
    status: choose_repo (installed and authorized, no repository picked yet) | active | suspended
    (the installation is suspended) | removed (uninstalled, or the repository was taken away)."""
    __tablename__ = "strata_github_connections"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("ghc"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    project_id: Mapped[str] = mapped_column(String(32), unique=True)
    installation_id: Mapped[str] = mapped_column(String(32), index=True)
    account_login: Mapped[str | None] = mapped_column(String(100), nullable=True)
    repository_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    repository: Mapped[str | None] = mapped_column(String(200), nullable=True)  # owner/name
    directory: Mapped[str] = mapped_column(String(200), default="strata")
    production_branch: Mapped[str] = mapped_column(String(200), default="main")
    allow_forks: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(16), default="choose_repo")
    # The repositories the connecting person could see in the installation when they authorized
    # (id, full_name, default_branch, private): the only ones they may pick.
    authorized_repos: Mapped[list] = mapped_column(JSON, default=list)
    connected_by: Mapped[str | None] = mapped_column(String(32), nullable=True)  # principal
    github_login: Mapped[str | None] = mapped_column(String(100), nullable=True)  # who authorized


class StrataGithubPull(TimestampMixin, Base):
    """A pull request with a preview branch: its one Strata comment and the branch it got."""
    __tablename__ = "strata_github_pulls"
    __table_args__ = (UniqueConstraint("connection_id", "number", name="uq_strata_github_pull"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("ghp"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    project_id: Mapped[str] = mapped_column(String(32), index=True)
    connection_id: Mapped[str] = mapped_column(String(32))
    number: Mapped[int] = mapped_column(Integer)
    title: Mapped[str | None] = mapped_column(String(300), nullable=True)
    url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    state: Mapped[str] = mapped_column(String(16), default="open")  # open | closed
    head_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    branch_name: Mapped[str] = mapped_column(String(63))
    comment_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    status: Mapped[str | None] = mapped_column(String(16), nullable=True)  # the last run's


class StrataGithubRun(TimestampMixin, Base):
    """One piece of work a webhook asked for: migrations on a push to the production branch, or a
    pull request's preview branch. The work itself is an operation (strata.github.sync)."""
    __tablename__ = "strata_github_runs"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("ghr"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    project_id: Mapped[str] = mapped_column(String(32), index=True)
    connection_id: Mapped[str] = mapped_column(String(32), index=True)
    delivery_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    kind: Mapped[str] = mapped_column(String(16))  # push | preview | close
    pr_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    ref: Mapped[str | None] = mapped_column(String(200), nullable=True)
    head_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # queued | running | succeeded | failed | skipped | limited | superseded
    status: Mapped[str] = mapped_column(String(16), default="queued")
    summary: Mapped[str | None] = mapped_column(String(500), nullable=True)
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    check_run_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    operation_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class StrataGithubDelivery(Base):
    """A webhook delivery already accepted (X-GitHub-Delivery): a replay of it does nothing."""
    __tablename__ = "strata_github_deliveries"
    delivery_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    event: Mapped[str] = mapped_column(String(40))
    installation_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    project_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    outcome: Mapped[str] = mapped_column(String(200))
    received_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now, index=True)


class StrataAiConversation(TimestampMixin, Base):
    """A conversation with a project's AI assistant (strata/assistant.py). It belongs to one
    person (`owner_id`: their Strata account, or the principal for a non-account caller) on one
    project, so it resumes on any device and survives deploys. Its messages are the append-only
    StrataAiTurn rows; what changes is here: the title, and `state` (idle | running |
    awaiting_approval) with the lease a running question holds."""
    __tablename__ = "strata_ai_conversations"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("aic"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    project_id: Mapped[str] = mapped_column(String(32), index=True)
    owner_id: Mapped[str] = mapped_column(String(40), index=True)
    principal_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    title: Mapped[str] = mapped_column(String(200), default="")
    state: Mapped[str] = mapped_column(String(24), default="idle")
    lease_until: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    turns: Mapped[int] = mapped_column(Integer, default=0)  # the next turn's seq
    last_turn_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True, index=True)
    # Episodic summaries: the turns summarized so far, and when the next try may run (backoff).
    summarized_seq: Mapped[int] = mapped_column(Integer, default=0)
    summary_after: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class StrataAiTurn(Base):
    """One message of a conversation, exactly as the Messages API returned or received it
    (`content`, dumped by wire name). Append-only: never updated, so thinking blocks stay bound
    to an unchanged history and compaction blocks go back as they came. `meta` is what the
    dashboard shows for it (a prompt, or an answer with its steps), written with the row."""
    __tablename__ = "strata_ai_turns"
    __table_args__ = (UniqueConstraint("conversation_id", "seq", name="uq_strata_ai_turn_seq"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("ait"))
    conversation_id: Mapped[str] = mapped_column(String(32), index=True)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    project_id: Mapped[str] = mapped_column(String(32))
    seq: Mapped[int] = mapped_column(Integer)
    role: Mapped[str] = mapped_column(String(16))  # user | assistant | system
    content: Mapped[object] = mapped_column(JSON)
    meta: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now, index=True)


@event.listens_for(StrataAiTurn, "before_update")
def _turns_are_append_only(mapper, connection, target):  # noqa: ARG001
    raise RuntimeError("strata_ai_turns is append-only: a conversation's earlier turns are never edited")


class StrataAiToolCall(TimestampMixin, Base):
    """One tool call the assistant made, keyed by the API's stable tool_use id and recorded before
    it runs. `kind`: read (runs at once) or write (a change: it waits in awaiting_approval until
    the conversation's owner approves or rejects it). `state`: running | done | failed |
    interrupted (a crash left it running: reported, never re-run) | awaiting_approval | approved
    | rejected | expired. Every transition is a conditional update, so an approved change runs at
    most once. `proposal` is what the person is shown; `input_sha256` binds the approval to it."""
    __tablename__ = "strata_ai_tool_calls"
    __table_args__ = (UniqueConstraint("conversation_id", "tool_use_id", name="uq_strata_ai_tool_call"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("atc"))
    conversation_id: Mapped[str] = mapped_column(String(32), index=True)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    project_id: Mapped[str] = mapped_column(String(32))
    tool_use_id: Mapped[str] = mapped_column(String(64))
    turn_seq: Mapped[int] = mapped_column(Integer)
    name: Mapped[str] = mapped_column(String(64))
    input: Mapped[dict] = mapped_column(JSON, default=dict)
    input_sha256: Mapped[str] = mapped_column(String(64))
    kind: Mapped[str] = mapped_column(String(16), default="read")
    state: Mapped[str] = mapped_column(String(24))
    proposal: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    result: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    decided_by: Mapped[str | None] = mapped_column(String(40), nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class StrataAiMemory(TimestampMixin, Base):
    """One file of the assistant's long-term memory (strata/memory.py), in the control plane, not
    the tenant's database. `scope` "project" is shared by the project's editors (`owner_id` "");
    "me" belongs to one person on the project (`owner_id`: their account). Provenance: who wrote
    it and where (conversation, turn, tool call), and who last changed it and how (`*_source`:
    assistant | person). `last_used_at` drives retention."""
    __tablename__ = "strata_ai_memories"
    __table_args__ = (UniqueConstraint("project_id", "scope", "owner_id", "name", name="uq_strata_ai_memory"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("aim"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    project_id: Mapped[str] = mapped_column(String(32), index=True)
    scope: Mapped[str] = mapped_column(String(16))
    owner_id: Mapped[str] = mapped_column(String(40), default="")
    name: Mapped[str] = mapped_column(String(100))
    content: Mapped[str] = mapped_column(Text, default="")
    source: Mapped[str] = mapped_column(String(16), default="assistant")
    created_by: Mapped[str | None] = mapped_column(String(40), nullable=True)
    created_conversation: Mapped[str | None] = mapped_column(String(32), nullable=True)
    created_turn: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_call: Mapped[str | None] = mapped_column(String(64), nullable=True)
    updated_by: Mapped[str | None] = mapped_column(String(40), nullable=True)
    updated_source: Mapped[str | None] = mapped_column(String(16), nullable=True)
    updated_conversation: Mapped[str | None] = mapped_column(String(32), nullable=True)
    updated_turn: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True, index=True)


class StrataAiEvent(Base):
    """A short structured record of what happened in a conversation (created, changed, decided,
    learned), extracted once it went idle (strata/assistant.py summarize_idle). Private to the
    conversation's owner on the project; recalled into their new conversations. `terms`: the
    keywords retrieval scores it by."""
    __tablename__ = "strata_ai_events"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("aie"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    project_id: Mapped[str] = mapped_column(String(32), index=True)
    owner_id: Mapped[str] = mapped_column(String(40), index=True)
    conversation_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    kind: Mapped[str] = mapped_column(String(16))  # created | changed | decided | learned
    text: Mapped[str] = mapped_column(String(300))
    terms: Mapped[list] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now, index=True)


# ---- Strata's developer terminal (control_plane/strata/terminal) -----------------------------------

class StrataTerminalScript(TimestampMixin, Base):
    """A saved terminal script: terminal commands, one per line, run on demand (`run <name>`)."""
    __tablename__ = "strata_terminal_scripts"
    __table_args__ = (UniqueConstraint("project_id", "name", name="uq_strata_terminal_script"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("tsc"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    project_id: Mapped[str] = mapped_column(String(32), index=True)
    name: Mapped[str] = mapped_column(String(64))
    body: Mapped[str] = mapped_column(Text)  # at most 64 KB
    created_by: Mapped[str | None] = mapped_column(String(32), nullable=True)
    updated_by: Mapped[str | None] = mapped_column(String(32), nullable=True)


class StrataTerminalVariable(TimestampMixin, Base):
    """A project's script variable (`${NAME}` in scripts). Not secret: values that look like keys,
    tokens or passwords are refused."""
    __tablename__ = "strata_terminal_variables"
    __table_args__ = (UniqueConstraint("project_id", "name", name="uq_strata_terminal_variable"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("tvr"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    project_id: Mapped[str] = mapped_column(String(32), index=True)
    name: Mapped[str] = mapped_column(String(64))
    value: Mapped[str] = mapped_column(String(1000))
    updated_by: Mapped[str | None] = mapped_column(String(32), nullable=True)


class StrataTerminalHistory(Base):
    """One command a person typed in a project's terminal, redacted (never a command's output).
    Capped per person and project."""
    __tablename__ = "strata_terminal_history"
    __table_args__ = (Index("ix_strata_terminal_history_who", "principal_id", "project_id", "id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    project_id: Mapped[str] = mapped_column(String(32))
    principal_id: Mapped[str] = mapped_column(String(32))
    command: Mapped[str] = mapped_column(String(2000))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now)


# ---- Strata's AWS integration (control_plane/strata/aws) -----------------------------------------------

class StrataAwsConnection(TimestampMixin, Base):
    """A project's connection to its owner's own AWS account: a role in that account Strata assumes
    (cross-account, with this project's ExternalId). No AWS credentials are stored: they are
    obtained per use (15 minutes) and kept in memory only.
    status: pending (no role verified yet) | verified | error (the last verification failed)."""
    __tablename__ = "strata_aws_connections"
    project_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    # Generated by Strata, never chosen by the customer (confused-deputy protection).
    external_id: Mapped[str] = mapped_column(String(64), unique=True)
    role_arn: Mapped[str | None] = mapped_column(String(200), nullable=True)
    account_id: Mapped[str | None] = mapped_column(String(12), nullable=True)
    partition: Mapped[str] = mapped_column(String(16), default="aws")
    regions: Mapped[list] = mapped_column(JSON, default=list)
    default_region: Mapped[str] = mapped_column(String(32), default="us-east-1")
    preset: Mapped[str] = mapped_column(String(16), default="readonly")  # readonly | poweruser | custom
    custom_policy: Mapped[str | None] = mapped_column(Text, nullable=True)  # for the template only
    session_policy: Mapped[str | None] = mapped_column(Text, nullable=True)  # can only restrict
    widened: Mapped[bool] = mapped_column(Boolean, default=False)  # any operation the role allows
    # The CloudFormation template also makes the Functions resources (strata/functions): an execution
    # role, and StrataAccess permissions on this project's strata-<project>-* Lambda functions only.
    functions: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(16), default="pending")
    status_detail: Mapped[str | None] = mapped_column(String(300), nullable=True)
    verified_role_arn: Mapped[str | None] = mapped_column(String(200), nullable=True)
    verified_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(32), nullable=True)


class StrataAwsResource(TimestampMixin, Base):
    """A resource in the connected AWS account, linked to the project by ARN (checked through the
    role when linked): an S3 bucket, a Secrets Manager secret, a Lambda function, an RDS instance."""
    __tablename__ = "strata_aws_resources"
    __table_args__ = (UniqueConstraint("project_id", "arn", name="uq_strata_aws_resource"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("awr"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    project_id: Mapped[str] = mapped_column(String(32), index=True)
    arn: Mapped[str] = mapped_column(String(300))
    kind: Mapped[str] = mapped_column(String(16))  # s3 | secret | lambda | rds
    name: Mapped[str] = mapped_column(String(255))  # the bucket, secret, function or instance name
    region: Mapped[str | None] = mapped_column(String(32), nullable=True)
    label: Mapped[str | None] = mapped_column(String(100), nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(32), nullable=True)


class StrataAuthProvider(TimestampMixin, Base):
    """A sign-in provider of a project's end users (strata/oauth): a built-in one (`google`, ...)
    or a custom one (`custom:<slug>`). The client secret (for Apple, the .p8 key) is a Secret in
    the vault, by id, never returned. `config` holds the provider's other, non-secret fields."""
    __tablename__ = "strata_auth_providers"
    __table_args__ = (UniqueConstraint("project_id", "provider", name="uq_strata_auth_provider"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("aup"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    project_id: Mapped[str] = mapped_column(String(32), index=True)
    provider: Mapped[str] = mapped_column(String(64))
    enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    client_id: Mapped[str | None] = mapped_column(String(500), nullable=True)
    secret_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    config: Mapped[dict] = mapped_column(JSON, default=dict)


class StrataOauthState(Base):
    """One end-user sign-in through a provider, in flight: single use, ten minutes, bound to the
    project, the provider and the app's redirect_to; with the nonce and PKCE verifier sent to the
    provider and the app's own PKCE challenge. Only the state's SHA-256 is kept."""
    __tablename__ = "strata_oauth_states"
    state_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str] = mapped_column(String(32), index=True)
    provider: Mapped[str] = mapped_column(String(64))
    nonce: Mapped[str] = mapped_column(String(64))
    code_verifier: Mapped[str] = mapped_column(String(128))
    redirect_uri: Mapped[str] = mapped_column(String(500))
    redirect_to: Mapped[str | None] = mapped_column(String(2000), nullable=True)
    flow: Mapped[str] = mapped_column(String(16), default="pkce")  # pkce | implicit
    code_challenge: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime())
    consumed_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class StrataGoogleIdentity(TimestampMixin, Base):
    """A Google account linked to a Strata account by signing in with Google (one each way)."""
    __tablename__ = "strata_google_identities"
    google_sub: Mapped[str] = mapped_column(String(255), primary_key=True)
    account_id: Mapped[str] = mapped_column(String(32), unique=True)
    email: Mapped[str | None] = mapped_column(String(320), nullable=True)


# ---- passkeys, phone sign-in and SAML SSO (strata/passkeys.py, phone.py, saml/) ----------------------

class StrataAuthMethods(TimestampMixin, Base):
    """A project's passkey, phone and enterprise-SSO settings for its end users. No row: all off.
    The SMS provider's credentials are in the secret store (`phone_secret_ref`), write-only."""
    __tablename__ = "strata_auth_methods"
    project_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    passkeys_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    passkey_rp_id: Mapped[str | None] = mapped_column(String(253), nullable=True)
    phone_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    phone_provider: Mapped[str | None] = mapped_column(String(16), nullable=True)
    phone_config: Mapped[dict] = mapped_column(JSON, default=dict)        # non-secret (sender, service SID)
    phone_secret_ref: Mapped[str | None] = mapped_column(String(200), nullable=True)
    phone_countries: Mapped[list] = mapped_column(JSON, default=list)     # calling-code prefixes; [] = all
    saml_idp_initiated: Mapped[bool] = mapped_column(Boolean, default=False)
    updated_by: Mapped[str | None] = mapped_column(String(32), nullable=True)


class StrataSamlProvider(TimestampMixin, Base):
    """A SAML 2.0 identity provider of a project. `certs` are the signing certificates (PEM) taken
    from its metadata: only a signature by one of them is accepted."""
    __tablename__ = "strata_saml_providers"
    __table_args__ = (UniqueConstraint("project_id", "entity_id", name="uq_strata_saml_entity"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("ssp"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    project_id: Mapped[str] = mapped_column(String(32), index=True)
    name: Mapped[str] = mapped_column(String(100))
    entity_id: Mapped[str] = mapped_column(String(1000))
    sso_url: Mapped[str] = mapped_column(String(1000))
    sso_binding: Mapped[str] = mapped_column(String(16), default="redirect")  # redirect | post
    certs: Mapped[list] = mapped_column(JSON, default=list)
    metadata_url: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    metadata_xml: Mapped[str | None] = mapped_column(Text, nullable=True)
    attribute_mapping: Mapped[dict] = mapped_column(JSON, default=dict)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[str | None] = mapped_column(String(32), nullable=True)


class StrataSamlDomain(Base):
    """An email domain routed to one identity provider. Unique within a project."""
    __tablename__ = "strata_saml_domains"
    __table_args__ = (UniqueConstraint("project_id", "domain", name="uq_strata_saml_domain"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("ssd"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    project_id: Mapped[str] = mapped_column(String(32), index=True)
    provider_id: Mapped[str] = mapped_column(String(32), index=True)
    domain: Mapped[str] = mapped_column(String(253))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now)


class StrataSmsUsage(TimestampMixin, Base):
    """SMS sent for a project's end users on one UTC day: the plan's daily cap (SMS pumping)."""
    __tablename__ = "strata_sms_usage"
    project_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    day: Mapped[str] = mapped_column(String(10), primary_key=True)  # YYYY-MM-DD
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    sent: Mapped[int] = mapped_column(Integer, default=0)


class StrataAccountPasskey(TimestampMixin, Base):
    """A console account's passkey (WebAuthn credential). It is a second factor, and with user
    verification a whole sign-in. `user_handle` is the account's random WebAuthn user ID."""
    __tablename__ = "strata_account_passkeys"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("apk"))
    account_id: Mapped[str] = mapped_column(String(32), index=True)
    credential_id: Mapped[str] = mapped_column(String(1400), unique=True)  # base64url
    public_key: Mapped[str] = mapped_column(Text)                          # COSE key, base64url
    sign_count: Mapped[int] = mapped_column(BigInteger, default=0)
    aaguid: Mapped[str | None] = mapped_column(String(36), nullable=True)
    transports: Mapped[list] = mapped_column(JSON, default=list)
    backed_up: Mapped[bool] = mapped_column(Boolean, default=False)
    user_handle: Mapped[str] = mapped_column(String(100), index=True)
    name: Mapped[str] = mapped_column(String(100))
    last_used_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class StrataWebauthnChallenge(Base):
    """A WebAuthn challenge for a console account (register, sign in, second step, re-auth), or a
    re-authentication proof from one: kept as SHA-256, single-use, five minutes."""
    __tablename__ = "strata_webauthn_challenges"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    purpose: Mapped[str] = mapped_column(String(16))
    account_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    # the second-step sign-in challenge this one belongs to, or the user handle being registered
    ref: Mapped[str | None] = mapped_column(String(100), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime())
    used_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class StrataOauthServer(TimestampMixin, Base):
    """A project's OAuth 2.1 authorization server settings (strata/oauth_server), and who may call
    its API from a browser (CORS). No row: the server is off, and browsers may call from the site
    URL's origin and the redirect allow-list only."""
    __tablename__ = "strata_oauth_servers"
    project_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    dynamic_registration: Mapped[bool] = mapped_column(Boolean, default=False)
    # The app's own sign-in and consent page (on an allowed origin); unset, Strata's hosted page.
    login_url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    custom_scopes: Mapped[list] = mapped_column(JSON, default=list)  # [{"name", "description"}]
    cors_origins: Mapped[list] = mapped_column(JSON, default=list)   # extra allowed origins
    cors_public_read: Mapped[bool] = mapped_column(Boolean, default=False)  # "*" for anon-key reads


class StrataOauthClient(TimestampMixin, Base):
    """A third-party app (or MCP client) that may ask a project's users to sign in. Only the
    secret's SHA-256 is kept (it is 256 random bits); public clients have none and must use PKCE."""
    __tablename__ = "strata_oauth_clients"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)  # the client_id
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    project_id: Mapped[str] = mapped_column(String(32), index=True)
    name: Mapped[str] = mapped_column(String(100))
    logo_url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    client_type: Mapped[str] = mapped_column(String(16))  # confidential | public
    secret_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    secret_hint: Mapped[str | None] = mapped_column(String(16), nullable=True)
    redirect_uris: Mapped[list] = mapped_column(JSON, default=list)
    scopes: Mapped[list] = mapped_column(JSON, default=list)
    access_ttl_s: Mapped[int] = mapped_column(Integer, default=3600)
    refresh_ttl_s: Mapped[int] = mapped_column(Integer, default=30 * 86400)
    dynamic: Mapped[bool] = mapped_column(Boolean, default=False)   # registered through RFC 7591
    verified: Mapped[bool] = mapped_column(Boolean, default=True)   # reviewed by the project
    created_by: Mapped[str | None] = mapped_column(String(32), nullable=True)


class StrataOauthKey(TimestampMixin, Base):
    """A project's signing key for the tokens its OAuth server issues (ES256). The private key is a
    vault secret, by reference; the public half is published at the project's JWKS. A retired key
    still verifies until it is removed."""
    __tablename__ = "strata_oauth_keys"
    kid: Mapped[str] = mapped_column(String(40), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    project_id: Mapped[str] = mapped_column(String(32), index=True)
    alg: Mapped[str] = mapped_column(String(10), default="ES256")
    public_jwk: Mapped[dict] = mapped_column(JSON, default=dict)
    secret_ref: Mapped[str] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(String(16), default="active")  # active | retired
    retired_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


# ---- Strata's Vercel integration (control_plane/strata/vercel) ---------------------------------------

class StrataVercelState(Base):
    """One "Install Vercel integration" round trip in progress: single use, ten minutes, bound to
    the organization and to the signed-in owner (account and principal) who started it. Only the
    state's SHA-256 is kept."""
    __tablename__ = "strata_vercel_states"
    state_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(32))
    account_id: Mapped[str] = mapped_column(String(32))
    principal_id: Mapped[str] = mapped_column(String(32))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime())
    consumed_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class StrataVercelInstallation(TimestampMixin, Base):
    """The Vercel integration installed on a Vercel team (or personal account) for one organization.
    Its access token is in the secret store, by reference (write-only: never returned or logged).
    status: confirm (an owner must confirm which Vercel team this is, because Vercel didn't send
    Strata's state back) | active | removed (uninstalled here or on Vercel)."""
    __tablename__ = "strata_vercel_installations"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("vci"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    configuration_id: Mapped[str] = mapped_column(String(64), unique=True)
    team_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    team_name: Mapped[str | None] = mapped_column(String(200), nullable=True)
    team_slug: Mapped[str | None] = mapped_column(String(100), nullable=True)
    secret_ref: Mapped[str | None] = mapped_column(String(200), nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="active")
    installed_by: Mapped[str | None] = mapped_column(String(32), nullable=True)  # principal
    account_id: Mapped[str | None] = mapped_column(String(32), nullable=True)    # Strata account
    removed_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class StrataVercelLink(TimestampMixin, Base):
    """A Strata project linked to one Vercel project (optionally only for one git branch's preview
    deployments): which environment variables Strata keeps there, and the IDs of those it created
    (only those are ever changed or removed). status: pending | synced | failed | removing |
    removed (the installation or the Vercel project went away)."""
    __tablename__ = "strata_vercel_links"
    __table_args__ = (UniqueConstraint("installation_id", "vercel_project_id", "git_branch",
                                       name="uq_strata_vercel_link"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("vcl"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    project_id: Mapped[str] = mapped_column(String(32), index=True)
    installation_id: Mapped[str] = mapped_column(String(32), index=True)
    vercel_project_id: Mapped[str] = mapped_column(String(64), index=True)
    vercel_project_name: Mapped[str | None] = mapped_column(String(200), nullable=True)
    git_branch: Mapped[str] = mapped_column(String(200), default="")  # "" = not branch-specific
    strata_branch: Mapped[str | None] = mapped_column(String(63), nullable=True)
    targets: Mapped[list] = mapped_column(JSON, default=list)
    # names (strata and/or supabase), service_role (opt-in), database_url (opt-in)
    options: Mapped[dict] = mapped_column(JSON, default=dict)
    env: Mapped[list] = mapped_column(JSON, default=list)  # [{id, key}] that Strata created
    status: Mapped[str] = mapped_column(String(16), default="pending")
    last_error: Mapped[str | None] = mapped_column(String(500), nullable=True)
    fingerprint: Mapped[str | None] = mapped_column(String(64), nullable=True)  # what was last synced
    synced_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    operation_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(32), nullable=True)


class StrataVercelDelivery(Base):
    """A Vercel webhook event already handled (by its `id`): a replay of it does nothing."""
    __tablename__ = "strata_vercel_deliveries"
    event_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    type: Mapped[str] = mapped_column(String(64))
    configuration_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    outcome: Mapped[str] = mapped_column(String(200))
    received_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now, index=True)


class StrataFunction(TimestampMixin, Base):
    """A project's function (strata/functions): an AWS Lambda function in the project's connected
    AWS account, named strata-<project short>-<name>, deployed by Strata operations. What Strata
    wants (source, settings, url_auth, schedule) and what it last made in AWS (arn, url,
    deployed_sha256, schedule_rule_arn) are both kept, so every deploy reconciles one to the other.
    Custom environment variables are one vault secret, by reference (their names alone are here);
    the service_role key is never stored here or in Lambda's environment: it goes to the customer's
    Secrets Manager. status: pending | deploying | active | failed | deleting."""
    __tablename__ = "strata_functions"
    __table_args__ = (UniqueConstraint("project_id", "name", name="uq_strata_function"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("fn"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    project_id: Mapped[str] = mapped_column(String(32), index=True)
    name: Mapped[str] = mapped_column(String(40))
    aws_name: Mapped[str] = mapped_column(String(64))
    runtime: Mapped[str] = mapped_column(String(16))
    template: Mapped[str] = mapped_column(String(16))
    handler: Mapped[str] = mapped_column(String(64))
    source: Mapped[str] = mapped_column(Text)
    code_sha256: Mapped[str] = mapped_column(String(64))
    region: Mapped[str] = mapped_column(String(32))
    memory_mb: Mapped[int] = mapped_column(Integer, default=128)
    timeout_s: Mapped[int] = mapped_column(Integer, default=10)
    env_secret_ref: Mapped[str | None] = mapped_column(String(200), nullable=True)
    env_names: Mapped[list] = mapped_column(JSON, default=list)
    service_role: Mapped[bool] = mapped_column(Boolean, default=False)
    url_auth: Mapped[str | None] = mapped_column(String(16), nullable=True)       # AWS_IAM | NONE | none
    url: Mapped[str | None] = mapped_column(String(300), nullable=True)
    url_auth_live: Mapped[str | None] = mapped_column(String(16), nullable=True)
    schedule: Mapped[str | None] = mapped_column(String(100), nullable=True)
    schedule_rule_arn: Mapped[str | None] = mapped_column(String(300), nullable=True)
    arn: Mapped[str | None] = mapped_column(String(300), nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="pending")
    status_detail: Mapped[str | None] = mapped_column(String(500), nullable=True)
    generation: Mapped[int] = mapped_column(Integer, default=0)
    deployed_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_operation_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    last_invoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(32), nullable=True)


# ---- Strata: the Postgres endpoint, pipelines and Fivetran (strata/pipelines, strata/fivetran) ---------------

class StrataPgEndpoint(TimestampMixin, Base):
    """A project's direct Postgres connection (strata/pipelines/endpoint.py): its login role (on the
    engine, CONNECT to the project's main database only), the IP allow-list that decides who may
    reach it through the pooler (CIDRs and named presets; empty = closed), and the plan's connection
    limit. The password is not kept: a new one is stored by reference (`reveal_ref`) only until it
    is revealed once, then retired. status: off | on | error."""
    __tablename__ = "strata_pg_endpoints"
    project_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    login_role: Mapped[str] = mapped_column(String(63))
    database: Mapped[str] = mapped_column(String(63))
    cidrs: Mapped[list] = mapped_column(JSON, default=list)      # [{"cidr": ..., "label": ...}]
    presets: Mapped[list] = mapped_column(JSON, default=list)    # ["fivetran:GCP_US_EAST4", ...]
    conn_limit: Mapped[int] = mapped_column(Integer, default=10)
    reveal_ref: Mapped[str | None] = mapped_column(String(200), nullable=True)
    password_set_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    revealed_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="off")
    status_detail: Mapped[str | None] = mapped_column(String(300), nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(32), nullable=True)


class StrataPipeline(TimestampMixin, Base):
    """A pipeline (strata/pipelines/core.py): chosen tables of the project's main database sent to
    an external destination (`s3`: Parquet or Iceberg in the customer's bucket through the project's
    AWS role; `fivetran`: the project's Fivetran connection; `local`: a directory, development and
    tests only), as a full refresh or incrementally by a cursor column, on a schedule. Runs are
    operations; the lease makes sure one runs at a time. state: active | paused."""
    __tablename__ = "strata_pipelines"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("ppl"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    project_id: Mapped[str] = mapped_column(String(32), index=True)
    name: Mapped[str] = mapped_column(String(100))
    destination_kind: Mapped[str] = mapped_column(String(16))   # s3 | fivetran | local
    destination: Mapped[dict] = mapped_column(JSON, default=dict)
    tables: Mapped[list] = mapped_column(JSON, default=list)    # [{"schema", "name", "cursor", "key"}]
    mode: Mapped[str] = mapped_column(String(16), default="full")  # full | incremental
    schedule: Mapped[str] = mapped_column(String(16), default="daily")  # off | 15m | hourly | daily
    state: Mapped[str] = mapped_column(String(16), default="active")
    next_run_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True, index=True)
    lease_owner: Mapped[str | None] = mapped_column(String(64), nullable=True)  # the run holding it
    lease_until: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    cursors: Mapped[dict] = mapped_column(JSON, default=dict)   # per table: the last committed cursor
    last_run_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    last_status: Mapped[str | None] = mapped_column(String(16), nullable=True)
    last_run_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    last_note: Mapped[str | None] = mapped_column(String(300), nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(32), nullable=True)


class StrataPipelineRun(TimestampMixin, Base):
    """One run of a pipeline: its operation, progress (rows, bytes, per-table checkpoints) and
    outcome. status: queued | running | succeeded | failed | skipped."""
    __tablename__ = "strata_pipeline_runs"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("prn"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    project_id: Mapped[str] = mapped_column(String(32), index=True)
    pipeline_id: Mapped[str] = mapped_column(String(32), index=True)
    operation_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    trigger: Mapped[str] = mapped_column(String(16), default="schedule")  # schedule | manual
    status: Mapped[str] = mapped_column(String(16), default="queued")
    rows: Mapped[int] = mapped_column(BigInteger, default=0)
    bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    progress: Mapped[dict] = mapped_column(JSON, default=dict)
    error: Mapped[str | None] = mapped_column(String(500), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class StrataFivetran(TimestampMixin, Base):
    """A project's Fivetran account (strata/fivetran): the API key and secret, by reference to the
    secret store (write-only), and what Strata made in the account: `destination` (Strata as a
    Fivetran destination: the group and destination IDs, the loader role, setup test results) and
    `source` (Strata as a Fivetran source: the connection ID, the reader role, the tables, the last
    status seen). The roles' passwords are in the secret store too. status: ok | error."""
    __tablename__ = "strata_fivetran"
    project_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    api_key_hint: Mapped[str] = mapped_column(String(16))  # the key's last four characters
    secret_ref: Mapped[str] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(String(16), default="ok")
    status_detail: Mapped[str | None] = mapped_column(String(300), nullable=True)
    checked_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    destination: Mapped[dict] = mapped_column(JSON, default=dict)
    source: Mapped[dict] = mapped_column(JSON, default=dict)
    created_by: Mapped[str | None] = mapped_column(String(32), nullable=True)


# ---- Strata transformations (dbt): control_plane/strata/dbt ----------------------------------------

from sqlalchemy import LargeBinary  # noqa: E402 - kept with the dbt models it serves


class StrataDbtProject(TimestampMixin, Base):
    """A project's dbt setup: where the dbt project comes from (the connected GitHub repository's
    directory, an uploaded .zip or the generated starter, kept here as a capped .zip), the schemas
    dbt builds into and reads from, and the project-wide run lease (one dbt run at a time)."""
    __tablename__ = "strata_dbt_projects"
    project_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    source: Mapped[str] = mapped_column(String(16), default="none")  # none | github | upload | starter
    directory: Mapped[str] = mapped_column(String(200), default="dbt")
    target_schema: Mapped[str] = mapped_column(String(63), default="analytics")
    source_schemas: Mapped[list] = mapped_column(JSON, default=list)
    threads: Mapped[int] = mapped_column(Integer, default=4)
    pr_builds: Mapped[bool] = mapped_column(Boolean, default=False)
    pr_forks: Mapped[bool] = mapped_column(Boolean, default=False)
    archive: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    archive_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    archive_name: Mapped[str | None] = mapped_column(String(200), nullable=True)
    lease_owner: Mapped[str | None] = mapped_column(String(64), nullable=True)
    lease_until: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(32), nullable=True)


class StrataDbtJob(TimestampMixin, Base):
    """A named dbt job: its commands (each `dbt <build|run|test|seed|snapshot|docs generate> ...`),
    its schedule (off, hourly, daily or a five-field cron expression, UTC) and when it is next due."""
    __tablename__ = "strata_dbt_jobs"
    __table_args__ = (UniqueConstraint("project_id", "name", name="uq_strata_dbt_job_name"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("dbj"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    project_id: Mapped[str] = mapped_column(String(32), index=True)
    name: Mapped[str] = mapped_column(String(64))
    commands: Mapped[list] = mapped_column(JSON, default=list)
    schedule: Mapped[str] = mapped_column(String(100), default="off")
    target_schema: Mapped[str | None] = mapped_column(String(63), nullable=True)
    next_run_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True, index=True)
    last_run_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    last_status: Mapped[str | None] = mapped_column(String(16), nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(32), nullable=True)


class StrataDbtRun(TimestampMixin, Base):
    """One dbt run: its commands, where it ran (main or a pull request's preview branch), the
    capped and redacted log, per-node results from run_results.json, and the lineage from
    manifest.json (both capped). The work is an operation (strata.dbt.run)."""
    __tablename__ = "strata_dbt_runs"
    __table_args__ = (Index("ix_strata_dbt_runs_project_created", "project_id", "created_at"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("dbr"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    project_id: Mapped[str] = mapped_column(String(32))
    job_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    trigger: Mapped[str] = mapped_column(String(16), default="manual")  # manual | schedule | pr | assistant
    commands: Mapped[list] = mapped_column(JSON, default=list)
    target: Mapped[str] = mapped_column(String(63), default="main")
    target_schema: Mapped[str] = mapped_column(String(63), default="analytics")
    pr_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    head_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # queued | running | succeeded | failed | skipped | cancelled
    status: Mapped[str] = mapped_column(String(16), default="queued")
    summary: Mapped[str | None] = mapped_column(String(500), nullable=True)
    log: Mapped[str | None] = mapped_column(Text, nullable=True)
    results: Mapped[list] = mapped_column(JSON, default=list)
    lineage: Mapped[dict] = mapped_column(JSON, default=dict)
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    operation_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    check_run_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    requested_by: Mapped[str | None] = mapped_column(String(32), nullable=True)
    lease_owner: Mapped[str | None] = mapped_column(String(64), nullable=True)
    lease_until: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class StrataDbtCloud(TimestampMixin, Base):
    """A project's dbt Cloud account: its access URL (an allow-listed dbt Cloud host), account ID,
    and the service token by reference to the secret store (write-only: never returned)."""
    __tablename__ = "strata_dbt_cloud"
    project_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    host: Mapped[str] = mapped_column(String(200))
    account_id: Mapped[str] = mapped_column(String(20))
    secret_ref: Mapped[str] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(String(16), default="ok")
    status_detail: Mapped[str | None] = mapped_column(String(300), nullable=True)
    checked_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(32), nullable=True)


# ---- IAM: AWS IAM-style policies on Strata, and signing in with AWS IAM identities (control_plane/iam) ----

class IamPolicy(TimestampMixin, Base):
    """A customer policy (AWS IAM JSON grammar) an owner wrote for the organization. Managed
    policies (StrataOwnerAccess, ...) aren't rows: they are generated from the action catalog."""
    __tablename__ = "iam_policies"
    __table_args__ = (UniqueConstraint("tenant_id", "name", name="uq_iam_policy_name"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("pol"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    name: Mapped[str] = mapped_column(String(128))
    description: Mapped[str | None] = mapped_column(String(500), nullable=True)
    document: Mapped[dict] = mapped_column(JSON, default=dict)
    version: Mapped[int] = mapped_column(Integer, default=1)
    created_by: Mapped[str | None] = mapped_column(String(32), nullable=True)


class IamAttachment(TimestampMixin, Base):
    """A policy (a customer policy's id, or `managed:<name>`) attached to a target for a purpose:
    identity (members, agent tokens, IAM trust bindings), boundary (the same targets), cap (agent
    tokens, OAuth apps), guardrail (target_type `org`)."""
    __tablename__ = "iam_attachments"
    __table_args__ = (UniqueConstraint("policy_id", "target_type", "target_id", "purpose", name="uq_iam_attachment"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("att"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    policy_id: Mapped[str] = mapped_column(String(64), index=True)
    target_type: Mapped[str] = mapped_column(String(16))  # org | member | agent | oauth_client | binding
    target_id: Mapped[str] = mapped_column(String(64), index=True)
    purpose: Mapped[str] = mapped_column(String(16))  # identity | boundary | cap | guardrail
    created_by: Mapped[str | None] = mapped_column(String(32), nullable=True)


class IamTag(TimestampMixin, Base):
    """Tags an owner sets on a member, an agent token or a trust binding (strata:PrincipalTag/<key>)."""
    __tablename__ = "iam_tags"
    __table_args__ = (UniqueConstraint("tenant_id", "target_type", "target_id", name="uq_iam_tags"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("tag"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    target_type: Mapped[str] = mapped_column(String(16))
    target_id: Mapped[str] = mapped_column(String(64))
    tags: Mapped[dict] = mapped_column(JSON, default=dict)


class IamTrustBinding(TimestampMixin, Base):
    """Which AWS IAM principals may sign in to the organization, as which Strata identity: an AWS
    account, principal ARN patterns (roles; users only with allow_users), the identity's role and
    optional project, its longest session, and extra conditions on the sign-in."""
    __tablename__ = "iam_trust_bindings"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_id("iamb"))
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    name: Mapped[str] = mapped_column(String(64))
    account_id: Mapped[str] = mapped_column(String(12))
    principal_patterns: Mapped[list] = mapped_column(JSON, default=list)
    allow_users: Mapped[bool] = mapped_column(Boolean, default=False)
    principal_id: Mapped[str] = mapped_column(String(32))  # the Strata identity (a service principal)
    role: Mapped[str] = mapped_column(String(16), default="viewer")  # none | viewer | editor | owner
    project_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    max_session_s: Mapped[int] = mapped_column(Integer, default=3600)
    conditions: Mapped[dict] = mapped_column(JSON, default=dict)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[str | None] = mapped_column(String(32), nullable=True)


class IamOrgState(TimestampMixin, Base):
    """Whether IAM policies are in force for the organization, and a generation number every change
    bumps (each decision reads it, so a change applies to the very next request)."""
    __tablename__ = "iam_org_state"
    tenant_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    generation: Mapped[int] = mapped_column(Integer, default=1)
    active: Mapped[bool] = mapped_column(Boolean, default=False)


class IamNonce(Base):
    """A sign-in nonce for AWS IAM federation: for one organization, five minutes, used once."""
    __tablename__ = "iam_nonces"
    nonce_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now, index=True)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime())
    used_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class IamTokenContext(Base):
    """What a short-lived token was issued on: an AWS IAM sign-in (the principal's ARN, account and
    user ID, through which binding) or a member's dashboard sign-in (when two-factor sign-in was
    passed). Read by the condition keys aws:PrincipalArn, aws:MultiFactorAuthPresent, ..."""
    __tablename__ = "iam_token_contexts"
    credential_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    source: Mapped[str] = mapped_column(String(16))  # iam | member
    binding_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    arn: Mapped[str | None] = mapped_column(String(300), nullable=True)
    account: Mapped[str | None] = mapped_column(String(12), nullable=True)
    userid: Mapped[str | None] = mapped_column(String(200), nullable=True)
    username: Mapped[str | None] = mapped_column(String(200), nullable=True)
    mfa_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), index=True)


# ---- Strata Cache (control_plane/strata/cache) ------------------------------------------------------------

class StrataCache(TimestampMixin, Base):
    """A project's cache (strata/cache): the Valkey ACL user's generation (the HTTP API's own
    password is derived from it; a transfer or a rotation bumps it), the customer's password for
    direct Redis-protocol access (its SHA-256 only, which the server's ACL takes; the password
    itself is in the secret store by reference only until it is revealed once), direct access and
    its IP allow-list (off and empty by default), and the meter's last reading (bytes, keys) with
    whether writes are refused for being over the plan's memory. acl_state is what the server was
    last given: none | on | off (paused, disabled) | over_quota."""
    __tablename__ = "strata_caches"
    project_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True)
    resource_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    generation: Mapped[int] = mapped_column(Integer, default=1)
    password_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    reveal_ref: Mapped[str | None] = mapped_column(String(200), nullable=True)
    password_set_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    revealed_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    direct_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    cidrs: Mapped[list] = mapped_column(JSON, default=list)      # [{"cidr": ..., "label": ...}]
    used_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    keys: Mapped[int] = mapped_column(Integer, default=0)
    measured_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    over_quota: Mapped[bool] = mapped_column(Boolean, default=False)
    acl_state: Mapped[str] = mapped_column(String(16), default="none")
    acl_applied_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(300), nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(32), nullable=True)
