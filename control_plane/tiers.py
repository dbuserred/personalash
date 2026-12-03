"""Every control-plane store has a recovery tier, an owner, a replication method and a test (HA-05).

Tier 0: records whose loss would break ownership, access, placement or billing. Replicated
        synchronously: a write is confirmed only once it is durable in the recovery region.
        Target: recover within 60 s of failover starting, losing no confirmed write.
Tier 1: recover within 5 minutes, losing at most 1 minute. Shipped asynchronously.
Tier 2: recover within 60 minutes, losing at most 15 minutes, or rebuilt from its
        authoritative source.
control: replication's own bookkeeping; never replicated.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class StoreTier:
    tier: int | str
    owner: str
    replication: str
    test: str
    watermark: str | None = None  # column async shipping orders by
    rpo_s: int | None = None


SYNC = "synchronous to the recovery region, fenced by epoch"
T0_TEST = "tests/test_regional_recovery.py::test_region_loss_keeps_every_confirmed_tier0_write"


def _t0(owner: str) -> StoreTier:
    return StoreTier(0, owner, SYNC, T0_TEST, rpo_s=0)


STORES: dict[str, StoreTier] = {
    # ownership and access
    "tenants": _t0("identity"), "workspaces": _t0("identity"), "principals": _t0("identity"),
    "credentials": _t0("identity"), "role_bindings": _t0("identity"), "operator_grants": _t0("identity"),
    "delegations": _t0("identity"), "signing_keys": _t0("identity"), "secrets": _t0("secrets"),
    # placement and desired state
    "projects": _t0("projects"), "resources": _t0("projects"),
    # accepted operations
    "operations": _t0("operations"), "idempotency_keys": _t0("operations"),
    # billing
    "usage_events": _t0("metering"), "allowances": _t0("metering"), "budgets": _t0("metering"),
    "billing_periods": _t0("metering"), "usage_outbox": _t0("metering"),
    "plan_changes": _t0("metering"), "billing_accounts": _t0("billing"), "invoices": _t0("billing"),
    # public free tier: environments and transfers are ownership and access
    "environments": _t0("projects"), "project_transfers": _t0("projects"),
    "identity_providers": _t0("identity"), "email_verifications": _t0("identity"),
    "tenant_keys": _t0("secrets"),
    # Strata (control_plane/strata): its accounts and project keys are ownership and access too
    "strata_accounts": _t0("strata"), "strata_sessions": _t0("strata"), "strata_email_tokens": _t0("strata"),
    "strata_memberships": _t0("strata"), "strata_project_keys": _t0("strata"), "strata_agent_tokens": _t0("strata"),
    # Two-factor sign-in and the settings that decide who may sign in how: access, so Tier 0. A
    # challenge lost in a failover only means signing in again; a used one must stay used.
    "strata_mfa_factors": _t0("strata"), "strata_recovery_codes": _t0("strata"),
    "strata_mfa_challenges": _t0("strata"), "strata_org_settings": _t0("strata"),
    "strata_auth_settings": _t0("strata"),
    # Inactive Free projects are paused (strata/inactivity.py): whether a project is paused decides
    # whether its data is served, and the row holds its restore deadline and the backups kept for
    # download. Rolled back, a paused project could wake, or be paused twice. Access, so Tier 0
    # (its writes are throttled to one per project and API process every few minutes).
    "strata_project_activity": _t0("strata"),
    # A GitHub user linked to an account is a way to sign in to it.
    "strata_github_identities": _t0("strata"),
    # The assistant's tool calls carry approvals and whether an approved change already ran: a
    # failover must never forget either, or a change could run without approval, or twice.
    "strata_ai_tool_calls": _t0("strata"),
    # A project's AWS connection decides which role in a customer's account Strata may assume, and
    # holds the ExternalId the customer's trust policy names: losing or rolling it back would break
    # access, or point a project at a role it was re-pointed away from. Access, so Tier 0.
    "strata_aws_connections": _t0("strata"),
    # Sign-in providers (strata/oauth): which providers may sign a project's end users in, with
    # which client (its secret is in the vault), and Google accounts linked to console accounts.
    # Both decide who may sign in how: access, so Tier 0.
    "strata_auth_providers": _t0("strata"), "strata_google_identities": _t0("strata"),
    # Passkeys, phone sign-in and SAML SSO: who may sign in how (a project's methods, its identity
    # providers' pinned certificates and routed domains; console passkeys and their single-use
    # challenges, which like MFA challenges must stay used after a failover). Access, so Tier 0.
    "strata_auth_methods": _t0("strata"), "strata_saml_providers": _t0("strata"),
    "strata_saml_domains": _t0("strata"), "strata_account_passkeys": _t0("strata"),
    "strata_webauthn_challenges": _t0("strata"),
    # The OAuth server (strata/oauth_server): which apps may ask users to sign in, with which
    # redirect URIs and scopes, and the keys that sign the tokens they get. Access, so Tier 0.
    "strata_oauth_servers": _t0("strata"), "strata_oauth_clients": _t0("strata"),
    "strata_oauth_keys": _t0("strata"),
    # Invitations to an organization (strata/team.py): a link that, once accepted, makes someone a
    # member with a role. Access, so Tier 0: a revoked or used invitation must stay so after a failover.
    "strata_invitations": _t0("strata"),
    # A project's direct Postgres connection (strata/pipelines/endpoint.py): its IP allow-list and
    # login role decide who may connect to the project's database from the internet. Losing or
    # rolling it back could reopen an address the owner removed. Access, so Tier 0.
    "strata_pg_endpoints": _t0("strata"),
    # Strata Cache (strata/cache): the ACL user's generation, the direct password's hash, the
    # allow-list and the over-quota mark decide who may reach a project's keys. Rolling it back could
    # bring back a rotated password or a removed address. Access, so Tier 0.
    "strata_caches": _t0("strata"),
    # IAM (control_plane/iam): policies, attachments, guardrails, tags and AWS trust bindings decide
    # who may do what; a sign-in nonce must stay used after a failover, and a token's context (its
    # AWS principal, its MFA) is part of the credential. Access, so Tier 0.
    "iam_policies": _t0("identity"), "iam_attachments": _t0("identity"), "iam_tags": _t0("identity"),
    "iam_trust_bindings": _t0("identity"), "iam_org_state": _t0("identity"), "iam_nonces": _t0("identity"),
    "iam_token_contexts": _t0("identity"),
    # Tier 1: shipped asynchronously, at most 1 minute behind
    "audit_events": StoreTier(1, "audit", "asynchronous shipping", "test_tier1_shipping_within_rpo", "id", 60),
    "alerts": StoreTier(1, "observability", "asynchronous shipping", "test_tier1_shipping_within_rpo", "updated_at", 60),
    "backups": StoreTier(1, "data", "asynchronous shipping (artifacts are in regional object storage)",
                         "test_tier1_shipping_within_rpo", "updated_at", 60),
    "events": StoreTier(1, "workflows", "asynchronous shipping; replays are idempotent by event ID",
                        "test_tier1_shipping_within_rpo", "created_at", 60),
    "incidents": StoreTier(1, "operations", "asynchronous shipping", "test_tier1_shipping_within_rpo", "updated_at", 60),
    "rollouts": StoreTier(1, "change", "asynchronous shipping", "test_tier1_shipping_within_rpo", "updated_at", 60),
    "cell_configs": StoreTier(1, "change", "asynchronous shipping", "test_tier1_shipping_within_rpo", "updated_at", 60),
    "templates": StoreTier(1, "projects", "asynchronous shipping", "test_tier1_shipping_within_rpo", "updated_at", 60),
    # Dashboards: definitions plus each widget's latest result, which a refresh recomputes.
    "strata_dashboards": StoreTier(1, "strata", "asynchronous shipping", "test_tier1_shipping_within_rpo",
                                   "updated_at", 60),
    "strata_widgets": StoreTier(1, "strata", "asynchronous shipping", "test_tier1_shipping_within_rpo",
                                "updated_at", 60),
    # Notebooks: definitions (people's work, versioned) plus each cell's capped last output, which a
    # run recomputes. Like dashboards.
    "strata_notebooks": StoreTier(1, "strata", "asynchronous shipping", "test_tier1_shipping_within_rpo",
                                  "updated_at", 60),
    "strata_notebook_cells": StoreTier(1, "strata", "asynchronous shipping", "test_tier1_shipping_within_rpo",
                                       "updated_at", 60),
    # The attached Teradata system (its password is in the secret store, by reference).
    "strata_teradata_connections": StoreTier(1, "strata", "asynchronous shipping",
                                             "test_tier1_shipping_within_rpo", "updated_at", 60),
    # The project's Teradata cloud account (its API token is in the secret store, by reference) and
    # its auto-start setting: configuration, like the attached system.
    "strata_teradata_cloud_accounts": StoreTier(1, "strata", "asynchronous shipping",
                                                "test_tier1_shipping_within_rpo", "updated_at", 60),
    # The project's Teradata Enterprise MCP server (its token is in the secret store, by reference):
    # configuration, like the attached system.
    "strata_teradata_emcp": StoreTier(1, "strata", "asynchronous shipping",
                                      "test_tier1_shipping_within_rpo", "updated_at", 60),
    # GitHub (strata/github): the repository connection and its pull requests are configuration
    # (no secrets: installation tokens are minted per call); runs are history the next webhook
    # recomputes; deliveries dedupe webhooks (a delivery replayed after a failover inside the
    # shipping window is at worst run again, and every run is idempotent).
    "strata_github_connections": StoreTier(1, "strata", "asynchronous shipping",
                                           "test_tier1_shipping_within_rpo", "updated_at", 60),
    "strata_github_pulls": StoreTier(1, "strata", "asynchronous shipping", "test_tier1_shipping_within_rpo",
                                     "updated_at", 60),
    "strata_github_runs": StoreTier(1, "strata", "asynchronous shipping", "test_tier1_shipping_within_rpo",
                                    "updated_at", 60),
    "strata_github_deliveries": StoreTier(1, "strata", "asynchronous shipping",
                                          "test_tier1_shipping_within_rpo", "received_at", 60),
    # Transformations (strata/dbt): the set-up (with an uploaded .zip), jobs and the dbt Cloud
    # connection (its token is in the secret store, by reference) are configuration; runs are history
    # (a run in flight at a failover has a lease that expires: it is failed as interrupted, never
    # run twice at once).
    "strata_dbt_projects": StoreTier(1, "strata", "asynchronous shipping", "test_tier1_shipping_within_rpo",
                                     "updated_at", 60),
    "strata_dbt_jobs": StoreTier(1, "strata", "asynchronous shipping", "test_tier1_shipping_within_rpo",
                                 "updated_at", 60),
    "strata_dbt_runs": StoreTier(1, "strata", "asynchronous shipping", "test_tier1_shipping_within_rpo",
                                 "updated_at", 60),
    "strata_dbt_cloud": StoreTier(1, "strata", "asynchronous shipping", "test_tier1_shipping_within_rpo",
                                  "updated_at", 60),
    # The assistant's conversations (strata/assistant.py): the conversation rows change (title,
    # state); their turns are append-only, so shipping orders them by when they were written.
    "strata_ai_conversations": StoreTier(1, "strata", "asynchronous shipping", "test_tier1_shipping_within_rpo",
                                         "updated_at", 60),
    "strata_ai_turns": StoreTier(1, "strata", "asynchronous shipping (append-only)",
                                 "test_tier1_shipping_within_rpo", "created_at", 60),
    # The assistant's long-term memory (strata/memory.py): notes the person can see and edit.
    "strata_ai_memories": StoreTier(1, "strata", "asynchronous shipping", "test_tier1_shipping_within_rpo",
                                    "updated_at", 60),
    # Episodic records extracted from idle conversations (append-only).
    "strata_ai_events": StoreTier(1, "strata", "asynchronous shipping (append-only)",
                                  "test_tier1_shipping_within_rpo", "created_at", 60),
    # Pipelines (strata/pipelines): configuration, schedule, lease and committed cursors; a cursor
    # rolled back by a failover means at most one interval of rows is sent again (destinations take
    # repeats: full refreshes replace, incremental appends carry the run). Runs are history.
    "strata_pipelines": StoreTier(1, "strata", "asynchronous shipping", "test_tier1_shipping_within_rpo",
                                  "updated_at", 60),
    "strata_pipeline_runs": StoreTier(1, "strata", "asynchronous shipping", "test_tier1_shipping_within_rpo",
                                      "updated_at", 60),
    # The project's Fivetran account (its API key and the roles' passwords are in the secret store,
    # by reference) and what Strata made there: configuration, like the Teradata cloud account.
    "strata_fivetran": StoreTier(1, "strata", "asynchronous shipping", "test_tier1_shipping_within_rpo",
                                 "updated_at", 60),
    # AWS resources linked by ARN (no secrets: credentials are assumed per use, in memory only).
    "strata_aws_resources": StoreTier(1, "strata", "asynchronous shipping", "test_tier1_shipping_within_rpo",
                                      "updated_at", 60),
    # Functions (strata/functions): what each function should be and what was last made in the
    # customer's AWS account (its custom environment is in the vault, by reference). Configuration:
    # a deploy reconciles AWS to it, so a row a minute behind is at worst deployed again.
    "strata_functions": StoreTier(1, "strata", "asynchronous shipping", "test_tier1_shipping_within_rpo",
                                  "updated_at", 60),
    # Terminal scripts and their (non-secret) variables: configuration.
    "strata_terminal_scripts": StoreTier(1, "strata", "asynchronous shipping", "test_tier1_shipping_within_rpo",
                                         "updated_at", 60),
    "strata_terminal_variables": StoreTier(1, "strata", "asynchronous shipping",
                                           "test_tier1_shipping_within_rpo", "updated_at", 60),
    # SMS sent per project per day (the plan's daily cap): a failover may forget up to a minute of
    # counts, letting a few more messages through that day.
    "strata_sms_usage": StoreTier(1, "strata", "asynchronous shipping", "test_tier1_shipping_within_rpo",
                                  "updated_at", 60),
    "notification_channels": StoreTier(1, "observability", "asynchronous shipping",
                                       "test_tier1_shipping_within_rpo", "updated_at", 60),
    "alert_rules": StoreTier(1, "observability", "asynchronous shipping", "test_tier1_shipping_within_rpo",
                             "updated_at", 60),
    "notifications": StoreTier(1, "observability", "asynchronous shipping", "test_tier1_shipping_within_rpo",
                               "updated_at", 60),
    "alert_links": StoreTier(1, "observability", "asynchronous shipping", "test_tier1_shipping_within_rpo",
                             "updated_at", 60),
    "telemetry_exports": StoreTier(1, "observability", "asynchronous shipping", "test_tier1_shipping_within_rpo",
                                   "updated_at", 60),
    "compliance_reports": StoreTier(1, "grc", "asynchronous shipping (artifacts are in regional object storage)",
                                    "test_tier1_shipping_within_rpo", "updated_at", 60),
    "recovery_tests": StoreTier(1, "sre", "asynchronous shipping", "test_tier1_shipping_within_rpo", "started_at", 60),
    # Tier 2: shipped every few minutes, or rebuilt from the authoritative source
    "log_entries": StoreTier(2, "observability", "asynchronous shipping every 5 minutes",
                             "test_tier2_rebuilt_or_shipped", "id", 900),
    # Terminal command history (redacted input lines, capped per person): a convenience.
    "strata_terminal_history": StoreTier(2, "strata", "asynchronous shipping every 5 minutes",
                                         "test_tier2_rebuilt_or_shipped", "id", 900),
    "metric_points": StoreTier(2, "observability", "asynchronous shipping every 5 minutes",
                               "test_tier2_rebuilt_or_shipped", "id", 900),
    "sli_counters": StoreTier(2, "sre", "asynchronous shipping every 5 minutes",
                              "test_tier2_rebuilt_or_shipped", "id", 900),
    "ledger_entries": StoreTier(2, "metering", "rebuilt from usage_events (Tier 0) on promotion",
                                "test_tier2_rebuilt_or_shipped"),
    "schedules": StoreTier(2, "workflows", "rebuilt from adapter manifests on promotion",
                           "test_tier2_rebuilt_or_shipped"),
    # bookkeeping
    "writer_leases": StoreTier("control", "replication", "authoritative copy in the recovery store", T0_TEST),
    "replication_watermarks": StoreTier("control", "replication", "local only", "n/a"),
    "replication_deletes": StoreTier("control", "replication", "local only: deletions shipping has yet to apply",
                                     "n/a"),
    "directory_moves": StoreTier("control", "replication", "local only: a directory move promotion has yet to "
                                 "make", "n/a"),
    "controller_heartbeats": StoreTier("control", "sre", "local only: each region's controllers write their own",
                                       "n/a"),
    "rate_buckets": StoreTier("control", "limits", "local only: buckets refill from full after a failover",
                              "n/a"),
    "login_states": StoreTier("control", "identity", "local only: a sign-in in flight during failover restarts",
                              "n/a"),
    "strata_github_states": StoreTier("control", "strata", "local only: a GitHub connect in flight during "
                                      "failover restarts", "n/a"),
    "strata_oauth_states": StoreTier("control", "strata", "local only: an end user's provider sign-in in flight "
                                     "during failover restarts", "n/a"),
    # Vercel (strata/vercel): an install in flight during failover restarts.
    "strata_vercel_states": StoreTier("control", "strata", "local only: a Vercel install in flight during "
                                      "failover restarts", "n/a"),
}

# Vercel (strata/vercel): installations (the token is in the secret store, by reference) and links
# are configuration; deliveries dedupe webhooks (a replay inside the shipping window is handled
# again, and every handler is idempotent).
STORES.update({
    "strata_vercel_installations": StoreTier(1, "strata", "asynchronous shipping",
                                             "test_tier1_shipping_within_rpo", "updated_at", 60),
    "strata_vercel_links": StoreTier(1, "strata", "asynchronous shipping", "test_tier1_shipping_within_rpo",
                                     "updated_at", 60),
    "strata_vercel_deliveries": StoreTier(1, "strata", "asynchronous shipping",
                                          "test_tier1_shipping_within_rpo", "received_at", 60),
})

TIER0 = frozenset(t for t, s in STORES.items() if s.tier == 0)
SHIPPED = {t: s for t, s in STORES.items() if s.tier in (1, 2) and s.watermark}


def published() -> list[dict]:
    return [{"store": name, "tier": s.tier, "owner": s.owner, "replication": s.replication,
             "test": s.test, "rpo_s": s.rpo_s} for name, s in sorted(STORES.items())]
