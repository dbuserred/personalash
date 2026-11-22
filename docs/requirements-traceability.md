# Requirements traceability: PRD V8

Every requirement in the PRD's catalog (79), with what this repository does about it. Tests are in
`tests/`; each test's docstring names the requirements it covers.

| Mark | Meaning |
|---|---|
| ✅ Built | The outcome is implemented and its acceptance test, or the part a single-region control plane can run, passes. |
| 🟡 Partial | Some of the outcome is implemented; the gap is stated. |
| ⬜ Not built | Not implemented here. Usually infrastructure, operations or a later milestone. |

Counts: **72 built, 5 partial, 2 not built** (79 total). By the PRD's milestones:

| Milestone | Requirements | Built | Partial | Not built |
|---|---|---|---|---|
| Developer private preview | 43 | 40 | 2 (SUB-05, CMP-01) | 1 (DAT-06, a storage-engine property) |
| Phase 1, production | 25 | 22 | 3 (HA-01, HA-02, CMP-04) | 0 |
| Public free tier | 9 | 9 | 0 | 0 |
| Expansion | 2 | 1 | 0 | 1 |

All five partial items are built as far as software goes; what is left needs things a codebase
can't supply:
- **HA-02:** a real multi-zone production deployment.
- **HA-01:** a 30-day burn-in at 99.9%.
- **CMP-04:** a SOC 2 Type II observation period and audit.
- **SUB-05:** compute, network and host isolation from the substrate.
- **CMP-01:** encryption at rest of the metadata store, logs and analytics files, which belongs to
  the storage they live on.

**Simulated or local stand-ins.** Read every mark with these in mind:

- **One machine.** Each regional control plane is one process. Region pairs, cells and replicas are
  real stores and controllers, run side by side in one place for tests and drills.
- **Placement is a record, not a scheduler.** Capacity pools and "hosts" are placement records; there is no
  compute substrate.
- **Real engines:**
  - **Mercury** creates real Postgres databases, roles and backups when `CP_MERCURY_ADMIN_URL` is set.
  - **Analytics** creates real DuckDB files.
- **Simulated data planes.** Auth, Data API and Storage have simulated data planes behind real adapters.
- **Data-path stand-in.** `POST /v1/dataplane/connect` stands in for the connection layer in front of
  the engines.
- **Billing provider.** FIN-04 integrates through the `BillingProvider` interface (`billing.py`). The
  provider wired in by default, `LocalBillingProvider`, runs in-process with a card processor's
  test-mode behaviour (test tokens, declines, fraud blocks, tax by country, idempotent invoices).
  Binding a real billing system means implementing that interface; the control plane's side
  (plan history, usage cut at each change, invoices from the ledger) does not change.
- **Email.** Alert email goes to the SMTP relay in `CP_SMTP_HOST`; tests use a local relay.

## Tenancy, identity and isolation

| ID | Pri · milestone | Status | Where / how | Tests |
|---|---|---|---|---|
| TEN-01 Tenant, workspace and project scope on everything | P0 · preview | ✅ | Every row carries `tenant_id` (+ workspace/project). The service layer filters every query. Cross-tenant access returns 404 with the same message as a missing resource. | `test_identically_named_projects_in_two_tenants_stay_separate`, `test_backups_cannot_be_listed_or_restored_across_tenants`, `test_one_tenant_cannot_reach_another_tenants_database` |
| TEN-02 Management identity, roles and audit | P0 · preview | ✅ | Users, service identities, agents and operators. Tenant, workspace and project roles. Time-limited operator grants. Audit records requester, policy decision, resource and result, including denials. Revocation is checked on every request. **SSO:** a tenant connects its OIDC provider (`PUT /v1/tenants/{id}/sso`); sign-in is the authorization-code flow with PKCE, nonce and single-use state, and the ID token is verified here (RS256 against the provider's keys, issuer, audience, expiry, nonce, verified email, allowed domains). First sign-in can create the member. A tenant can require SSO; owners keep break-glass tokens. **Git sign-up:** GitHub OAuth with PKCE; the first sign-in creates a free tenant, later ones reach the same principal (`sso.py`). | `test_removed_member_loses_access_on_next_request`, `test_operator_access_is_time_limited_scoped_and_logged`, `test_audit_records_requester_decision_resource_result`, `test_sso_signs_in_a_member_with_a_verified_id_token`, `test_sso_refuses_tokens_that_do_not_verify` (6 forgeries), `test_enforced_sso_blocks_member_api_tokens_…`, `test_git_sign_up_then_sign_in_reaches_the_same_developer` |
| TEN-03 Agent and delegated identities | P0 · preview | ✅ | Agents are registered workload identities. Delegations are revocable on their own. RFC 8693 token exchange names the person as `sub` and the agent as `act`. A delegated call needs both grants (the effective level is the minimum of the two). Approval policies hold calls. Audit records both identities. | `test_agents_mcp.py` |
| TEN-04 Tenant onboarding, self-serve and contract | P0 · preview | ✅ | `POST /v1/signup` creates a free tenant with no payment method and a private default workspace. Onboarding is a durable operation (permissions, audit, metering, quotas), and the tenant can't create resources until it is ready. Contracted onboarding uses `POST /v1/tenants`. **Note:** email verification is not built. Measured locally: sign-up to Ready in about 0.5 s. | `test_signup_lands_in_private_default_workspace`, `test_partly_onboarded_tenant_cannot_create_and_retry_completes_once` |
| TEN-05 Suspension and offboarding | P0 · Phase 1 | ✅ | Suspension blocks chargeable admission, shows its reason and keeps export open. `GET …/offboarding-plan` lists dependencies first. `:offboard` revokes keys and delegations, deletes projects and exports audit and usage to a signed link that outlives every credential (30 days). It releases snapshots to retention and reports deleted, retained and settled. **Deletion tombstones** live in the global directory and are re-applied at startup, promotion and rebuild, so a deleted tenant can't reappear after a restore. | `test_suspension_blocks_chargeable_work_…`, `test_offboarding_lists_dependencies_…`, `test_deleted_tenant_cannot_reappear_after_a_restore` |
| TEN-06 Secrets and keys | P0 · preview | ✅ | Regional secret store, encrypted with the platform key; resources hold `secret://` references only. Signing keys rotate with overlap and can be revoked. Rotated credentials stop working at once. | `test_secrets_are_references_and_rotated_credentials_stop_working`, `test_signing_keys_rotate_with_overlap_and_revoke` |
| TEN-07 Workspaces | P0 · preview | ✅ | A private default workspace per user. Sharing grants viewer or editor. Grants flow down and add up. Notebooks, SQL files and datasets exist without a project and are audited and metered at workspace scope. A project in another workspace cannot read the dataset. | `test_workspace_grants_flow_down_and_add_up` |

## Projects and services

| ID | Pri · milestone | Status | Where / how | Tests |
|---|---|---|---|---|
| PRJ-01 Project as a first-class resource | P0 · preview | ✅ | Every project has a home region, isolation, plan, limits and a usage roll-up. Create, list, suspend, resume and delete work through the API, CLI and MCP; there is no web console. | `test_project_lifecycle_create_list_suspend_resume_delete` |
| PRJ-02 Independent service enablement | P0 · preview | ✅ | Services are enabled one at a time after entitlement, dependency and policy checks. Concurrent enables yield one service, and a failed enable leaves the others working. Disabling lists dependents and the data-retention effect first. | `test_services_enable_independently_and_concurrent_enables_yield_one`, `test_failed_enablement_…`, `test_dependencies_and_disable_shows_dependents_first` |
| PRJ-03 Project endpoints and keys | P0 · preview | ✅ | A publishable key per project, refused on all management calls. Endpoints are separate resources: read-write and read-only on one branch. Endpoint identity is stable across resize, suspend, resume and recovery. **Gap:** moving between shared and dedicated is not built. | `test_branches_and_endpoints_are_independent_resources`, `test_endpoint_identity_unchanged_…`, `test_removing_an_endpoint_keeps_the_data` |
| PRJ-04 Branches | P0 · preview | ✅ | A branch is a child of a database, copied with `CREATE DATABASE … TEMPLATE`. Each has its own endpoints, credentials and expiry. A retried create yields one branch, and expiry releases compute and credentials. | `test_branches_and_endpoints_…`, `test_expired_branch_releases_compute_and_credentials`, `test_query_ready_and_branch_copy` |
| PRJ-05 Project templates | P1 · free tier | ✅ | Versioned templates (services, entities, sample project settings), published by the platform or by a tenant for its own members (`templates.py`). Versions are immutable and a project records the one it came from. Creating from a template runs the same steps as enabling each service and creating each entity by hand, and is checked against the plan before anything starts. | `test_template_gives_the_same_project_as_enabling_one_by_one`, `test_tenant_templates_are_versioned_and_private`, `test_bad_or_unentitled_templates_are_refused_…` |
| PRJ-06 Environments | P1 · free tier | ✅ | Every project has `production` (its main branch); more environments are branches with their own endpoints, secrets, environment-bound service identities and limits (`max_cu`, a compute cap), copied from another environment or empty (`environments.py`). An environment-bound identity sees and changes only its environment. Usage carries the environment, so each is reported apart. | `test_development_credential_cannot_reach_production`, `test_each_environments_usage_is_reported_separately`, `test_environment_limits_bound_capacity_and_compute` |
| PRJ-07 Project transfer | P1 · free tier | ✅ | Between workspaces: only workspace-granted reach changes. Between tenants: the source's administrator offers, the destination's accepts into a workspace, and one operation cuts usage at a recorded instant, moves ownership and billing, then revokes the old tenant's access: project and data grants, project service identities, the publishable key and every endpoint password (`transfers.py`). The endpoint host is unchanged. | `test_transfer_between_tenants_moves_ownership_and_billing_at_a_recorded_time`, `test_transfer_needs_both_administrators_…`, `test_project_move_between_workspaces_keeps_endpoint_and_keys` |

## Management API and operations

| ID | Pri · milestone | Status | Where / how | Tests |
|---|---|---|---|---|
| API-01 One published management API | P0 · preview | ✅ | One versioned API (`/v1`). Clients: the web console (`/console`), the CLI, the Python SDK (`control_plane/sdk.py`), a Terraform provider (`terraform-provider-cp/`, Go) and the MCP server. Each is a client of `/v1` and is recorded as such on operations and audit. **Private endpoint:** requests from `CP_PRIVATE_NETWORKS` arrive through the private endpoint, with the same authentication, authorization, limits and audit (audit records the endpoint); a tenant can require it. **Versions:** clients pin a dated revision with `CP-API-Version`, and responses keep that revision's shape; revisions and their support dates are in `/v1/meta`. AI Studio is not part of this repository. | `test_sdk_creates_and_inspects_a_project_like_any_client`, `test_console_creates_and_inspects_a_project_through_the_api` (Chromium), `test_terraform_provider_applies_plans_cleanly_and_destroys` (CI), `test_public_and_private_endpoints_enforce_the_same_scope`, `test_a_client_pinned_to_the_previous_revision_keeps_working_unchanged`, `test_cli_and_console_see_one_operation` |
| API-02 Safe retries | P0 · preview | ✅ | The idempotency key is scoped to the tenant and the project or workspace, kept 24 h. A different payload is rejected. Requests refused before acceptance don't consume the key. Interrupted steps resume. | `test_interrupted_provisioning_retry_finds_one_of_everything`, `test_idempotency_window_and_payload_rules`, `test_rate_limited_request_succeeds_when_retried_with_its_key` |
| API-03 Common operation model | P0 · preview | ✅ | Stable ID, requester, delegation, client, state, progress, steps, classified failure and next step. Operations survive controller restart; cancel works where the step allows. | `test_operation_fields_identical_across_clients_and_restart`, `test_cancel_…` |
| API-04 Adapter contract | P0 · preview | ✅ | The manifest declares capabilities, actions, shapes, isolation tiers, targets, limits, meters, triggers, recovery, backup coverage and state map. Adapters implement validate, plan, apply, observe, health and usage. A contract-version mismatch is refused. **Note:** no agent-runtime adapter yet. | `test_adapter_contract_conformance_two_engines`, `test_version_mismatch_fails_before_any_work` |
| API-05 Management MCP surface | P0 · preview | ✅ | `/mcp` (JSON-RPC over HTTP). It accepts only `cp-mcp`-audience tokens and calls the API with its own credential naming the person and the agent. Tools are filtered by grant and deployment profile and carry hints and metadata. Data reads need a separate data grant. **Note:** no SSE streaming. | `test_agents_mcp.py` |
| API-06 Event, schedule and failure-triggered workflows | P0 · preview | ✅ | Adapters declare triggers: event, schedule and failure. Workflows resume from the last completed step, and steps are idempotent by operation ID. A permanent failure is classified on the resource. | `test_workflows_start_by_event_schedule_and_failure`, `test_interrupted_workflow_resumes_once`, `test_failing_workflow_reports_reason_…` |
| API-08 Published resource state | P0 · preview | ✅ | The published set and its transitions at `/v1/meta`; illegal transitions are refused. Requested and observed state appear side by side. Engines map their internal states onto the set. `deleted` is a lineage-only marker outside the set. | `test_published_state_set_and_transitions`, `test_endpoint_identity_unchanged_…` |

## Capacity, placement and elasticity

| ID | Pri · milestone | Status | Where / how | Tests |
|---|---|---|---|---|
| SUB-01 Capacity in product terms | P0 · preview | ✅ | Compute units only; hosts are never in API responses. | `test_published_state_set_and_transitions` |
| SUB-02 Isolation choices | P0 · Phase 1 | ✅ | Shared or dedicated per project, limited by plan and tenant policy. A policy forbidding shared blocks it for every project, and forbidding logical sharing blocks logical-only services. Dedicated workloads share hosts with no other tenant, and placement matches the choice under mixed load. **Note:** hosts are placement records; the customer-boundary profile is Expansion. | `test_isolation_choices_and_placement_match_policy` |
| SUB-03 Scale to zero and resume | P0 · preview | ✅ | Idle sweep by plan or policy window; zero compute accrues while suspended. A connection resumes after admission, and a refusal allocates nothing and gives a reason. **Gap:** resume-to-first-query is the engine's target and is not measured. | `test_scale_to_zero_accrues_nothing_and_next_connection_resumes`, `test_resume_refused_for_cap_allocates_nothing_and_says_why`, `test_suspend_cuts_sessions_…` |
| SUB-04 Protecting work under pressure | P0 · Phase 1 | ✅ | Published priority classes, in this order: background < development < standard < production (`/v1/meta`). When shared capacity is short, lower classes are suspended in that order to make room; their data is kept and the reason is shown. Equal and higher classes are never preempted. | `test_under_pressure_lower_priority_gives_way_in_published_order` |
| SUB-05 Workload and network isolation | P0 · preview | 🟡 | At the database level: `CONNECT` revoked from `PUBLIC`, per-endpoint roles, and tenant credentials that can't reach other tenants. **Gap:** compute, network and host isolation belong to the substrate. | `test_one_tenant_cannot_reach_another_tenants_database` |
| SUB-06 Placement evidence | P0 · Phase 1 | ✅ | `GET /v1/tenants/{id}/placement` returns region, isolation, cell, a tenant-salted host fingerprint and software version, for the tenant's own workloads only. | `test_placement_evidence_for_own_tenant_only` |
| SUB-07 Capacity exhaustion | P0 · preview | ✅ | Refusals are clean, with retry guidance, and allocate nothing; a recovery reserve is held back. | `test_capacity_exhaustion_fails_cleanly_and_keeps_recovery_reserve` |
| SUB-08 Same contract on any compute | P0 · Phase 1 | ✅ | Two compute designs, `substrate` and `dedicated-instances`. `POST /v1/platform/compute-designs:move` moves a workload class between them; the API response, endpoint and meter are unchanged. **Note:** the designs are host pools in placement records, not real fleets. | `test_move_between_compute_designs_changes_nothing_for_the_customer` |
| SUB-09 Capacity bounds and the always-ready floor | P0 · Phase 1 | ✅ | min/max CU are validated before apply. Suspension is a separate flag, and no thresholds are accepted. The platform scales between the bounds on reported load. | `test_capacity_bounds_validated_before_apply` |

## Limits, fair use and admission

| ID | Pri · milestone | Status | Where / how | Tests |
|---|---|---|---|---|
| LIM-01 Fair use and quotas | P0 · preview | ✅ | Token buckets per tenant and region (250/25 reads, 200/10 changes), held in the regional store and taken with one atomic conditional update, so every replica draws on the same bucket. Quotas at tenant, workspace, project and entity scope, shown with use and headroom (request headroom included). Concurrent operations are enforced, and the scheduler is fair by limit, not volume. | `test_rate_limited_…`, `test_noisy_tenant_does_not_starve_another`, `test_concurrent_operation_limit_…`, `test_cap_usage_visible_before_reaching_it`, `test_rate_limit_buckets_are_shared_by_every_replica` |
| LIM-02 Service limits declared by adapters | P0 · preview | ✅ | Adapter manifests declare limits per plan; they are shown and enforced, with the upgrade path. | `test_service_limits_declared_by_adapters_shown_and_enforced` |
| LIM-03 Workload classes inside a tenant | P0 · Phase 1 | ✅ | Engines declare workload classes with reserved shares (Mercury: serving 0.7, build 0.2, maintenance 0.1). The gateway admits work per class per resource, and background classes can never take serving's share. A refusal names the class, the limit and whether retrying helps. | `test_workload_classes_protect_serving` |

## High availability and recovery (all Phase 1)

| ID | Status | Notes / tests |
|---|---|---|
| HA-01 Availability of management functions | 🟡 | **Built:** every request is counted by function class (critical or standard) per region, as good if it returned no server error within its latency target; customer errors are excluded. The monthly report gives availability against target and the error budget. A region without a recovery pair states its lower target (99.5%). The global directory is off the request path. **Gap:** reaching 99.9% needs a production deployment and a 30-day burn-in. `test_availability_counts_…`, `test_global_layer_outage_does_not_affect_existing_tenants` |
| HA-02 No downtime for planned work or single failures | 🟡 | **Built:** controller replicas share work through leases with no duplicates, and an operation interrupted by a lost replica completes. Workloads in a lost zone restart in other zones with the same endpoint. **Gap:** running the control plane itself across zones is a deployment task. `test_controller_replicas_…`, `test_zone_loss_recovers_workloads_in_other_zones` |
| HA-03 Running workloads independent of the control plane | ✅ | The data-plane gateway gets endpoint state, revocations and allowances pushed to it, and never reads control-plane stores. With the control plane down, it serves existing and new connections. A revocation counts as accepted only once pushed, and cuts affected sessions within 60 s; after failover, a new revocation is enforced within the same bound. **Note:** the gateway stands in for Mercury's connection layer. `test_data_plane.py`, `test_new_revocation_after_failover_…` |
| HA-04 Resume admission during an impairment | ✅ | Allowance is issued to the gateway ahead of time, carved out of the tenant's regional allowance. During an impairment, a suspended project resumes from it through the engine directly. A free plan never exceeds it; a paid plan overruns by at most 1,800 CU-s. Usage is reconciled once afterwards. `test_suspended_free_project_resumes_…`, `test_paid_overrun_…` |
| HA-05 Regional recovery | ✅ | Every store has a tier, owner, replication method and test (`tiers.py`). Tier 0 is replicated synchronously to the recovery region: a write is confirmed only once durable there, and is refused if it can't be. Fencing by epoch at the recovery store gives one writer per resource. Tier 1 is shipped each pass (≤ 1 min); Tier 2 is shipped every 5 min or rebuilt (ledger, schedules). Promotion took about 0.02 s; no confirmed write was lost and in-flight operations completed once. Also verified on Postgres stores. **Note:** failover is started by the on-call engineer through the API (the PRD allows either); automatic loss detection isn't built. `test_regional_recovery.py` |
| HA-06 Degraded modes | ✅ | Each dependency's behaviour is published at `/v1/platform/degraded-modes`: identity, secrets, metering, global directory, recovery store, engine. Describe, list and health stay up. Changes that need authorization fail closed. Usage waits in an outbox and is recorded once. Engine changes wait rather than fail. `test_degraded_modes_match_what_is_published` |
| HA-07 Blast radius | ✅ | Tenants are assigned to cells, with the cell size published (`max_tenants_per_cell`). A controller serves only its own cells, and configuration applies per cell. A crashed cell controller or a bad configuration affects only that cell's tenants. **Note:** cells run as separate controllers in one process here. `test_a_failing_cell_controller_…`, `test_bad_config_stops_at_the_canary_cell_…` |
| HA-08 Safe change | ✅ | Configuration and engine versions roll out cell by cell, canary first. A failed health check or failed validation stops promotion and rolls the stage back. An engine upgrade keeps the endpoint and recreates nothing. `test_bad_config_…`, `test_good_config_…`, `test_engine_upgrade_keeps_endpoints_and_a_failing_version_rolls_back` |
| HA-09 Recovery testing | ✅ | `python -m control_plane drill <scenario>` or `POST /v1/platform/drills` runs region loss, zone loss, dependency loss and data-plane independence. Each runs in a sandbox built from this release and is recorded against its targets. `/v1/platform/recovery-tests` shows the quarterly record and launch readiness. **Note:** drills run in sandboxes, not against a live region. `test_recovery_drills_pass_and_are_recorded`, `test_launch_ready_…` |
| HA-10 Customer availability commitment | ✅ | Every plan states its commitment, and the preview states it has none. `GET /v1/tenants/{id}/availability` shows measured availability for the tenant's region. **Note:** credits are the commercial team's. `test_customer_sees_commitment_and_measured_availability` |
| HA-11 Workload recovery after host or zone failure | ✅ | Host and zone failure events start recovery workflows: re-placement from the recovery reserve, avoiding the failed host or zone, with the same endpoint identity. Status, history and an alert are shown, and unaffected tenants are untouched. **Note:** restarting the actual process is the substrate's job. `test_host_failure_…`, `test_zone_loss_…` |

Tests: `test_host_failure_recovers_affected_tenants_only`, `test_workflows_start_by_event_schedule_and_failure`.

## Regional state and rebuild

| ID | Status | Notes / tests |
|---|---|---|
| REC-01 Regional state ownership | ✅ | The global directory owns tenant placement and name uniqueness. The home region owns desired state, operations, audit and usage. Write ownership moves explicitly through the epoch-fenced writer lease: the recovery region resumes in-flight operations once, the old writer is fenced, and confirmed Tier 0 records survive. `test_operation_interrupted_mid_step_completes_once_after_failover`, `test_region_loss_…` |
| REC-02 Rebuild from code | ✅ | `python -m control_plane rebuild <from> <to>` does a clean install from this release, restores identities, operations, audit and usage, rebuilds Tier 2 and releases in-flight leases. It reports the release digest (also on `/healthz`), the recovery time and a table-by-table confirmed-write comparison. In-flight operations complete once, with one billing effect. `test_rebuild_region_from_release` |

## Metering, billing and spend

| ID | Pri · milestone | Status | Where / how | Tests |
|---|---|---|---|---|
| FIN-01 Usage ledger | P0 · preview | ✅ | Raw usage is append-only, one effect per event ID, and fully attributed. Rated at a price version; zero-charge usage is recorded. A 5-minute skew flag. Late events become labelled adjustments. Replay rebuilds an identical ledger. | `test_usage_ledger_once_per_event_replay_and_late_events` |
| FIN-02 Admission for chargeable work | P0 · preview | ✅ | Reservations against a regional allowance divided in advance; admission never calls another region. Refusals give a reason and next step and allocate nothing. Rebalancing runs outside the request path. | `test_tenant_cap_holds_across_two_regions_under_partition`, `test_resume_refused_…` |
| FIN-03 Free tier with a hard cap | P0 · preview | ✅ | Hard compute cap with no charge (usage is recorded at a zero price) and auto-suspend at the cap. Export stays open. Paid use needs explicit opt-in. **Unverified accounts have restricted egress** (`verification.py`): email sign-ups get a verification link; until then, data served out is capped at the plan's smaller allowance (admitted at `/v1/dataplane/egress`), and nothing is sent to endpoints the tenant names (webhooks, telemetry export). Exports of one's own data are never restricted. Git sign-in and contracted tenants come verified. The values are configuration in `plans.py`, for FinOps to set. | `test_reaching_free_cap_stops_chargeable_work_but_export_still_works`, `test_paid_use_needs_explicit_opt_in`, `test_unverified_accounts_have_restricted_egress_until_they_verify` |
| FIN-04 Self-serve and committed billing | P0 · free tier | ✅ | Free to card needs a payment method attached through the billing provider (declines and fraud screening are the provider's; repeated declines are limited). Card to contract needs a signed contract. Each change meters running compute up to that instant and is recorded, and usage is rated at the plan in effect when it occurred, so a ledger replay after both changes is identical. Invoices are built from the ledger, with tax from the provider and a contract's minimum commitment. See the billing-provider note above. | `test_free_to_card_to_contract_keeps_usage_history_whole`, `test_card_declines_and_fraud_screening_…`, `test_tax_is_computed_by_the_billing_system` |
| FIN-05 Estimates before commitment | P0 · preview | ✅ | Estimates are labelled and shown on dry run and on the operation. The reconciled actual for the same operation is shown beside them. | `test_estimate_before_and_reconciled_actual_after` |
| FIN-06 Budgets | P1 · free tier | ✅ | Tenant and project budgets alert at thresholds and can block. | `test_blocking_budget_stops_new_chargeable_work` |

## Backup and restore

| ID | Pri · milestone | Status | Where / how | Tests |
|---|---|---|---|---|
| DAT-01 Automatic backups | P0 · preview | ✅ | Every database branch, interval and retention by plan. Encrypted at rest (`pg_dump` plus Fernet), tenant-scoped and metered. | `test_automatic_backup_without_setup_and_retention`, `test_backups_cannot_be_listed_…` |
| DAT-02 Point-in-time restore | P1 · free tier | ✅ | Paid plans restore a branch to any moment in their window (7 days pay-as-you-go, 30 committed; recovery point 0), published in `/v1/meta` and per branch at `…/recovery-window`. Branches share one Postgres cluster, so instead of WAL each branch database keeps a change journal written by triggers in the customer's own transaction; a restore takes the newest backup before the target time and replays what it did not see, transaction by transaction, into a new branch (`adapters/mercury.py`). Replay runs as a temporary role that is only a member of the branch owner. **Limits:** a customer can drop the journal triggers on their own tables; a single query string that mixes schema changes with row changes can replay those rows twice; generated columns are not replayed. | `test_marker_row_absent_before_and_present_after` (simulation and real Postgres), `test_restore_uses_a_later_backup_as_its_base`, `test_tenant_roles_cannot_read_or_change_the_journal` |
| DAT-03 Restore as an operation | P0 · preview | ✅ | Restores into a new branch by default; overwriting requires confirmation and is audited. | `test_restore_into_new_branch_and_overwrite_needs_confirmation`, `test_backup_restore_marker_row` |
| DAT-04 Backup coverage by service | P0 · Phase 1 | ✅ | Coverage is declared by each adapter and shown in one view, including services that are not backed up. | `test_backup_coverage_by_service` |
| DAT-05 Backup lifecycle and deletion | P0 · Phase 1 | ✅ | After deletion, backups expire after the retention period unless under legal hold. | `test_deleted_project_backups_expire_…` |
| DAT-06 Durability of committed data | P0 · preview | ⬜ | Engine and storage property; single-host Postgres here. | |

## Project observability

| ID | Pri · milestone | Status | Where / how | Tests |
|---|---|---|---|---|
| OBS-01 Project health and status | P0 · preview | ✅ | Per service: state, since, engine health, affected resources, platform incidents, recent operations and freshness. | `test_project_health_shows_degraded_service_incident_and_freshness` |
| OBS-02 Project logs | P0 · preview | ✅ | Every management request and workflow event is logged per project, by request ID, with secrets redacted and retention by plan. **Engine-side logs:** services' data planes send their logs to `POST /v1/dataplane/logs`, filed under the resource's project, kept in its region and redacted on arrival. Database logs ship from Postgres's csvlog (`python -m control_plane ship-logs`), mapped to branches by database name. Connection refusals on the data path are logged too. There is no Functions service in this repository. | `test_failing_request_found_in_logs_by_request_id_with_secrets_redacted`, `test_database_data_api_and_auth_logs_are_searchable_per_project`, `test_postgres_csvlog_lines_ship_to_their_branch`, `test_failed_database_connections_are_in_the_projects_logs` |
| OBS-03 Project metrics | P0 · preview | ✅ | CU, connections, storage, usage, and request and error counts, shown beside limits. **Rate and latency series** per project and minute (`series.py`, `GET …/metrics/series`): count, rate, errors, mean, p50/p95/p99 and max, from a log-spaced latency histogram. The published tolerance is 12.5% + 0.5 ms. Sources are management requests, data-path connections and each service's own measurements (`POST /v1/dataplane/metrics`). | `test_metrics_alongside_limits`, `test_request_rate_latency_and_errors_match_the_services_own_measurements` (5,000-sample load), `test_management_requests_are_measured_per_project_per_minute` |
| OBS-04 Alerts and notifications | P1 · free tier | ✅ | Alerts are durable records (severity, resource, reason, action required, history) that can be acknowledged, assigned and resolved. Each is delivered to the tenant's email and signed-webhook channels as a retried, recorded notification, within the published target (`GET /v1/alerting`, 60 s). Developers set threshold rules on project metrics; platform alerts (caps, budgets, incidents, failed deployments, recoveries) are sent automatically (`notify.py`). Webhooks must be public https addresses. **Gap:** email addresses are not verified before use. | `test_threshold_alert_and_cap_alert_reach_webhook_and_email_in_time`, `test_failed_deployment_alert_lifecycle_and_full_read_back`, `test_failed_deliveries_are_retried_…` |
| OBS-05 Export to customer tools | P1 · free tier | ✅ | OTLP/HTTP (JSON) export of a project's logs, metrics and traces (one span per operation) to the customer's collector, with headers held as a secret (`telemetry.py`). The metrics are computed by the same function as the console's `/metrics`. A watermark per signal advances only when the collector accepts, so an outage delays export without losing data. Exports what the console shows, so OBS-02's gap (no engine-side logs) applies here too. | `test_telemetry_exports_to_an_otlp_collector_and_matches_the_console`, `test_collector_outage_delays_export_and_loses_nothing` |

## Security and compliance

| ID | Pri · milestone | Status | Where / how | Tests |
|---|---|---|---|---|
| CMP-01 Encryption | P0 · preview | 🟡 | **At rest:** secrets, signing keys, backups and compliance reports are encrypted with the platform key. **In transit:** the API serves TLS (`CP_TLS_CERT`/`CP_TLS_KEY`). With `CP_REQUIRE_DB_TLS`, every Postgres connection requires TLS and refuses a server without it: metadata, replica, directory, Mercury admin, endpoints, replay, `pg_dump` and `pg_restore`. Customers' connection strings then carry `sslmode=require`. **Gap:** at-rest encryption of the metadata store, logs and DuckDB files belongs to the storage they live on (volume encryption). | `test_automatic_backup_without_setup_and_retention`, `test_the_api_serves_tls`, `test_postgres_connections_can_be_required_to_use_tls`, `test_mercury_uses_tls_end_to_end_when_required` |
| CMP-02 Customer-managed keys | P1 · Expansion | ⬜ | | |
| CMP-03 Data residency | P0 · Phase 1 | ✅ | `GET /v1/projects/{id}/residency` lists where data, backups, logs, usage and control-plane replicas are kept, compared with the approved locations (home region plus recovery region). | `test_residency_evidence_matches_approved_locations` |
| CMP-04 Compliance program | P0 · Phase 1 | 🟡 | Controls are mapped to SOC 2 TSC and ISO/IEC 27001:2022 Annex A (`compliance.py`). Each control names its implementation and produces evidence on request from audit and operation records (`/v1/platform/compliance/evidence`). **Gap:** the SOC 2 Type II observation period and the audit itself are calendar time and an auditor's work. | `test_control_mapping_complete_and_evidence_on_request` |
| CMP-05 Regulated workloads | P1 · Expansion | ✅ | A regulated project is limited to approved regions and isolation choices. | `test_regulated_project_restricted_to_approved_regions_and_isolation` |
| CMP-06 Customer access to evidence | P1 · free tier | ✅ | GRC publishes reports (e.g. SOC 2 Type II), stored encrypted with a checksum; tenant administrators list the current ones and download them, plus a generated control-mapping report (`/v1/tenants/{id}/compliance/reports`). Downloads are audited. The filtered audit export (NDJSON) covers the tenant's own data only. | `test_administrator_downloads_latest_report_and_own_audit_export`, `test_filtered_audit_export_for_own_tenant` |

## Experience requirements

| ID | Status | Where / how | Tests |
|---|---|---|---|
| CX-01 Same operation, same answer | ✅ | Identical operation fields through the API, CLI and MCP, before and after a restart (no console). | `test_operation_fields_identical_…`, `test_cli_…`, `test_same_create_through_mcp_…` |
| CX-02 Explained decisions | ✅ | Every refusal carries `code`, `scope`, `reason`, `next_step` and its details (limit, retry_after, policy). | throughout |
| CX-03 Visible safe retry | ✅ | `replayed: true`, an `Idempotent-Replayed` header and "no new work started". | `test_interrupted_provisioning_…`, `test_cli_…` |
| CX-04 Honest status | ✅ | `observed_at` and `observed_age_s` on status. Ready only after a readiness check; for real Postgres, a connection with `SELECT 1`. | `test_query_ready_and_branch_copy` |
| CX-05 Cost before commitment | ✅ | `dry_run` returns the estimate and admission outcome through the API, CLI (`--dry-run`) and MCP (`dry_run`). | `test_estimate_…`, `test_mcp_shows_estimate_…` |
| CX-06 Reopen anywhere | ✅ | `GET /v1/operations/{id}` and `cpctl ops wait` work after a disconnect or restart. | `test_operation_fields_identical_…` |
| CX-07 Tenant-only visibility | ✅ | 404 with the same message; a globally unique name gets "that name is unavailable". | `test_identically_named_…`, `test_tenant_name_held_elsewhere_…` |
| CX-08 Suspension is visible | ✅ | `suspension: {reason, since, resumes_on_next_connection, next_step}`. | `test_project_lifecycle_…`, `test_scale_to_zero_…` |
| CX-09 Caps are predictable | ✅ | Cap usage and headroom in `/limits`; alerts at 80% and 100%. | `test_cap_usage_visible_…`, `test_reaching_free_cap_…` |
| CX-10 No surprises at offboarding | ✅ | The offboarding report's notice says what still works, what is final and what is retained. | `test_offboarding_report_and_notice` |
