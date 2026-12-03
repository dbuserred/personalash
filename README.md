# personalash: regional multi-tenant control plane

A reference implementation of the **Multi-tenant control plane PRD (V8)**: one regional control
plane that engines, applications and agents join through one adapter contract. It provisions
resources, manages them through their lifecycle, meters them and keeps tenants apart.

[`docs/requirements-traceability.md`](docs/requirements-traceability.md) maps all 79 PRD
requirements to code and tests, marking each one built, partial or not built.

> **The headline: query-ready Postgres in under a minute.** On a local run, sign-up to a Ready tenant
> took about 0.5 s, and project creation to the first authorized SQL result took about 0.6 s, with
> Mercury on real Postgres. These are single-host numbers, not evidence for the PRD's p95 targets.

## Try it on a laptop

With Docker Desktop or OrbStack, one command starts the whole control plane on a Mac: real Postgres,
a Vault and a mail catcher. It then runs a guided tour from sign-up to point-in-time restore,
customer-managed key cutoff and a control-plane outage.

```bash
demo/demo.sh          # http://localhost:8080/console while it runs
```

See [`demo/README.md`](demo/README.md) for the presenter's guide, and [`docs/demo-script.md`](docs/demo-script.md) for a step-by-step demo on AWS staging. CI runs the same demo on every
pull request.

## The model

```
tenant ─┬─ workspace (private until shared; notebooks, SQL files, datasets live here without a project)
        │    └─ project (home region, isolation, plan, publishable key, limits, usage roll-up)
        │         └─ service (mercury | auth | data_api | storage | analytics), enabled one at a time
        │              └─ entity (database | session | bucket)
        │                   └─ branch ── endpoint (compute: min/max CU, suspend_when_idle)
        └─ principals: users, service identities, agents (+ delegations); operators via time-limited grants
```

- **Requests:** every mutation is accepted as an **operation**: a stable ID, the requester and any
  delegation, the client, steps, progress, and a classified failure with a next step.
  - It is retried safely with an `Idempotency-Key`, scoped to the tenant and project and kept 24 h.
  - It runs as a durable workflow that resumes after a controller restart.
- **State:** resources report one **published state set** (`creating … failed`) with enforced
  transitions, and show requested and observed configuration side by side.
- **Engines** join through the **adapter contract**. A manifest declares kinds, actions, isolation
  tiers, targets, limits per plan, meters, workflow triggers, recovery and backup coverage, and a
  state map. Adapters implement `validate / plan / apply / observe / health / usage`.

| Adapter | Engine | Backend |
|---|---|---|
| `mercury` | Postgres: database > branch > endpoint | **Real Postgres** when `CP_MERCURY_ADMIN_URL` is set: branches are databases (copied with `TEMPLATE`), endpoints are login roles (read-write acts as the owner role, read-only gets `pg_read_all_data`), suspend is `NOLOGIN`, backups use `pg_dump`. Otherwise an in-memory simulation with the same behaviour. |
| `analytics` | Short-Lived Analytics on DuckDB: sessions with expiry and run budget | **Real DuckDB files** per session |
| `auth`, `data_api`, `storage` | Developer services | Real adapter contract, simulated data plane |
| `workspace` | Workspace resources | Stored by the control plane |

## Phase 1: production

Phase 1 is about surviving failures. Every item below is exercised by tests and by recorded
drills, using in-process failure injection.

- **Regional recovery (HA-05, REC-01):**
  - **Tiers:** every store has a recovery tier (`control_plane/tiers.py`).
  - **Tier 0 (ownership, access, placement, billing):** replicated **synchronously** to the
    recovery region. A write is confirmed only once it is durable there, and it is refused if it
    can't be.
  - **Fencing:** the writer lease's epoch lives in the recovery store. Once a standby is promoted
    (`POST /v1/platform/failover:promote`), the old writer can't confirm another write.
  - **Tier 1 and Tier 2:** Tier 1 ships every controller pass. Tier 2 ships every 5 minutes or is
    rebuilt from its source.
  - **Global directory:** owns tenant placement and name uniqueness, and stays off the request
    path for existing tenants.
- **Rebuild from code (REC-02):** `python -m control_plane rebuild <from> <to>`. It reports the
  release digest (also on `/healthz`), the recovery time and a confirmed-write comparison.
- **Data-plane independence (HA-03, HA-04):** the gateway (`control_plane/gateway.py`) gets endpoint
  state, revocations and pre-issued allowances pushed to it.
  - With the control plane down, it keeps serving connections.
  - It cuts revoked sessions within 60 s.
  - It resumes suspended projects from their allowance: never past a free cap, and a paid plan
    overruns by at most a published bound. Usage is reconciled once afterwards.
- **Capacity:**
  - **Priority classes (SUB-04):** background, then development, standard, production. Lower
    classes give way first under pressure.
  - **Compute designs (SUB-08):** a workload class can move between designs with no
    customer-visible change.
  - **Workload classes (LIM-03):** reserved shares per class, admitted in the data plane.
  - **Isolation (SUB-02):** enforced by tenant policy.
  - **Zone loss (HA-11):** workloads restart in other zones with the same endpoint.
- **Blast radius and safe change (HA-07, HA-08):**
  - Tenants live in cells, and a controller serves only its own cells.
  - Configuration and engine versions roll out cell by cell. Promotion stops and rolls back on a
    failed health check or failed validation.
  - An engine upgrade keeps the endpoint and recreates nothing.
- **Degraded modes (HA-06):** each dependency's behaviour is published at
  `/v1/platform/degraded-modes`.
  - Reads stay up, and changes that need authorization fail closed.
  - Usage waits in an outbox and is recorded once.
- **Availability (HA-01, HA-10):**
  - **Measurement:** every request counts per function class (critical or standard) against its
    latency target.
  - **Reports:** monthly availability and error budget per region (`/v1/platform/availability`).
  - **Lower target:** a region without a recovery pair states its lower target.
  - **Customers:** they see their plan's commitment and their region's measured availability.
- **Recovery drills (HA-09):** `python -m control_plane drill region_loss|zone_loss|dependency_loss|data_plane_independence`.
  Each runs in a sandbox built from this release and is recorded against its targets.
  `/v1/platform/recovery-tests` shows the quarterly record.
- **Offboarding (TEN-05):** a dependency listing comes first. The audit and usage export outlives
  every credential. **Deletion tombstones** in the global layer mean a regional restore can't
  revive a deleted tenant.
- **Residency (CMP-03):** evidence per project.
- **Compliance (CMP-04):** a SOC 2 and ISO 27001 control mapping, with evidence produced on request.

## Public free tier

Everything a self-serve developer needs once there are paying customers and teams:

- **Templates (PRJ-05):** create a project from a versioned template (`"template": "web-app"`).
  The platform publishes some; a tenant can publish its own. Creating from one runs exactly the
  steps of enabling each service and creating each entity by hand.
- **Environments (PRJ-06):** `production` is the main branch. Add `development`, `staging` or
  previews, each with its own branch, endpoints, secrets, limits and usage. A service identity
  bound to `development` cannot see, change or connect to production.
- **Transfer between tenants (PRJ-07):** one tenant's administrator offers a project and the
  other's accepts. Usage is cut at a recorded instant, so billing moves with no gap or duplicate.
  The old tenant's grants, identities, publishable key, endpoint passwords and Strata API keys
  stop working, and the endpoint address stays the same. Every table that carries a project is
  classified (`TRANSFER_RULES` in `control_plane/transfers.py`, enforced by a test):
  - **moves:** the project's data, resources, secrets, backups (re-encrypted under the new owner's
    key or the platform's when the old owner's customer-managed key held them), environments,
    alert rules, metrics, and its definitions (dashboards, notebooks, functions' code, pipelines,
    paused, dbt set-up, terminal scripts, end-user sign-in configuration);
  - **revoked:** the old owner's configuration and credentials: operations still in flight, links
    into its own accounts (AWS, GitHub, Vercel, Teradata, Enterprise MCP, Fivetran, dbt Cloud), its
    OpenTelemetry export, the Postgres endpoint's logins, its agent tokens and service identities,
    and its people's assistant conversations, memories and terminal history (deleted);
  - **stays with the old owner:** its history (operations, logs, audit, usage and ledger, alerts,
    which are resolved, budgets, channels): every reader filters by the project's current tenant.
- **Billing (FIN-04):** free, then a card, then a contract, through a `BillingProvider` interface
  (cards, fraud screening, tax, invoices). Usage is rated at the plan in effect when it occurred,
  so replaying the ledger after upgrades gives the same result.
- **Point-in-time restore (DAT-02):** paid plans restore a branch to any moment in their window,
  into a new branch. Each branch database journals its changes; a restore replays them onto the
  newest earlier backup. It works on real Postgres, including schema changes.
- **Alert delivery (OBS-04):**
  - Every alert goes to the tenant's email and signed-webhook channels, with retries and a
    record of each attempt.
  - Developers set threshold rules on project metrics.
  - Incidents alert every affected project.
- **OpenTelemetry export (OBS-05):** a project's logs, metrics and traces go over OTLP/HTTP to
  the customer's collector. The metrics match the console's, and a collector outage loses nothing.
- **Compliance reports (CMP-06):** tenant administrators download the current SOC 2 and other
  reports, a control mapping and their own audit export.

## Clients and sign-in

- **Every client uses one API (API-01):**
  - Clients: the web console at `/console`, `cpctl`, the Python SDK (`control_plane.sdk.Client`),
    the Terraform provider in `terraform-provider-cp/`, and the MCP server.
  - A client can pin an API revision with `CP-API-Version`, and responses keep that revision's shape.
  - Requests from `CP_PRIVATE_NETWORKS` come through the private endpoint, under the same rules.
    A tenant can require that endpoint.
- **Sign-in (TEN-02):**
  - SSO through the tenant's own OIDC provider (code flow with PKCE; the ID token is verified
    here). A tenant can require SSO for its members.
  - Developers can sign up and sign in with GitHub.
- **Fair use across replicas (LIM-01):** rate-limit buckets live in the regional store, so
  replicas share them.
- **Unverified accounts (FIN-03):** email sign-ups have restricted egress until they verify.
- **Engine logs and performance (OBS-02, OBS-03):**
  - Database, Data API and auth logs reach each project's logs. Postgres csvlog is shipped with
    `python -m control_plane ship-logs`.
  - Per-minute request rate, errors and p50/p95/p99 latency, within a published tolerance.
- **TLS (CMP-01):** the API serves TLS, and every Postgres connection can be required to use TLS.
- **Customer-managed keys (CMP-02):** a committed-plan tenant connects a key in its own Vault
  (`PUT /v1/tenants/{id}/keys`).
  - Its backups and parked sessions are encrypted under that key.
  - If the key service refuses the key, access is cut within 10 minutes and the live databases
    are sealed. Restoring the key brings everything back.

```bash
# Terraform: build the provider and point Terraform at it
(cd terraform-provider-cp && go build -o ~/.terraform.d/dev/terraform-provider-cp .)
cat > ~/.terraformrc <<'RC'
provider_installation {
  dev_overrides { "registry.terraform.io/personalash/cp" = "/home/you/.terraform.d/dev" }
  direct {}
}
RC
export CP_URL=http://localhost:8080 CP_TOKEN=cpk_...
```

```hcl
data "cp_workspace" "default" {}
resource "cp_project" "app" {
  workspace_id = data.cp_workspace.default.id
  name         = "app"
  template     = "web-app"
}
resource "cp_environment" "dev" {
  project_id       = cp_project.app.id
  name             = "development"
  from_environment = "production"
}
```

Existing objects import by project and ID: `terraform import cp_project.app <project-id>`,
`terraform import cp_service.auth <project-id>/<service resource id>` and
`terraform import cp_environment.dev <project-id>/<environment id or name>`.

## What else is in it

- **Identity:**
  - Self-serve sign-up (free tenant, no card, private default workspace) and contracted onboarding.
  - Tenant, workspace and project roles. Grants flow down and add up.
  - Service identities, and operator access that is time-limited and audited.
  - Agents with **RFC 8693 token exchange**: a delegated token names the person (`sub`) and the
    agent (`act`). It is allowed only where both may act, can need approval, and its delegation is
    revocable independently.
- **Management MCP server** at `/mcp`:
  - It accepts only tokens issued for it (audience `cp-mcp`).
  - It calls the API with its own credential naming both identities.
  - It lists only the tools the caller may use, each with hints and metadata.
- **Metering and spend:**
  - An append-only usage ledger with price versions, skew flags, late-usage adjustments and replay.
  - Regional allowances issued in advance, so admission never waits on another region.
  - Free-plan hard caps that suspend at the cap with export kept open, and explicit opt-in to paid use.
  - Estimates beside reconciled actuals, and budgets that alert or block.
- **Elasticity:**
  - Scale to zero after the idle window; the next connection resumes after admission.
  - Capacity in compute units with a recovery reserve that new requests can't use.
  - Autoscaling between min_cu and max_cu, with no customer thresholds.
- **Limits:** management API token buckets per tenant and region (250/25 reads, 200/10 changes),
  quotas at every scope with headroom, adapter-declared service limits, and fair scheduling by limit.
- **Data:**
  - Automatic encrypted backups by plan, with retention and legal hold.
  - Restore as an operation, into a new branch by default; overwriting needs confirmation.
  - A backup-coverage view per service.
- **Observability:**
  - Project health with incidents and freshness.
  - Project logs searchable by request ID, with secrets redacted.
  - Metrics beside limits.
  - Durable alerts that can be acknowledged, assigned and resolved.
- **Workflows** started by resource events, schedules and failure events. For example, a lost host
  re-places its endpoints from the recovery reserve with the same endpoint identity.
- **Experience:** every refusal carries `scope`, `reason` and `next_step`. Retries say "no new work
  started". `dry_run` shows the estimate and admission outcome first. Other tenants' resources 404
  with the same message as missing ones.

## Run it

```bash
pip install -e '.[dev,postgres]'
export CP_ADMIN_TOKEN=change-me CP_MASTER_KEY=$(python -c "from cryptography.fernet import Fernet;print(Fernet.generate_key().decode())")
export CP_MERCURY_ADMIN_URL=postgresql://postgres@localhost:5432/postgres   # optional: real Postgres
export CP_MERCURY_PUBLIC_ADDRESS=db.example.com:5432   # optional: the address customers connect to, if not the admin one
python -m control_plane                       # API on :8080, docs at /docs, metadata at /v1/meta
```

The CLI calls the same API:

```bash
cpctl --url http://localhost:8080 signup --email me@example.com --name Me
cpctl projects create --name weekend-app      # Postgres first
cpctl ops wait <operation-id>                 # exit 0 succeeded, 1 failed or cancelled, 3 timed out
cpctl services enable <project-id> auth
cpctl --dry-run projects resume <project-id>  # estimate and admission outcome, nothing started
cpctl --dry-run projects delete <project-id>  # what it would remove; --dry-run never changes anything
```

Agents use the MCP server like this:

```bash
# person token + agent token -> a token issued for the MCP server
curl -X POST localhost:8080/v1/oauth/token -H 'content-type: application/json' \
  -d '{"subject_token":"<person cpk_…>","actor_token":"<agent cpk_…>","audience":"cp-mcp"}'
# then JSON-RPC to POST /mcp: initialize, tools/list, tools/call
```

### Deploy and load test

- [`deploy/`](deploy/README.md): the image (`Dockerfile`) and a Helm chart.
  - The API and controller run as separate Deployments.
  - They are spread across zones, with disruption budgets, zero-downtime rollouts and migrations as
    a hook.
  - Primary and standby region profiles are included.
  - CI proves HA-02 on a three-zone kind cluster: a rolling upgrade and a zone loss under load,
    with no failed requests and no lost operations.
- [`docs/strata.md`](docs/strata.md): **Strata**, a developer product built on the control plane.
  - It has a website and dashboard at `/`: sign up with an emailed link, create organizations
    (tenants) and projects.
  - Each project's real Postgres gets a table editor, a SQL editor, a REST API generated from its
    tables, end-user auth and file storage, with row-level security deciding access.
- [`deploy/aws/`](deploy/aws/README.md): a staging region pair on AWS, defined in Terraform.
  - Each region has EKS across three AZs, a CloudNativePG engine with a synchronous standby, RDS
    Multi-AZ stores, EFS, and a per-region KMS key.
  - The standby region follows the primary through the recovery store and the engine's WAL archive.
  - A GitHub Actions workflow deploys and verifies with the guided tour; a canary and a daily
    report run the availability burn-in, and a tenant isolation canary pages if one tenant ever
    reaches another's data.
  - CI validates the Terraform and rehearses the whole Kubernetes layer on kind.
  - It runs on AWS (us-east-1 and us-east-2). On 2026-11-25 a planned round trip moved the writer
    each way in 4 minutes with no data lost. Afterwards the guided tour passed every check, and
    both regions' monitoring checks passed with nothing firing. The results are in
    [Staging results](deploy/aws/README.md#staging-results).
- [`deploy/monitoring/`](deploy/monitoring/README.md): operator metrics (`/metrics`, from the
  regional store), alert rules unit-tested with promtool, and Prometheus and Alertmanager per
  region. CI stops a controller in the kind rehearsal and checks its alert reaches Alertmanager.
  Every alert links a runbook in [`docs/runbooks/`](docs/runbooks/README.md).
- [`docs/security-review.md`](docs/security-review.md): an adversarial review of the whole
  codebase. It has 40 findings: 35 fixed, each with a regression test that failed before its fix,
  and 5 accepted or documented.
- [`docs/security-scanning.md`](docs/security-scanning.md): the security scanners CI runs on every
  pull request (Semgrep, gitleaks, Trivy, OSV-Scanner, pip-audit, kube-linter, plus an SBOM), how
  to read their results, and how to suppress a finding with a reason.
- [`loadtest/`](loadtest/README.md): `python -m loadtest` seeds 100,000 projects, times the
  controller, drives API traffic and checks budgets.
  - At that scale a steady controller pass is 2.5 s.
  - Read and change p99 are 228 ms and 291 ms.
  - CI runs it at 20,000 projects.

```bash
python -m control_plane serve        # the API (CP_WORKERS processes; CP_CONTROLLER_INTERVAL=0 to serve only)
python -m control_plane controller   # the controller alone
```

### Configuration

| Variable | Default | |
|---|---|---|
| `CP_DATABASE_URL` | `sqlite:///./control_plane.db` | Control-plane metadata (SQLite or Postgres) |
| `CP_ADMIN_TOKEN` | (required to serve) | Platform bootstrap credential |
| `CP_MASTER_KEY` | ephemeral | Fernet key for encryption at rest. Set it, or encrypted data won't survive a restart. |
| `CP_MERCURY_ADMIN_URL` | (simulation) | Postgres superuser URL for Mercury |
| `CP_REGION` / `CP_REGIONS` | `us-east-1` / `us-east-1,us-west-2` | This control plane's region and the known regions |
| `CP_DATA_DIR` | `./data` | DuckDB sessions and backup artifacts |
| `CP_CONTROLLER_INTERVAL` | `1.0` | Seconds between controller passes (`0` = off) |
| `CP_CAPACITY_UNITS` | `1000` | Shared capacity per region, in compute units |
| `CP_AUTO_MIGRATE` | on | Run migrations at startup |
| `CP_REPLICA_URL` / `CP_RECOVERY_REGION` | (none) | The recovery region's store for this region (Tier 0 synchronous) |
| `CP_STANDBY` / `CP_WRITER_REGION` | off / this region | Run as the standby for a region; who writes it |
| `CP_DIRECTORY_URL` | (none) | Global directory: placement, name uniqueness, deletion tombstones |
| `CP_CELLS` | `cell-1` | Cells in this region |
| `CP_SMTP_HOST` / `CP_SMTP_PORT` / `CP_SMTP_FROM` | (none) / `25` | SMTP relay for alert email and Strata's emails |
| `CP_SMTP_TLS` | `auto` | STARTTLS: `required`, `auto` (when offered) or `off` |
| `CP_MAIL_MODE` | (none) | What the relay does with mail, for the console's banner: `capture` (caught for testing, never delivered; with `CP_STRATA_SHOW_LINKS` links are also shown), `relay` or `direct` (delivered). AWS staging: `deploy/aws/deploy.sh mail` |
| `CP_STRATA_PROJECT_EMAILS_PER_DAY` | `1000` | End-user auth emails (confirmation links, magic links and codes) a Strata project may send a day; `0`: no cap |
| `CP_STRATA_INACTIVE_WARN_DAYS` / `CP_STRATA_INACTIVE_PAUSE_DAYS` | `7` / `10` | Strata: a Free organization's project with no activity for this long gets a warning email, then is paused (`project.pause`, after a backup kept for download). Pro is never paused. docs/strata.md, "Inactive Free projects" |
| `CP_STRATA_PAUSED_RESTORE_DAYS` / `CP_STRATA_PAUSED_REMINDER_DAYS` | `365` / `30` | How long a paused project can be restored (then its databases are dropped and only the backup stays), and when the reminder email goes before that |
| `CP_STRATA_ACTIVITY_WRITE_EVERY_S` / `CP_STRATA_INACTIVITY_SCAN_EVERY_S` | `300` / `600` | A project's activity clock is written at most this often per API process; the controller's warn/pause/remind/expire scan runs at most this often (idempotent across replicas) |
| `CP_DATAPLANE_TOKEN` | (none) | The only token data-plane endpoints accept; unset, the operator token is (development) |
| `CP_ANON_BURST` / `CP_ANON_REFILL` | `30` / `1.0` | Per-address limit on anonymous endpoints (sign-up, token exchange, sign-in) |
| `CP_VALKEY_URL` / `CP_VALKEY_TOKEN` | (none) | Valkey (or Redis) for rate limits, concurrency caps and caches shared by every API replica of the region (`control_plane/shared.py`; `pip install '.[valkey]'`). `rediss://` for TLS; the AUTH token separately, from a secret. Unset, or unreachable: each process keeps its own |
| `CP_ALLOW_PRIVATE_WEBHOOKS` | off | Let webhooks, OTLP collectors, OIDC issuers and sign-in redirects use http and private addresses (development only) |
| `CP_TELEMETRY_LOG_SETTLE_S` | `30` | OTLP log export: how long, in seconds, it keeps looking for log entries that committed after a newer one was exported (an entry whose transaction stays open longer can be missed) |
| `CP_GITHUB_CLIENT_ID` / `CP_GITHUB_CLIENT_SECRET` | (none) | GitHub OAuth app for Git sign-in (`CP_GITHUB_OAUTH_URL` / `CP_GITHUB_API_URL` for GitHub Enterprise) |
| `CP_GITHUB_APP_ID` / `CP_GITHUB_APP_SLUG` / `CP_GITHUB_APP_PRIVATE_KEY` / `CP_GITHUB_WEBHOOK_SECRET` | (none) | Strata's GitHub integration: the GitHub App projects connect repositories through (the key and webhook secret are secrets); `CP_GITHUB_ALLOW_PRIVATE=1` for a GitHub Enterprise Server on a private network. See docs/strata.md |
| `CP_TLS_CERT` / `CP_TLS_KEY` | (none) | Serve the API over TLS |
| `CP_REQUIRE_DB_TLS` | off | Require TLS on every Postgres connection |
| `CP_PRIVATE_NETWORKS` | (none) | CIDRs whose requests arrive through the private endpoint |
| `CP_HOST` / `CP_PORT` | `0.0.0.0` / `8080` | Where the API listens |
| `CP_WORKERS` | `1` | API processes |
| `CP_SWEEP_EVERY_S` / `CP_METER_EVERY_S` | `30` / `60` | How often periodic sweeps and metering run (scale) |
| `CP_BACKUP_SWEEP_EVERY_S` | `300` | How often the backup, point-in-time-restore and retention sweeps read every branch (they are due hours apart) |
| `CP_BACKUP_MAX_PER_SWEEP` | `2000` | At most this many automatic backups start per sweep, the longest-waiting first. A database idle since its last backup gets none: it can't have changed |
| `CP_GATEWAY_FULL_SYNC_EVERY_S` | `600` | The gateway sync reads only endpoints changed lately; this often it reads them all |
| `CP_EXPRESS_INTERVAL_S` | `0.2` | How often the controller's express lane looks for database wakes, apart from its pass (`0` = off) |
| `CP_DB_POOL_SIZE` / `CP_DB_MAX_OVERFLOW` | `20` / `30` | Postgres connection pool per process |
| `CP_FLUSH_INTERVAL_S` | `10` | How often an API-only process writes its SLI counters |

Plans (`free`, `payg`, `committed`) live in `control_plane/plans.py`. Their caps, prices and
windows are placeholders for FinOps' decisions (FIN-03).

## Tests

```bash
pytest                                                    # simulated Mercury, SQLite metadata
CP_TEST_MERCURY_URL=postgresql://postgres@localhost/postgres pytest          # + real Postgres engine tests
CP_TEST_DATABASE_URL=postgresql+psycopg://postgres@localhost/cp_meta pytest  # metadata in Postgres
CP_TEST_POSTGRES_URL=postgresql+psycopg://postgres@localhost/cp_test pytest tests/test_migrations.py
CP_TEST_REGION_PG=postgresql+psycopg://postgres@localhost pytest tests/test_regional_recovery.py  # region pairs on Postgres
CP_TEST_VALKEY_URL=redis://localhost:6379/0 pytest tests/test_shared_limits.py   # shared limits on a real Valkey
pytest tests/test_clients.py      # console (needs node + playwright) and Terraform (needs go + terraform)
(cd terraform-provider-cp && go test ./...)
```

Each test's docstring names the PRD requirements it proves. CI runs all of the above against
Postgres 16 on Python 3.11 to 3.13. A separate `clients` job installs Go, Terraform and Chromium,
and runs the provider and console end to end.

## Migrations

Alembic, shipped in the package (`python -m control_plane migrate | downgrade <rev>`). Revision
`0002` replaces the pre-PRD schema from `0001` (tenants with API keys and flat resources): its
tables are dropped, so **data in a pre-PRD deployment is not carried over.** `0003` adds Phase 1,
`0004` the public free tier, `0005` sign-in, shared limits, verification and metric series, and
`0006` customer-managed keys; all four keep existing data.
`tests/test_migrations.py` fails on any drift between models and migrations.
`0035` adds Strata's activity clocks (`strata_project_activity`, inactive Free projects are
paused). After it, the controller's first scans give every Free Strata project a clock from its
creation or its database's last connection: a project already idle for a week or more is warned at
once and paused no sooner than 3 days later (the warning's promise), never on the spot. To roll it
out more gently, raise `CP_STRATA_INACTIVE_WARN_DAYS` and `CP_STRATA_INACTIVE_PAUSE_DAYS` first.
Pauses, restores and expiries are operations (`project.pause`, `project.restore`,
`project.drop_paused_data`): a failed pause shows in Operations, returns the project to "warned",
and is tried again a day later.

## Not built

These need infrastructure, calendar time or a later milestone. The matrix has the full list:

- **Partial, beyond software:**
  - HA-01 needs a production deployment and a 30-day burn-in.
  - HA-02 needs operating in a real multi-zone cluster with a zone-redundant database. The chart
    and the CI zone-loss test are in `deploy/`.
  - CMP-04 needs the SOC 2 Type II observation period and audit.
  - SUB-05 needs compute, network and host isolation from the substrate.
  - CMP-01 needs at-rest encryption of the metadata store, logs and DuckDB files from the storage
    they live on. Encryption in transit and the platform's own at-rest encryption are built.
- **Stand-ins:** the billing provider is a local implementation of the `BillingProvider` interface
  (binding a real billing system means implementing it), and alert email addresses are not
  verified before use.
- **Not built:** DAT-06 (a storage-engine durability property).
