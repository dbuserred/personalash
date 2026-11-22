# personalash: regional multi-tenant control plane

A reference implementation of the **Multi-tenant control plane PRD (V8)**: one regional control
plane that engines, applications and agents join through one adapter contract. It provisions
resources, manages them through their lifecycle, meters them and keeps tenants apart.

[`docs/requirements-traceability.md`](docs/requirements-traceability.md) maps all 79 PRD
requirements to code and tests, marking each one built, partial or not built.

> **The headline: query-ready Postgres in under a minute.** On a local run, sign-up to a Ready tenant
> took about 0.5 s, and project creation to the first authorized SQL result took about 0.6 s, with
> Mercury on real Postgres. These are single-host numbers, not evidence for the PRD's p95 targets.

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
python -m control_plane                       # API on :8080, docs at /docs, metadata at /v1/meta
```

The CLI calls the same API:

```bash
cpctl --url http://localhost:8080 signup --email me@example.com --name Me
cpctl projects create --name weekend-app      # Postgres first
cpctl ops wait <operation-id>
cpctl services enable <project-id> auth
cpctl --dry-run projects resume <project-id>  # estimate and admission outcome, nothing started
```

Agents use the MCP server like this:

```bash
# person token + agent token -> a token issued for the MCP server
curl -X POST localhost:8080/v1/oauth/token -H 'content-type: application/json' \
  -d '{"subject_token":"<person cpk_…>","actor_token":"<agent cpk_…>","audience":"cp-mcp"}'
# then JSON-RPC to POST /mcp: initialize, tools/list, tools/call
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

Plans (`free`, `payg`, `committed`) live in `control_plane/plans.py`. Their caps, prices and
windows are placeholders for FinOps' decisions (FIN-03).

## Tests

```bash
pytest                                                    # simulated Mercury, SQLite metadata
CP_TEST_MERCURY_URL=postgresql://postgres@localhost/postgres pytest          # + real Postgres engine tests
CP_TEST_DATABASE_URL=postgresql+psycopg://postgres@localhost/cp_meta pytest  # metadata in Postgres
CP_TEST_POSTGRES_URL=postgresql+psycopg://postgres@localhost/cp_test pytest tests/test_migrations.py
```

Each test's docstring names the PRD requirements it proves. CI runs all of the above against
Postgres 16 on Python 3.11 to 3.13.

## Migrations

Alembic, shipped in the package (`python -m control_plane migrate | downgrade <rev>`). Revision
`0002` replaces the pre-PRD schema from `0001` (tenants with API keys and flat resources): its
tables are dropped, so **data in a pre-PRD deployment is not carried over.**
`tests/test_migrations.py` fails on any drift between models and migrations.

## Not built

These are infrastructure, operations or later milestones. The matrix has the full list:

- regional failover and rebuild (HA-01 to HA-09, REC-*);
- the compute substrate and network isolation (SUB-04, SUB-05 beyond Postgres, SUB-08);
- workload classes (LIM-03);
- point-in-time restore;
- templates, environments and cross-tenant transfer;
- customer-managed keys and the compliance program;
- SSO and Git sign-in;
- a web console, SDK or IaC provider;
- billing-system integration;
- OpenTelemetry export.
