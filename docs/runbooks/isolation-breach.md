# CPIsolationBreach / CPIsolationCanaryStale / CPIsolationCanaryBroken

The tenant isolation canary (`control_plane/isolation_canary.py`, the `isolation-canary` CronJob,
every 5 minutes in the region that writes) is a detective control for tenant isolation
([threat model](../threat-model.md), "Detective controls"). Two permanent canary tenants,
`zz-isolation-canary-a` and `zz-isolation-canary-b` (Strata organizations on the paid `pro` plan),
each hold a unique marker in a table row, a storage object, an environment secret, a dashboard and
a notebook. Each run, A's credentials go after B's resources and B's after A's, through every
customer-facing surface:

| Surface | Probes (each `a->b` and `b->a`) |
|---|---|
| Management API (`/v1`) | `mgmt.*`: B's tenant (GET, PATCH, members, alerts, audit), project (GET, PATCH, list), resources, credentials reveal, operations, backups and their download (also through A's own project), environments and their secret; B's idempotency key replayed; a template naming B's branch; the connection layer with A's login on B's endpoint; `mgmt_mcp.*`: the management MCP server's `get_project` and `query_database` on B |
| Strata dashboard API | `strata.*`: B's org token, team and settings with A's session; B's API keys, connection details, Postgres endpoint and its password, dashboards, notebooks (also through A's own project), pipelines, functions, agents with A's org token |
| Data plane (`/p/B`) | `data.*`: REST, RPC and the schema with A's anon and service keys; REST and `/auth/v1/user` with A's end user's token (also next to B's own public anon key); signing in to B as A's end user; storage (object, list, public link); path tricks from A's own storage toward B's files; the SQL editor; auth admin |
| SQL, from A's SQL editor | `sql.*`: dblink, CONNECT privilege on B's database, B's `pg_stat_database` counters, `pg_database_size`, `pg_read_file`, `SET ROLE` to B's owner |
| MCP (`/p/B/mcp`) | `mcp.*`: A's agent token; A's end user's session token |
| Same tenant | `escape.read_only_agent.*`: A's read-only agent SQL trying `SET ROLE`, `SET LOCAL ROLE` in a DO block, and `set_config('role', …)` to A's owner (TM-DATAPLANE-13) |

Each probe must be refused (401, 403, 404, an SQL permission error, an MCP error) **and** B's
marker and B's service key must never appear in anything A gets back, whatever the status. A
positive control per tenant and surface (A reads its own marker, downloads its own backup, and so
on) makes sure a broken canary doesn't look like "all refused": a refusal on a surface whose
control fails is reported as inconclusive. (The end-user OAuth flow to MCP needs a browser and
Secure cookies; `tests/test_strata_oauth_server.py` covers it, not the canary.)

Each run reports to the control plane (`POST /v1/platform/isolation-canary`) and becomes metrics:
`cp_isolation_canary_last_run_timestamp`, `cp_isolation_canary_probe_ok{probe,direction,surface}`
(1 refused, 0 breach or inconclusive), `cp_isolation_canary_last_run_breaches`,
`cp_isolation_canary_breaches_total`, `cp_isolation_canary_positive_control_ok{tenant,surface}`
and `cp_isolation_canary_probes_inconclusive`. The job itself exits 1 on a breach, 2 when it
couldn't tell, 3 when it couldn't report.

**Severity:**
- **CPIsolationBreach (page, no wait):** a probe reached the other tenant's data. Treat it as a
  security incident: some customer may be able to do the same.
- **CPIsolationCanaryStale (warning):** no run has reported for 20 minutes; isolation isn't being
  checked.
- **CPIsolationCanaryBroken (warning):** a positive control has failed, or probes were inconclusive,
  for 15 minutes; the canary can't tell refused from broken.

## CPIsolationBreach

### 1. Confirm and find the probe (5 minutes)

```bash
kubectl -n cp get jobs -l app.kubernetes.io/part-of=cp-isolation-canary --sort-by=.metadata.creationTimestamp | tail -3
kubectl -n cp logs job/<newest isolation-canary job> | grep '^ISOLATION-CANARY'
deploy/aws/deploy.sh isolation-canary primary      # run it again now; fails on any breach
```

`BREACH a->b mgmt.project.get: accepted (HTTP 200)` names the probe, the direction and what
happened (never the data). In Prometheus: `cp_isolation_canary_probe_ok == 0`. The probe's name
says the surface and the code to look at:

| Probe prefix | Where |
|---|---|
| `mgmt.*` | `control_plane/api/` (`_project_for`, `_tenant_member`, `authorize` in `control_plane/authz.py`) |
| `mgmt_mcp.*` | `control_plane/mcp.py` |
| `strata.*` | `control_plane/strata/` (the route's `_proj` / `_project_for`; `accounts.py`, `team.py`) |
| `data.*`, `mcp.*` | `control_plane/strata/dataplane.py` (`caller`, `project_db`), `strata/agents.py`, `strata/oauth_server/` |
| `sql.*`, `escape.*` | the engine's grants (`control_plane/adapters/mercury.py`), `strata/sqlguard.py`, `ProjectDB.connect_isolated` |

### 2. Freeze deploys

Tell the team, and start no staging deploy (Actions → staging → **Disable workflow**) until this is
resolved. Nothing else ships while isolation is broken.

### 3. Revert the last release

If the breach started with a deploy (`helm -n cp history cp`; the first breaching run is the
first `cp_isolation_canary_last_run_breaches > 0`), redeploy the previous image:

```bash
deploy/aws/deploy.sh primary --image <previous tag>
deploy/aws/deploy.sh isolation-canary primary        # must pass now
```

If it didn't start with a deploy (a configuration change, the engine's grants, a data migration),
fix forward, and keep deploys frozen until the canary passes.

### 4. Rotate the affected credentials

What leaked decides what to rotate. The canary tenants' own are cheap:
`deploy/aws/deploy.sh isolation-canary setup` (after `kubectl -n cp delete secret cp-isolation-canary`
it makes new passwords, end users and agent tokens). For real tenants on the affected surface:
project API keys (`POST /strata/v1/projects/{id}/api:rotate`), database logins
(`POST /v1/projects/{id}/resources/{id}:rotate-credentials`), agent tokens (revoked from the
project's Agents page), and the operator token if the platform's own was involved
([deploy/aws/README.md](../../deploy/aws/README.md), "Rotate the operator token").

### 5. Open an incident and find out whether customers were affected

```bash
POST /v1/platform/incidents {"region": "us-east-1", "title": "Tenant isolation breach: <probe>", "services": ["mercury"]}
```

Search the audit log and request logs for the same path used across tenants since the release
(the probe's request shape, a requester whose tenant isn't the resource's). Write down what was
reachable, since when, and by whom. Notify affected tenants as the incident process says.

### 6. Close

The fix comes with a regression test next to the others (`tests/test_*_isolation_regressions.py`)
and, if the surface is new, a probe in `control_plane/isolation_canary.py`
(`tests/test_isolation_canary.py` proves the probe hits a live route and reports a deliberate hole).

## CPIsolationCanaryStale

```bash
kubectl -n cp get cronjob isolation-canary                 # present? suspended? last schedule?
kubectl -n cp logs job/<newest isolation-canary job> | tail -5
```

| Cause | Fix |
|---|---|
| `BROKEN no credentials` | the secret is missing: `deploy/aws/deploy.sh isolation-canary setup` |
| `not reported: HTTP 401/403` | the operator token in `cp-secrets` changed: the next run reads the new one; check `deploy.sh rotate` finished |
| `ConnectError`, or no jobs at all | [api-down](api-down.md); or the CronJob was deleted: redeploy the writer |
| After a switchover | the new writer's deploy makes the CronJob and repairs the credentials; if it didn't, `deploy.sh isolation-canary setup` |

## CPIsolationCanaryBroken

`cp_isolation_canary_positive_control_ok == 0` names the tenant and surface whose own data the
canary can't reach; the job log's `control a: FAILING …` line says the same.

| Surface failing | Likely cause | Fix |
|---|---|---|
| every surface of one tenant | its sign-in failed (password changed, account locked, organization offboarded) | `deploy/aws/deploy.sh isolation-canary setup` |
| `management`, `backups`, `strata` | the canary project was deleted (`deploy.sh wipe-projects` deletes it too) | `deploy/aws/deploy.sh isolation-canary setup` makes a new one |
| `rest`, `end_user`, `storage`, `sql`, `mcp` | the engine is degraded ([engine-degraded](engine-degraded.md)), or the agent token expired | the engine first; then `isolation-canary setup` (it renews the token) |
| inconclusive probes only | HTTP 5xx or timeouts during the run | [api-down](api-down.md), [error-budget-burn](error-budget-burn.md) |

Then run it once by hand: `deploy/aws/deploy.sh isolation-canary primary`.
