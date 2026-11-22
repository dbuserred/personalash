# Load test

`python -m loadtest` runs the control plane at the PRD's scale and checks it against budgets:

1. **Seed** (`seed.py`). It bulk-inserts N tenants × M projects, each as project creation leaves it:
   - the Mercury service, database, main branch, and an endpoint suspended by scale to zero;
   - the endpoint's password secret and a recent backup.

   A share of endpoints is running. 100,000 projects take about 40 s.
2. **Controller benchmark** (`bench.py`). It times each part of a controller pass. The first pass
   is cold: it builds caches and issues every tenant's allowances. Later passes are steady.
3. **Traffic** (`traffic.py`). The API (`CP_WORKERS` processes, no controller) and a separate
   controller process run as a deployment runs them. Clients act as seeded tenants: 80% reads, 20%
   changes. Latency is checked per SLI class against the published targets: p99 750 ms for reads,
   500 ms for change acknowledgement.

```bash
python -m loadtest --db postgresql+psycopg://postgres:postgres@localhost/cp_load \
    --tenants 10000 --projects-per-tenant 10 --concurrency 8 --seconds 60
```

It writes `loadtest-report.md` and `.json`, and exits non-zero if a budget is missed. CI runs it at
20,000 projects on every change (the `loadtest` job).

## Results at 100,000 projects

Machine: 4 vCPU, with Postgres 16, the load generator, 3 API workers and the controller all
sharing it. Store: 10,000 tenants, 100,000 projects, 400,000 resources, 1,996 running endpoints.

| Check | Measured | Budget |
|---|---|---|
| Steady controller pass | 2.5 s | 5 s |
| Cold first pass | 52 s | 60 s |
| Read p99, 8 clients | 228 ms (p50 100 ms) | 750 ms |
| Change p99, 8 clients | 291 ms (p50 122 ms) | 500 ms |
| Server errors | 0 | 0 |

Throughput within targets is about 70 requests/s on this machine. At 32 clients it saturates at
about 79 requests/s and p99 rises past the targets with no errors. Capacity grows by adding API
replicas; one controller keeps up with this store.

## What it found and fixed

The first run at this scale took about **750 s per controller pass** (75 s at 10,000 projects), and
32 concurrent clients got **only errors**. Fixed:

| Problem | Cause | Fix |
|---|---|---|
| Backups sweep, 35 s per pass at 10k | 2–3 queries per branch, every pass | Two aggregate queries; periodic (`CP_SWEEP_EVERY_S`) |
| Gateway sync, 18 s | Every endpoint password decrypted, one query each, every pass | Hash cache by secret version; incremental by `updated_at`; batched loads |
| Journaling check, 14 s | Plan looked up per branch (two queries) | One plan map per sweep |
| Periodic sweeps loading 100,000 objects | Full ORM rows for every branch | One lightweight column scan shared by both sweeps |
| Per-tenant loops, about 4 queries per tenant | Allowances and budgets queried per tenant | `AllowanceBook`: two queries for all tenants; unchanged allowances not rewritten |
| Retention | One delete per tenant | One delete per retention period |
| Metering every second | Usage written per running endpoint per pass | Metered at most every `CP_METER_EVERY_S` (60 s); totals unchanged |
| Idle check | 3 queries per running endpoint per pass | Skip recent activity cheaply; one in-flight query |
| **Pool deadlock under load** | Each request held two pooled connections (the rate limiter opened its own); 15-connection default pool | The rate limiter uses the request's session; pool sized to the worker threads (`CP_DB_POOL_SIZE`) |
| API slowed by its own controller | The controller shared the API process (Python's interpreter lock) | `python -m control_plane controller` runs alone; the chart deploys them apart |
| SLI counters lost (HA-01) | With the controller elsewhere, the API never wrote its availability counters | API-only processes flush them every `CP_FLUSH_INTERVAL_S` and at exit |
| Project listing | A permission query and a plan lookup per project | A tenant-wide grant is checked once |
