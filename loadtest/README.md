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

## Real-world load test: 10,000 tenants, 1,000,000 databases

`python -m loadtest.realworld` (`realworld.py`) runs a fleet the way production traffic would use it:

| | Default |
|---|---|
| Tenants / databases | 10,000 / 1,000,000. Sizes follow a power law (`--skew 0.9`): the largest tenant has about 63,000 databases (a database per customer), the median about 30 |
| Active tenants | Exactly 500 at any time. Each stays about 15 min (log-normal), then another takes its place, picked with a bias to bigger tenants |
| Active databases | Up to 2,000 running at any time. An active tenant works on about c×√(its size) databases at once, each for about 4 min; tenants want 1.2× the ceiling, so it stays full |
| How a database wakes | A connection: `/v1/dataplane/connect` resumes it (202, then retries until ready). While in use: a new connection about every 2 min and an activity report every 60 s. Afterwards the controller's idle check suspends it (idle window 60 s) |
| Management API | Each active tenant about every 30 s: project, resources, health, metrics, backups, the project list (90%); manual backups, idle-window updates, new projects (10%) |

The ceiling is enforced as a client fleet would hit it: a new database session waits while
in-use plus not-yet-suspended databases are at 2,000. A sampler reads the store every 10 s and checks
the real number of running endpoints against it.

The engine is simulated (`fleet_controller.py`): the seeder writes the million databases to the
store only, so the controller starts with an in-memory Mercury in which every seeded database
exists. Everything else is the real control plane: admission, capacity, operations, metering, idle
suspension and the data path's connection decisions.

```bash
createdb cp_rw
python -m loadtest.realworld --db postgresql+psycopg://postgres:postgres@localhost/cp_rw --minutes 20
# again on the same fleet, without seeding (about 10 min at full size):
python -m loadtest.realworld --db postgresql+psycopg://postgres:postgres@localhost/cp_rw --reuse --minutes 20
```

- **What it checks:** running databases never above the ceiling; 500 tenants active throughout;
  the ceiling kept at least 85% full; management p99 (reads 750 ms, changes 500 ms); connecting to
  a running database p99 500 ms; listing a tenant's projects p99 2 s; waking a database p95 10 s
  (30 s while every active tenant arrives at once, a wake storm) with none timing out; the
  controller's cycle p95 10 s; no 5xx and no unanswered requests. A woken database is retried as a
  driver would, after the server's `retry_after_s`.
- **What it writes:** `loadtest-realworld-report.md` and `.json`, with every request type's
  latency, the wake time, and the active counts over time. It exits non-zero if a budget is missed.
- **Scaling:** `--scale 0.1` runs the same shape at 1/10 (1,000 tenants, 100,000 databases, 50 active
  tenants, 200 running). CI runs it at `--scale 0.01` with sessions shortened to fit 4 minutes.
- **Machine:** at full size, seeding takes about 10 minutes and about 10 GB of Postgres. The load
  (about 100 requests/s plus a controller over a million databases) wants more than a laptop: on
  AWS, a `c7i.4xlarge` (16 vCPU) with Postgres on the same machine, and `--workers 8`.
- **Its manifest** (`--manifest`, default `loadtest-realworld-fleet.json`) holds the run's master
  key and every tenant's token, so `--reuse` can run again. It is written readable by you only;
  delete it with the test database.

## Capacity test: the limits of this hardware

`python -m loadtest.capacity` (`capacity.py`) finds how big a fleet, and how much activity, a
deployment can carry. It runs the real-world workload above against a control plane that is already
running, in two staircases:

1. **The fleet grows:** 250,000 → 500,000 → 1M → 2M → 4M → 8M databases (`--fleet-steps`), 100 per
   tenant on average, with 3 people and 1 agent per tenant, each with an API token. After seeding each
   step it runs 10 minutes of workload (500 tenants and up to 2,000 databases active) and checks every
   budget. It stops at the first step that misses one, or that would fill more than 85% of the
   store's disk (`--store-limit-gb`).
2. **Activity grows** on that fleet: 4,000 → 8,000 → 16,000 → 32,000 running databases
   (`--activity-steps`), one active tenant per four, until a budget is missed.

The report names the limits: the largest fleet (tenants, databases, people, agents), and the most
running databases and active tenants, that met every budget, and what the next step up missed.

**On staging's hardware** (EKS m7i.large nodes, RDS db.t4g.medium store):

```bash
deploy/aws/deploy.sh capacity start            # sets it up and starts it (it runs for hours)
deploy/aws/deploy.sh capacity status           # progress
deploy/aws/deploy.sh capacity report           # writes capacity-report.md (so far, or final)
deploy/aws/deploy.sh capacity stop             # deletes everything it made
```

- **Kept apart from staging:** a separate control plane (API, controller) in its own namespace,
  `cp-capacity`, on the cluster's nodes, with its own database, `cp_capacity`, on the store's RDS
  instance. Staging's data is untouched; staging is slower while it runs, since they share the hardware.
- **The engine is simulated** (`fleet_controller.py`), as in the real-world test: the limits are the
  control plane's (store, API, controller). How many real Postgres databases the engine nodes hold is
  a separate question.
- **Options** go after `start`, e.g. `capacity start --fleet-steps 250000,500000,1000000 --stage-minutes 15`.
  `CAP_API_REPLICAS` (2), `CAP_WORKERS` (2 per replica), `CAP_CPU` (the generator's request, 500m) and
  `CAP_STORE_GB` (the RDS disk, 50) are environment variables.
- **Disk:** each seeded database takes about 5 KB of store, so 4 million take about 20 GB. RDS grows
  its disk by itself past 50 GB, and a grown disk is never shrunk (and is billed), so the test stops
  before 85% of `CAP_STORE_GB`.
- **The store URL** goes from secret to secret (`cp-secrets` to `cp-cap`), never on a command line.

### First results on staging's hardware (3 × m7i.large nodes, RDS db.t4g.medium store)

Two runs of `deploy.sh capacity`, on a fleet of 250,000 databases (2,500 tenants, 7,500 people, 2,500
agents):

| Activity | Mgmt reads p99 | Connect p99 | Controller cycle p95 | Wake p95 | 5xx |
|---|---|---|---|---|---|
| 500 tenants, 2,000 running | 31 s | 32 s | 195 s | timed out (1,978) | 0 |
| 50 tenants, 200 running | 252 ms | 113 ms | 168 s | 110 s (173 timed out) | 0 |
| 50 tenants, 200 running, after the express lane | 255 ms | 194 ms | 224 s | 119 s (171 timed out) | 1 |
| 50 tenants, 200 running, after the backup fix | 279 ms | 143 ms | 200 s | 119 s (187 timed out) | 3 |
| 50 tenants, 200 running, after the running-computes index | 185 ms | 97 ms | 0.79 s | 1.17 s (6 timed out) | 2 |
| 100 tenants, 400 running, same | 178 ms | 90 ms | 0.98 s | 2.35 s (4 timed out) | 1 |
| 50 tenants, 200 running, after the race fixes | 186 ms | 106 ms | 0.65 s | 2.08 s (0 timed out) ✅ | 0 |
| 100 tenants, 400 running, same | 178 ms | 94 ms | 1.15 s | 2.18 s (9 timed out) | 0 |
| 50 tenants, 200 running, after the wake queue | 186 ms | 101 ms | 0.89 s | 2.21 s (0 timed out) ✅ | 0 |
| 100 tenants, 400 running, same | 181 ms | 100 ms | 1.52 s | 2.46 s (0 timed out) ✅ | 0 |
| 200 tenants, 800 running, same | 168 ms | 94 ms | 3.06 s | 4.3 s | 3 |

- **The store is the first limit at high activity:** the RDS db.t4g.medium ran at 50–65% CPU with peaks
  of 93%, spending its burst credits. Production needs a non-burstable instance (db.m7g.large or larger).
- **The controller was the limit at any activity:** its cycle grew with the fleet, not the load, and
  wakes waited for it. Fixed (below): on a local store at 250,000 databases a steady pass went from
  9–16 s to 0.7–0.9 s, and wakes no longer wait for a pass at all.
- **Re-measured on staging, the cycle was still 224 s** (wake p95 118 s): the controller was
  submitting an hourly backup for every one of the 250,000 databases, idle or not, and in the
  simulated engine they all failed and were retried. Idle databases are no longer backed up again
  until they're used (below). Re-measured: cycle 200 s, wake 118 s: next, each wake spent seconds
  choosing a host, reading every resource without an index (below). To be re-measured.

### First results at 1/10 (1,000 tenants, 100,000 databases, 50 active tenants, 200 running)

On a 4-vCPU machine shared by Postgres, the load generator, 2 API workers and the controller, for 12
minutes:

- **Held:** 50 tenants active throughout; running databases peaked at 195 of 200, and the ceiling was
  97% used on average; management reads p99 546 ms; no requests lost.
- **Wake storm:** while all 50 tenants arrived in the first 2 minutes, up to 82 databases were
  resuming at once. Wakes took up to 2 minutes, and 18 timed out. Afterwards, almost none were waiting.
  Resumes run in the controller's loop, so they wait behind its sweeps.
- **Controller stalls:** a cycle took 1.6 s typically, but up to 43 s.
- **Project list:** for a tenant with 9,409 projects, p99 15.5 s (`GET /v1/projects` was not paginated; it is now, see below).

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
| **Wakes waited for the whole pass** (capacity test on staging: controller cycle about 170 s at 250,000 databases, wake p95 110 s, 173 wakes timed out at only 50 active tenants) | A resume ran only when the pass got to its operations, after the sweeps | An **express lane**: the controller runs database wakes (`resource.resume`, `project.resume`) in their own thread every 0.2 s (`CP_EXPRESS_INTERVAL_S`); the lease decides which loop runs one |
| Backups and point-in-time sweeps read all 250,000 branches every 30 s (3.6–5.9 s locally) | Due hours apart, but run with every sweep | Their own beat, `CP_BACKUP_SWEEP_EVERY_S` (300 s) |
| **Every database backed up every interval, idle or not** (capacity test on staging, after the express lane: controller cycle still 224 s, wakes 118 s; logs full of failing backups) | Hourly on paid plans, 250,000 backups an hour, nearly all of databases suspended since their last backup; one sweep submitting them took 1,054 s locally | A database whose computes have all been suspended since its last good backup isn't backed up again (nor counted overdue) until used; at most `CP_BACKUP_MAX_PER_SWEEP` (2,000) start a sweep, longest-waiting first. The same sweep: 7.2 s, 0 submitted. The simulated engine (fleet_controller.py) can now back up seeded databases |
| **Each wake took seconds just to choose a host** (capacity test on staging after the backup fix: controller cycle still 200 s, wake p95 118 s; locally the new slow-pass log showed `operations 15–72 s`) | Placing a compute read every resource once per host (11 reads a wake) filtering on `current_cu > 0`, which no index covered: 0.7 s a read at 1,000,000 resources, 3.6 s a wake | A partial index of the running computes only (`ix_resources_running`, migration 0031): 0.7 s → 0.17 ms a read; host loads from one read. One round of the operations engine: 60 s → 0.8 s. A pass of 5 s or more now logs where its time went (`slow controller pass: …`) |
| **A few wakes timed out, a few 500s** (capacity test on staging after the index: controller cycle 0.8 s, wake p95 1.2 s, but 6 wakes timed out and 2 server errors) | Races between processes: the API and the controller metered the same running compute from the same `metered_until` (billing the overlap twice, or colliding on the usage event id and failing a controller pass); two API processes flushing the same minute's SLI counters inserted the same row or deadlocked | Metering claims its interval with a compare-and-set, so the loser bills nothing; SLI counters are one atomic insert-or-add per row, in a fixed order; `capacity start` starts the test's API and controller after the migration |
| **9 of 922 wakes timed out at 400 running databases** (all else passed: wake p95 2.2 s, controller 1.2 s, no 5xx or 429) | A wake counted itself against its tenant's concurrent-resume limit (20 on pay-as-you-go), so the last one in refused itself; a refused wake went back to suspended and to the end of the line, and a big tenant's burst could keep one losing for minutes | A wake already accepted counts only the wakes ahead of it and, over the limit, waits for a slot in arrival order (`errors.ResumesBusy` → `Wait`); new wakes still get 429 while the tenant is at its limit |
| **3 server errors at 800 running databases** (400 passed everything; at 800 every latency budget held: wake p95 4.3 s, controller 3.1 s, connect 94 ms; the store's CPU peaked at 45%) | `DeadlockDetected` in `/v1/dataplane/activity`: a load report meters and resizes its compute (its row, then its tenant's allowance) while the controller's metering pass takes the same rows for the tenant's other computes in its own order | A load report cancelled by a deadlock or serialization failure rolls back and starts again (up to twice); it is safe to repeat |
| **The project list of a tenant with 19,900 projects took 8 s** (capacity test on staging) | `GET /v1/projects` returned every project in one response | A page at a time: 100 by default (`limit`, at most 500), oldest first, `next_cursor` to the next page. The SDK and CLI follow the pages; the console shows "Show more"; the MCP tool takes `limit` and `cursor` |
| Gateway sync 3–6 s a pass at 250,000 databases | Read every endpoint to find the changed ones, then copied all 250,000 to the gateway | Reads only endpoints changed lately (index `resources (kind, updated_at)`, 120 s look-back, a full read every `CP_GATEWAY_FULL_SYNC_EVERY_S`) and pushes only the changes: 4.7 s → 0.3 s |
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
