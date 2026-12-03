# CloudNativePG operator upgrade (staging)

A procedure, not an alert: how to move staging's CloudNativePG operator (and the PgBouncer it ships)
to new pins, what it does to the running clusters, how to watch it, and what can be undone.
Written for **1.25.0 (chart 0.23.0, PgBouncer 1.23.0) to 1.30.2 (chart 0.29.2, PgBouncer 1.26.1)**;
the steps hold for later upgrades, the version notes are this one's.

**Why this one:** 1.25 left support on 2025-08-22 and supports Kubernetes 1.29 to 1.32 (staging
runs 1.34; 1.30 supports 1.34 to 1.36, and is the only supported minor). It also fixes, among others:
CVE-2026-44477 (the metrics exporter ran as the superuser; a low-privileged database user could get
superuser through it; fixed in 1.28.3 and 1.29.1), CVE-2026-55769 (operator connections didn't pin
`search_path`: a database owner could plant objects the operator's superuser queries resolved;
1.28.4, 1.29.2, 1.30.0), CVE-2026-55765 (role passwords sent in clear text in `ALTER ROLE`; 1.30.0),
and GHSA-7qwx-x8ff-3px9 (the instance manager's status port answered the operator's backup and
upgrade calls without authentication; 1.30.0 only, not backported). PgBouncer 1.26.1, on the
internet-facing endpoint, fixes pre-authentication crashes and hangs in 1.23 (CVE-2026-6664,
CVE-2026-6668, CVE-2026-19888, CVE-2026-107348, CVE-2026-107349) and a SCRAM impersonation
(CVE-2026-107350).

## Is a direct upgrade supported?

Yes. CloudNativePG upgrades in place across minors ("most versions are directly upgradable";
docs/src/installation_upgrade.md at v1.30.2), and none of the 1.26 to 1.30 release notes asks for an
intermediate version or for the old operator to be removed first. What they do ask, checked here:

| Requirement | Here |
|---|---|
| The status port served over TLS (1.30's operator-to-instance authentication; instances made before 1.24 lose it permanently) | The engine's instances were made by 1.25: TLS. |
| Barman 3.5 or later in the operand image (1.26) | `17.12-system-trixie` ships a current Barman. |
| The operator may `delete` leases (1.30.2's primary Lease) | The chart's ClusterRole grants it (checked in `tests/test_admission_regressions.py`). |
| A replica cluster upgraded after its source (1.28.3: the exporter's role, `cnpg_metrics_exporter`, is made on the source primary and replicates) | The writer region first (below); `deploy.sh` warns when a standby goes first. |
| CRDs updated with the operator | The chart carries them as templates: `helm upgrade` updates them; `deploy.sh` checks them (`cnpg_crds_check`). v1 only, nothing we use removed or renamed (1.30 adds `DatabaseRole` and `FailoverQuorum`, and `cluster` becomes immutable on Poolers and ScheduledBackups). |
| Custom metrics queries run as `cnpg_metrics_exporter` (pg_monitor) with a pinned `search_path` | Ours ([`deploy/monitoring/cnpg-queries.yaml`](../../deploy/monitoring/cnpg-queries.yaml)) read only pg_catalog in `postgres`, where `pg_monitor` has CONNECT (TM-DATAPLANE-8). |
| In-tree Barman Cloud (`barmanObjectStore`) | Works in 1.30 and 1.31 (an admission warning on Clusters, Backups and ScheduledBackups); removed in 1.32. |

## What the upgrade does, and the expected impact

`deploy.sh` (each region): admission policies, then `engine_rollout` (sets the engine's
`primaryUpdateMethod: switchover`, under the old operator), then the operator and CRDs (`helm upgrade`,
`--wait`), the CRD check, the Poolers re-applied (their pinned PgBouncer), the engine's spec, then
`wait_cluster`, which waits until every instance runs the new instance manager and the cluster is
Ready.

| What | What happens | Impact |
|---|---|---|
| Operator pod | Replaced (one replica). | None on data; nothing is reconciled for the seconds it is down. |
| Engine instances | **Every instance is restarted once**: the new operator's pod spec differs (new instance manager, startup probe), so it rolls the cluster even with in-place instance-manager updates. Replicas first, one at a time, then a **switchover** to an updated replica, then the old primary restarts as a replica. | Writes stop for the switchover only: typically **5 to 30 s** (the old primary shuts down cleanly, the most advanced standby is promoted, `engine-rw` moves). Every session on the primary is closed; the control plane reconnects. Sessions on each standby close as it restarts (the read pooler's included). |
| Synchronous replication | `minSyncReplicas: 1` with two standbys: while one restarts, the other acknowledges. | **No acknowledged write is lost**: every commit was on a standby, and the switchover promotes one that has all WAL. CI proves it: `.github/workflows/cnpg-upgrade.yml` checks every acknowledged write after the upgrade. |
| Poolers (Postgres endpoint) | Each Pooler's two pods are replaced one at a time, possibly twice (the re-applied PgBouncer image, then the operator's own image and configuration). PgBouncer 1.26.1 also runs the auth query in `postgres` now (CloudNativePG's `auth_dbname`, since 1.28). | Clients' connections through a replaced pod close; they reconnect through the Service (the NLB deregisters the old target). |
| Recovery region (standby) | The same rolling restart of its replica cluster (its designated primary by switchover). | No client traffic. Replay from the writer's archive pauses for each restart. |
| Rehearsal's store (kind only) | One instance: restarted in place. | The rehearsal's control plane loses its store for under a minute. |
| Metrics | The exporter signs in as `cnpg_metrics_exporter`; our queries replace the chart's. | A standby upgraded before the writer has no exporter role yet: its engine metrics are missing until the writer's operator has run. |

Behaviour that changes after 1.25 (no action, worth knowing): since 1.27 an **isolated primary**
(it reaches neither the API server nor the other instances) shuts itself down within
`livenessProbeTimeout` (30 s); since 1.30 a primary must hold the cluster's **Lease** before it
starts, and the operator authenticates its calls to the instance manager's status port.

Expected total time per region: about 2 to 4 minutes per instance on staging (an EBS volume
re-attached in the same zone), so 10 to 15 minutes for the engine; write downtime is one switchover.

## Before

1. **The pins are rehearsed.** The PR's `cnpg-upgrade` workflow (in-place upgrade from
   [`deploy/ci/cnpg-upgrade-from.env`](../../deploy/ci/cnpg-upgrade-from.env)) and `tests`'s
   `staging-rehearsal` (a fresh deploy) are green. The workflow's summary shows the longest gap
   between acknowledged writes during the upgrade.
2. **Backups are current**, in the writer:
   ```bash
   kubectl -n cp get backup --sort-by=.metadata.creationTimestamp | tail -3   # the newest "completed", under 26 h old
   kubectl -n cp get cluster engine -o jsonpath='{.status.conditions[?(@.type=="ContinuousArchiving")].status}'   # True
   ```
   `EngineArchivingFailing` and `EngineBackupStale` are not firing. Take a fresh base backup if the
   newest is more than a few hours old:
   ```bash
   kubectl -n cp apply -f - <<EOF
   apiVersion: postgresql.cnpg.io/v1
   kind: Backup
   metadata: {name: engine-before-cnpg-upgrade}
   spec: {cluster: {name: engine}, method: barmanObjectStore}
   EOF
   kubectl -n cp get backup engine-before-cnpg-upgrade -w        # until completed
   ```
3. **The last restore drill passed** (`CPRestoreDrillStale` not firing; `deploy.sh report primary`),
   so the archive is known to restore.
4. **Replication is healthy**, both regions: `kubectl -n cp get cluster engine` shows 3/3 ready and
   "Cluster in healthy state"; `max(cnpg_pg_replication_streaming_replicas)` is 2 and
   `max(cnpg_pg_replication_lag{engine_role!="replica"})` under a second; the standby's
   `EngineRecoveryReplicaBehind` is not firing.
5. **Nothing else is moving:** no switchover in progress (`deploy.sh topology`; no `cp-switchover`
   ConfigMap), no Kyverno violations (`deploy.sh policies report primary`).
6. **Know which region writes** (`deploy.sh topology`). That one is upgraded first.
7. If the Postgres endpoint is on, tell its users their connections will be dropped once or twice.

## The upgrade

Merge the PR, then let the staging workflow deploy: its `primary` job deploys and verifies the
region that writes before the `recovery` job starts, and a failure there stops the standby from
being touched, which keeps it on the old operator as a way back. By hand, the same:

```bash
deploy/aws/deploy.sh topology                           # say the primary region writes
deploy/aws/deploy.sh primary  --image <tag>             # the writer first
deploy/aws/deploy.sh verify primary && deploy/aws/deploy.sh alerts-check primary
deploy/aws/deploy.sh pg-read-check primary              # with the read pooler on
deploy/aws/deploy.sh isolation-canary primary
# only once the writer is verified:
deploy/aws/deploy.sh recovery --image <tag>
deploy/aws/deploy.sh alerts-check recovery
```

## Watch it

```bash
kubectl -n cp get cluster engine -w                                         # phase: "Upgrading cluster", "Switchover in progress", then healthy
kubectl -n cp get pods -l cnpg.io/cluster=engine -o wide -w                 # instances recreated one at a time
kubectl -n cnpg-system logs deploy/cnpg-cloudnative-pg -f | grep -iE 'rollout|switchover|upgrade'
kubectl -n cp get events --sort-by=.lastTimestamp | tail -30
kubectl -n cp rollout status deploy/engine-pooler-tx                        # and -session, -read
```

`deploy.sh` prints `cluster engine: N instance(s) still to start on .../cloudnative-pg:1.30.2` until
the rolling update is done, and fails after 40 minutes (`CNPG_ROLLOUT_TIMEOUT_S`). With the
policies in Enforce, a pod they refuse stalls the rollout: `kubectl -n cp get events | grep -i
kyverno`, and `deploy.sh policies report primary`.

### CRDs

`deploy.sh` stops with `the CloudNativePG CRDs in the cluster aren't the chart's` when, after the
`helm upgrade`, a CRD the chart has is missing or lacks fields of the chart's schema (it lists them).
That happens when the CRDs were applied outside the release (by hand, or another install of the
operator) or the release was installed with `crds.create=false`. Nothing has been applied to the
engine yet. Find who owns them (`kubectl get crd clusters.postgresql.cnpg.io -o
jsonpath='{.metadata.annotations}'`: Helm's `meta.helm.sh/release-name: cnpg` is ours), then apply
the chart's CRDs and deploy again:

```bash
helm template cnpg ~/.cache/cp-charts/cloudnative-pg-0.29.2.tgz -n cnpg-system --show-only templates/crds/crds.yaml \
  | kubectl apply --server-side --force-conflicts -f -
```

## After

- `deploy.sh verify`, `alerts-check`, `pg-read-check` and `isolation-canary` pass in the writer;
  `alerts-check` passes in the standby.
- The exporter's role exists and our queries run: in the primary's pod,
  `psql -tAc "SELECT rolname FROM pg_roles WHERE rolname = 'cnpg_metrics_exporter'"`; Prometheus has
  `cnpg_pg_replication_lag` and no `pg_extensions` metric.
- Run a restore drill under the new operator: `deploy.sh restore-drill`.
- Move [`deploy/ci/cnpg-upgrade-from.env`](../../deploy/ci/cnpg-upgrade-from.env) to the pins staging
  now runs, so the next upgrade is rehearsed from here.

## If it goes wrong: what can be undone

**CloudNativePG does not support downgrading the operator.** The CRDs, the clusters' status and the
instance managers have moved on, and the old operator was never tested against them. Don't reinstall
the old chart. What is possible, from least to most drastic:

1. **A rollout that stalls** (an instance won't start, a pod is refused): find why first
   (`kubectl -n cp describe pod`, the events, the operator's log). The cluster keeps serving from the
   instances that are up; the primary moves only after every replica is updated. To stop the
   operator touching the engine while you investigate, annotate it
   `kubectl -n cp annotate cluster engine cnpg.io/reconciliationLoop=disabled` (remove the
   annotation to resume; nothing heals itself while it is set). Fix forward: a new image or spec,
   deployed again.
2. **A primary that won't come back**: CloudNativePG fails over to a standby by itself
   ([engine-degraded](engine-degraded.md)).
3. **The writer's engine is broken beyond that**: the standby region, still on the old operator if
   the writer was upgraded first and the `recovery` job hasn't run, is the way back. Fail over to it
   ([region-failover](region-failover.md), "Emergency failover": promote, then
   `deploy.sh recovery --as-writer` with **the previous commit**, so it keeps the old pins), then
   rebuild the old writer from the new one's archive (`deploy.sh reseed-standby`) once a fixed
   upgrade is ready. Loses at most the writes not yet archived (seconds; the archive is the replica
   cluster's source).
4. **Data damaged**: restore from the archive into a new cluster at a point in time before the
   upgrade, as the restore drill does ([restore-drills](restore-drills.md); `bootstrap.recovery`
   with a `recoveryTarget`). The base backup from "Before", step 2, is the starting point.
5. **PgBouncer alone** can go back: `PGBOUNCER_IMAGE` is independent of the operator. Only if 1.26.1
   itself misbehaves, since the older versions have the CVEs above; deploy with the previous pin
   in the environment (`PGBOUNCER_IMAGE=<old pin> deploy/aws/deploy.sh ...`), which re-renders the
   policies and re-applies the Poolers together.

## Next: the Barman Cloud Plugin

In-tree Barman Cloud is deprecated and is **removed in CloudNativePG 1.32** (1.31, due around
December 2026, is the last with it; v1.30.2's docs/src/supported_releases.md). Before 1.32, move
the engine's WAL archive and base backups, the recovery region's replica cluster (`externalClusters`
with `barmanObjectStore`), the restore drill and `wipe-projects --purge-engine-backups`
(`engine_purge.py`, which uses `barman-cloud-backup-delete` in the primary's pod) to the Barman
Cloud Plugin (an `ObjectStore` resource and the plugin's sidecar; plugin-barman-cloud's migration
guide). With the plugin, `cnpg_collector_last_available_backup_timestamp` stops updating (deprecated
since 1.26.1), so `EngineBackupStale` must move to the plugin's own metrics, and the plugin's
sidecar must pass the admission policies.
