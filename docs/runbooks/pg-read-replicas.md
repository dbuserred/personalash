# EngineReadReplicaLag

The read-only connection string (docs/strata.md, "Read-only connections") goes through the read
pooler, `engine-pooler-read`: a CloudNativePG Pooler of `type: ro`, so PgBouncer's server
connections go to the engine's `-ro` Service, the region's hot standbys, never the primary. It
exists only where the deployment turned it on (`CP_PG_READ_POOLER=on`, or Terraform's
`enable_pg_read_pooler` with `enable_pg_endpoint`; deploy/aws/README.md, "Read pooler").

Customers are told reads there are "typically under a second behind". This alert fires when a
standby has been more than **10 seconds** behind the primary for **5 minutes** while the read
pooler runs: customers reading from the replicas see data that old. Writers are not affected.
(`EngineReplicationLag`, at 30 s, means the same standbys are also a risk for failover.)

**Severity: warning.** Reads are stale, nothing is lost. If no replica is healthy at all, the read
string fails to connect instead (the `-ro` Service has no endpoints); `EngineSyncStandbyMissing`
pages for that, and the transaction and session strings keep working.

## Check

```bash
kubectl -n cp get cluster engine                    # ready instances, current primary
kubectl -n cp get pods -l cnpg.io/cluster=engine -o wide
# On the primary: each standby's lag (replay_lag; NULL once caught up and idle)
kubectl -n cp exec "$(kubectl -n cp get cluster engine -o jsonpath='{.status.currentPrimary}')" -c postgres -- \
  psql -X -c "select application_name, state, sync_state, replay_lag, pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn) as behind_bytes from pg_stat_replication"
kubectl -n cp get endpoints engine-ro                # the replicas the read pooler can use
kubectl -n cp get pooler engine-pooler-read
kubectl -n cp logs -l cnpg.io/poolerName=engine-pooler-read --tail=50 --prefix
```

The endpoint page and API show the same figure to customers (`connection.read.replicas` and
`connection.read.lag_s` on `GET /strata/v1/projects/{id}/pg-endpoint`).

Usual causes:
- a burst of writes (a big import, an index build) the standbys are replaying: lag falls by itself;
- a long read-only query on a standby holding back replay (hot standby conflict avoidance:
  `max_standby_streaming_delay`); `select pid, now() - xact_start, query from pg_stat_activity
  where state <> 'idle' order by 2 desc` on the lagging standby shows it;
- a standby being rebuilt after a node or volume loss ([engine-degraded](engine-degraded.md));
- I/O or CPU starvation on the standby's node.

## Mitigate

| Cause | Action |
|---|---|
| Write burst | Wait; watch `max(cnpg_pg_replication_lag)` fall. |
| A long query on a standby holds replay back | End it on that standby: `select pg_cancel_backend(<pid>)` (it belongs to a customer's read-only login: note the project in the incident). |
| A standby rebuilding or broken | Follow [engine-degraded](engine-degraded.md). The read pooler keeps using the healthy standby. |
| Lag won't come down, customers affected | Turn the read string off for now: `CP_PG_READ_POOLER=off deploy/aws/deploy.sh primary --image <tag>` deletes the read pooler and its load balancer; the other two strings are untouched. Customers on the read string get connection errors and should switch to the transaction string. Turn it back on the same way with `on`. |

## Verify

`max(cnpg_pg_replication_lag{engine_role!="replica"})` is under a second or two, `engine-ro` has
endpoints, and a read through the read string (`select pg_is_in_recovery()` answers `t`) works.
