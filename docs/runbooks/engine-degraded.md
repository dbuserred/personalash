# EngineSyncStandbyMissing / EngineInstancesNotReady / EngineReplicationLag

The engine is the CloudNativePG cluster `engine`, where customers' databases live. It runs three
instances, one per zone. A commit is acknowledged only once a standby in another zone has it.

**Severity:**
- **SyncStandbyMissing (page):** the primary has no streaming standby, so synchronous commits
  **wait**. Customers' writes hang; reads still work.
- **InstancesNotReady (warning):** fewer than three ready, so zone redundancy is reduced.
- **ReplicationLag (warning):** a standby is more than 30 s behind.

## Check

```bash
kubectl -n cp get cluster engine                 # phase, ready instances, current primary
kubectl -n cp get pods -l cnpg.io/cluster=engine -o wide
kubectl -n cp describe cluster engine | tail -40 # conditions and events
kubectl -n cp logs engine-<n> --tail=100         # the failing instance
kubectl -n cnpg-system logs deploy/cnpg-cloudnative-pg --tail=100
```

Usual causes:
- a node or zone lost: see [zone loss](zone-loss.md);
- a full volume: `kubectl -n cp get pvc`, then look at `PGDATA` usage in the instance logs;
- an instance crash-looping on configuration;
- the network between zones.

## Mitigate

| Cause | Action |
|---|---|
| Volume full | Expand it: `kubectl -n cp patch cluster engine --type merge -p '{"spec":{"storage":{"size":"100Gi"}}}'`. The gp3 storage class allows expansion. |
| One instance broken | Delete its pod and PVC; CloudNativePG re-clones it from the primary: `kubectl -n cp delete pvc engine-<n> && kubectl -n cp delete pod engine-<n>` |
| No standby can come back soon, and writes are hanging | Last resort, with the risk recorded in an incident: `kubectl -n cp patch cluster engine --type merge -p '{"spec":{"minSyncReplicas":0}}'`. Commits then proceed with one copy. Revert as soon as a standby is streaming. |
| Lag from load | Check the primary's write volume. A standby catching up after a rebuild lags for a while, which is expected. |

## Verify

`max(cnpg_pg_replication_streaming_replicas)` is at least 1 (normally 2), three instances are
ready, and `deploy/aws/deploy.sh verify primary` passes.
