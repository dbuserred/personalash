# Zone loss (HA-02, HA-11)

**What should happen on its own.** One availability zone of three goes away:
- **Control plane:** the API and controller pods in that zone go. Pods spread one per zone, with
  disruption budgets, and reschedule into the other zones. Requests retried by clients (SDK, CLI,
  console) succeed.
- **Engine:** if the engine's primary was in that zone, CloudNativePG promotes the synchronous
  standby in another zone. It has every acknowledged commit (`minSyncReplicas: 1`). Customer
  databases are writable again within about a minute, on the same service address.
- **Stores:** RDS Multi-AZ fails over to its standby in 1–2 minutes.
- **Workloads:** the control plane re-places endpoints from the lost zone (the `zone_loss` drill
  proves this).

## What to watch

- **Engine:** `EngineInstancesNotReady` (warning) is expected: 2 of 3 instances.
  `EngineSyncStandbyMissing` must **not** stay firing; if it does, see
  [engine-degraded](engine-degraded.md).
- **Control plane:** `CPErrorBudgetBurnFast` may blip for a minute while clients retry.
- **Pods:** `kubectl -n cp get pods -o wide` should show everything rescheduled outside the lost
  zone. Pods stuck `Pending` mean the other zones lack capacity. Raise the node group's desired
  size, or let the cluster autoscaler do it.

## When the zone returns

Nothing to do. The engine rebuilds its third instance there, and spread constraints rebalance the
control plane as pods restart. To rebalance now:
`kubectl -n cp rollout restart deploy/cp-control-plane-api deploy/cp-control-plane-controller`.

## If two zones are lost

The engine can't keep a synchronous standby (`EngineSyncStandbyMissing` pages). Writes wait rather
than risk losing acknowledged data. Decide between:
1. waiting for a zone to return;
2. relaxing synchronous replication for the duration, accepting the risk:
   `kubectl -n cp patch cluster engine --type merge -p '{"spec":{"minSyncReplicas":0}}'`.
   Record it in the incident and revert it afterwards.
3. [region failover](region-failover.md).
