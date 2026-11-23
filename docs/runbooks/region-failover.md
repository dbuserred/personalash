# Region failover (REC-01, HA-05) — and CPWriterFenced

**CPWriterFenced (page)** fires on a control plane that a failover has fenced. It can't confirm
writes any more, because its standby was promoted.
- **Expected after a planned or emergency failover:** acknowledge it, finish the steps below, and
  keep the old region's API from taking traffic.
- **Unexpected:** someone promoted the standby. Find out who: the audit log, and the
  `writer_leases` epoch.

## When to fail over

Fail over when the primary region (us-east-1) can't serve management for longer than you'd accept
losing, and you can't fix it in place:
- a regional outage;
- a lost store with no quick RDS recovery.

A single zone isn't a reason: see [zone loss](zone-loss.md).

**What you trade:**
- **Control plane, Tier 0** (ownership, access, placement, billing): written synchronously, so
  nothing is lost.
- **Control plane, Tier 1 and 2:** up to their recovery points: 60 s for Tier 1, 15 minutes for
  Tier 2 (`GET /v1/platform/regional-state`).
- **Customer databases:** whatever WAL wasn't archived yet, usually seconds.

## Procedure

1. **Declare it.**
   `POST /v1/platform/incidents {"region": "us-east-1", "title": "Region failover to us-west-2"}`
   on whichever control plane still answers.
2. **Promote the standby control plane.** It fences the old writer first: the writer lease lives
   in the recovery store, so the old region can't confirm another write even if it comes back.

   ```bash
   deploy/aws/deploy.sh proxy recovery            # in another terminal
   curl -X POST localhost:8080/v1/platform/failover:promote \
     -H "Authorization: Bearer $CP_ADMIN_TOKEN" -H 'content-type: application/json' \
     -d '{"served_by": "us-west-2"}'
   ```

   The response reports the recovery time, the epoch, and the tombstones it enforced (deleted
   tenants stay deleted).
3. **Make it durable, and promote the engine.** Without this, a restart brings the standby back as
   a standby, and the engine stays a read-only replica.

   ```bash
   deploy/aws/deploy.sh recovery --image <current tag> --as-writer
   ```

   This turns off the engine's replica mode, so us-west-2's engine accepts writes, and runs the
   control plane there as the writer for us-east-1.
4. **Verify:** run `deploy/aws/deploy.sh verify recovery`, or at least check that
   `/healthz` reports `role: writer`, then create a project and query it.
5. **Point clients** at the recovery region's API and the engine's new address, then announce it.
6. **Keep the old region down** until it is rebuilt as the new standby. Don't restart the old
   primary as a writer: it is fenced and will refuse, but there's no reason to have two.

## Afterwards: fail back

Fail back later as a planned failover, in the other direction:
1. Rebuild us-east-1 as the standby: deploy it as the recovery role, pointing at us-west-2's
   archive. This needs the roles swapped in the deploy config.
2. Let it catch up.
3. Promote it.

Plan this as a rehearsed change, not during the incident.

## Rehearse

The `region_loss` drill (`POST /v1/platform/drills {"scenario": "region_loss"}`) proves the
control-plane half in a sandbox on every run. Rehearse the whole procedure in staging at least once
a quarter, and record the measured recovery time against the targets in `deploy/aws/README.md`.
