# Region failover and fail-back (REC-01, HA-05), and CPWriterFenced

Either staging region can be the **writer**; the other is its **standby**:
- us-east-1 is the `primary` region;
- us-east-2 is the `recovery` region.

`deploy/aws/deploy.sh topology` shows which region writes, and which image each region runs. Every
other `deploy.sh` command follows that record, including `verify`, `demo`, `tokens`,
`operator-token`, `report`, `console-service` and `proxy`.

There are two ways to move the writer:

| | When | Data lost | Command |
|---|---|---|---|
| **Planned switchover** | an exercise, maintenance, or failing back | nothing confirmed | `deploy.sh switchover <region> --image <tag>` |
| **Emergency failover** | the writer's region is down | Tier 1 up to 60 s, Tier 2 up to 15 min, the engine's last unarchived seconds | promote, then `deploy.sh recovery --as-writer` |

**CPWriterFenced (page)** fires on a control plane that a failover has fenced. It can't confirm
writes any more, because its standby was promoted.
- **Expected during or after a failover:** acknowledge it, and finish the procedure.
- **Unexpected:** someone promoted the standby. Find out who: the audit log, and the
  `writer_leases` epoch.

## Planned switchover (and the round trip)

`deploy.sh switchover` moves the writer to the other region with nothing confirmed lost. A round
trip is two switchovers:
- `deploy.sh failover --image <tag>`, the same as `switchover recovery`;
- later, `deploy.sh failback --image <tag>`, the same as `switchover primary`.

What it does, in order (management is unavailable from step 1 to step 7):

1. **Stops the old writer.** It turns the canary off, stops the controller, ships the last
   Tier 1 and 2 changes (`python -m control_plane ship`), then stops the API.
2. **Demotes the old writer's engine.** CloudNativePG archives the engine's last WAL and hands
   over a *demotion token* that names it.
3. **Promotes the other engine** with that token. CloudNativePG promotes it only after it has
   replayed up to that WAL, so no committed customer write is lost.
4. **Promotes the other control plane** (`POST /v1/platform/failover:promote`). It takes the
   writer lease and bumps its epoch, so the old writer is fenced.
5. **Records the new writer** in both clusters (the `cp-topology` ConfigMap; its epoch goes up by
   one).
6. **Rebuilds the old writer's store** from the new writer's (`seed-recovery --replace`). It
   refuses if the store it would replace holds a newer writer lease, so the authoritative copy
   can't be overwritten.
7. **Deploys the new writer** as the writer, with:
   - synchronous Tier 0 replication to the other region's store;
   - the canary;
   - the test fixtures;
   - the engine's daily backup.
8. **Deploys the old writer as the standby**, then runs the tour on the new writer and the
   monitoring checks in both regions.

While it runs, a `cp-switchover` ConfigMap in each cluster stops any other deploy, such as the
staging workflow.

**Expect:** about 5 minutes of management downtime per switchover (4 minutes measured in staging, both ways), then about 10 minutes of checks. Customer databases keep
serving throughout, except for the engine promotion in steps 2 and 3, which takes about a minute.

## The round-trip exercise (checklist)

Allow two hours, outside a demo and outside the nightly staging run (03:20 UTC). Run every command
on the EC2 instance, in `~/multitenantcontorlplane/personalash`.

**Before the exercise (once):**
- [ ] `git pull`.
- [ ] Apply the Terraform change, so us-east-1's engine may read us-east-2's backup archive:
  ```bash
  cd deploy/aws/terraform/staging && terraform init && terraform apply   # review: only IAM policy changes
  cd ../../../..
  ```
- [ ] Deploy both regions with this release, so both engines join the two-region topology. Run
  the staging workflow (Actions, then **staging**, then **Run workflow**), or deploy by hand.
  Check that both jobs are green.

**Start:**
- [ ] `bash deploy/aws/deploy.sh topology`. Expect:
  - `the primary region (us-east-1) writes`;
  - both regions on the **same image tag**. Write it down: `TAG=<that tag>`.
- [ ] `bash deploy/aws/deploy.sh verify`: the tour passes against us-east-1.
- [ ] Note something to check later: in the console as Dana, the project names, or
  `bash deploy/aws/deploy.sh sql primary -c "select count(*) from projects"`.

**Fail over to us-east-2:**
- [ ] `bash deploy/aws/deploy.sh failover --image $TAG`
- [ ] Type `us-east-2` when it asks. Leave it alone; it prints each of the 8 steps and ends with
  `the recovery region (us-east-2) writes`.
- [ ] `bash deploy/aws/deploy.sh topology` says `the recovery region (us-east-2) writes`.
- [ ] `bash deploy/aws/deploy.sh sql recovery -c "select count(*) from projects"` shows at least
  the number you noted (the tour adds a few).
- [ ] `bash deploy/aws/deploy.sh console-service install`: the console now follows us-east-2. Sign
  in as the operator (`operator-token`); `GET /healthz` reports `role: writer`.
- [ ] Optional: run the demo against us-east-2 (`bash deploy/aws/deploy.sh demo`).

**Fail back to us-east-1** (after at least 10 minutes, so the canary has run in us-east-2):
- [ ] `bash deploy/aws/deploy.sh failback --image $TAG`, then type `us-east-1`.
- [ ] `bash deploy/aws/deploy.sh topology` says `the primary region (us-east-1) writes`.
- [ ] The count check again, on `primary`.
- [ ] `bash deploy/aws/deploy.sh console-service install` again.
- [ ] Record both measured times (the `switched over in N min` lines) in `deploy/aws/README.md`,
  under the recovery targets.
- [ ] Rotate the operator token if it was shown anywhere (`deploy/aws/README.md`).

**What to expect along the way:**
- **CPWriterFenced** pages for a few minutes on the old writer, between steps 4 and 8. This is
  expected: step 8 redeploys it as the standby.
- **Acme's customer-managed key:** the test Vault is per cluster and runs in dev mode. A tenant
  whose key lives in the old region's Vault reports its key as unreachable (an `info` alert, which
  pages no one). The tour creates a fresh Acme each run, so a new tour is unaffected.
- **Console tokens from an earlier tour** still work: the tenants moved with the data.

## If a step fails

The switchover stops at the first failure and prints which step failed. The `cp-switchover` lock
stays in place, on purpose. Find the last `==> N/8` line it printed:

| Stopped at | State | What to do |
|---|---|---|
| pre-checks | nothing changed | fix what it names, then run the switchover again |
| 1/8 | the old writer is stopped; its engine still writes | `deploy.sh switchover-unlock`, then `deploy.sh <old writer> --image $TAG` brings it back as the writer |
| 2/8 (`promotionToken is only allowed for primary clusters`) | nothing changed: the engine refused the demotion (a token left from the previous switchover; fixed in deploy.sh) | `deploy.sh switchover-unlock`, `deploy.sh <old writer> --image $TAG`, update deploy.sh, run the switchover again |
| 2/8 (no demotion token) | the old engine may be demoting | `kubectl describe cluster engine -n cp` in the old region. To back out: `kubectl patch cluster engine -n cp --type merge -p '{"spec":{"replica":{"primary":"<old>-engine"}}}'`, unlock, redeploy the old writer |
| 3/8 (not promoted) | the old engine is demoted; the new one is still replaying | `kubectl describe cluster engine -n cp` in the new region (often: it can't read the old region's archive; check the Terraform change was applied). Don't redeploy anything until one engine is primary |
| the final tour: `password authentication failed for user "postgres"` | the switch is done; the new writer's engine has the other region's superuser password (fixed in deploy.sh) | `deploy.sh <new writer> --image $TAG` sets it back; then `deploy.sh verify` |
| 4/8 or later | the engines have switched | finish by hand, in order: promote (the curl in "Emergency failover", step 2, against the new region), then `deploy.sh switchover-unlock`, then `deploy.sh reseed-standby --image $TAG`, then `deploy.sh <new writer> --image $TAG`, then `deploy.sh <old writer> --image $TAG`. The topology record was already moved at 5/8; if it stopped at 4/8, move it first: `kubectl create configmap cp-topology -n cp --from-literal=writer=<new> --from-literal=epoch=<old epoch + 1> --dry-run=client -o yaml \| kubectl apply -f -` in both clusters |

## Emergency failover (the writer's region is down)

Fail over when the writer's region can't serve management for longer than you'd accept losing,
and you can't fix it in place:
- a regional outage;
- a lost store with no quick RDS recovery.

A single zone isn't a reason: see [zone loss](zone-loss.md).

**What you trade:**
- **Control plane, Tier 0** (ownership, access, placement, billing): written synchronously, so
  nothing is lost.
- **Control plane, Tier 1 and 2:** up to their recovery points: 60 s for Tier 1, 15 minutes for
  Tier 2 (`GET /v1/platform/regional-state`).
- **Customer databases:** whatever WAL wasn't archived yet, usually seconds.

1. **Declare it.**
   `POST /v1/platform/incidents {"region": "us-east-1", "title": "Region failover to us-east-2"}`
   on whichever control plane still answers.
2. **Promote the standby control plane.** It fences the old writer first: the writer lease lives
   in the recovery store, so the old region can't confirm another write even if it comes back.

   ```bash
   deploy/aws/deploy.sh proxy recovery            # in another terminal
   curl -X POST localhost:8080/v1/platform/failover:promote \
     -H "Authorization: Bearer $CP_ADMIN_TOKEN" -H 'content-type: application/json' \
     -d '{"served_by": "us-east-2"}'
   ```

   The response reports the recovery time, the epoch, and the tombstones it enforced (deleted
   tenants stay deleted).
3. **Make it durable, and promote the engine.**

   ```bash
   deploy/aws/deploy.sh recovery --image <current tag> --as-writer
   ```

   This records the recovery region as the writer (one epoch on) and promotes its engine. It then
   runs the control plane there as the writer, without replication: the lost region's store may
   be gone.
4. **Verify:** run `deploy/aws/deploy.sh verify`, or at least check that `/healthz` reports
   `role: writer`, then create a project and query it.
5. **Point clients** at the recovery region's API and the engine's new address, then announce it.
6. **Keep the old region down** until it is rebuilt as the standby (below). If it comes back, its
   control plane is fenced and refuses writes. The higher epoch in `cp-topology` makes the next
   deploy of that region a standby.

### Afterwards: rebuild the old region, then fail back

When us-east-1 is healthy again:
1. **Rebuild its engine** from the writer's archive. Its old timeline may hold writes the failover
   gave up, so it can't simply follow:

   ```bash
   kubectl --context cp-staging-primary -n cp delete cluster engine     # its volumes go with it
   ```

2. **Rebuild its store from the writer's:**
   `deploy/aws/deploy.sh reseed-standby --image <tag>`.
3. **Deploy it as the standby:** `deploy/aws/deploy.sh primary --image <tag>`. Its engine
   bootstraps from us-east-2's archive.
4. **Redeploy the writer:** `deploy/aws/deploy.sh recovery --image <tag>`, without `--as-writer`.
   It now replicates Tier 0 to us-east-1 again.
5. **Fail back** with a planned switchover when convenient: `deploy/aws/deploy.sh failback --image <tag>`.

## Rehearse

The `region_loss` drill (`POST /v1/platform/drills {"scenario": "region_loss"}`) proves the
control-plane half in a sandbox on every run. Run the round-trip exercise above in staging at least
once a quarter, and record the measured times against the targets in `deploy/aws/README.md`.
