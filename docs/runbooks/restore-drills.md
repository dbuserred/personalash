# CPRestoreDrillStale — restore drills

**Severity:** warning. No restore drill has passed in 8 days. The drill is the regular proof that
the engine's backups restore: without a recent pass, nothing shows that a region could be rebuilt
from its archive. Customers aren't affected yet.

**What the drill does** (weekly, Sundays 04:17 UTC, the `restore-drill` CronJob in the region that
writes; [`deploy/aws/k8s/restore_drill.py`](../../deploy/aws/k8s/restore_drill.py)):
1. Writes a canary row (`cp_restore_canary` in the engine's `postgres` database), switches WAL and
   waits until the archiver has shipped it to S3.
2. Restores the engine's newest base backup and every archived WAL file into a throwaway
   CloudNativePG cluster, `engine-restore-drill` (one instance, read-only access to the archive,
   archiving nothing).
3. Checks the canary rows there: the same count and md5, and the fresh row present.
4. Deletes the cluster and its disk, and records the result and the RTO (the time from creating
   the cluster to the verified answer; target one hour) with the HA-09 drills.

It is separate from the four HA-09 drills ([recovery-drills](recovery-drills.md)), which run in
sandboxes: this one uses the real archive. Its result is in `deploy.sh report` and on `/metrics`
(`cp_restore_drill_last_success_timestamp`, `cp_restore_drill_duration_seconds`,
`cp_restore_drill_last_run_success`).

## Check

```bash
kubectl -n cp get cronjob restore-drill                 # SUSPEND False in the writer, True in the standby
kubectl -n cp get jobs -l app.kubernetes.io/part-of=cp-restore-drill
kubectl -n cp logs job/<the newest restore-drill job> | tail -20   # RESTORE-DRILL-OK / -FAIL and why
deploy/aws/deploy.sh report primary                     # "Restore drill": last pass and RTO
```

| Seen | Likely cause |
|---|---|
| No jobs at all | The CronJob is suspended in this region (it is the standby), or wasn't deployed: the deploy config has no `drill_role` (Terraform `enable_restore_drills`). |
| `WAL … wasn't archived` | Archiving is broken: see [engine-backups](engine-backups.md) first. |
| `wasn't ready in … s` and the pod `Pending` | No room on the nodes for the drill's pod (100m CPU, 512 MiB) or its 50 GB volume. |
| `wasn't ready` and the pod failing | Its log (`kubectl -n cp logs engine-restore-drill-1-full-recovery-…`): `AccessDenied` means the drill role (IRSA annotation, the bucket or KMS key); `no target backup found` means the archive has no completed base backup. |
| `the restored data differs` | **Treat as an incident:** the archive doesn't hold what the engine wrote. Check `kubectl -n cp get backup`, `EngineArchivingFailing`, and the bucket's lifecycle rules. |
| `report_error` in the result | The drill ran but couldn't record it: the API was down or the token rotated mid-run. |

## Mitigate

- Run it now and watch it (up to an hour):

  ```bash
  deploy/aws/deploy.sh restore-drill            # in the region that writes
  deploy/aws/deploy.sh restore-drill recovery   # in the standby, from the writer's archive (region loss)
  ```

- A drill that stopped half-way leaves `engine-restore-drill` behind; the next run deletes it
  first, or: `kubectl -n cp delete cluster engine-restore-drill`.
- Once a month, also restore the control plane's own store (RDS) with an operator's AWS
  credentials: `deploy/aws/deploy.sh restore-drill --store`. It restores to a throwaway instance
  (`…-store-drill`), checks its migration and tables against the live store, then deletes it.

## Verify

`RESTORE-DRILL-OK rto=…s` in the job's log, the report's "Restore drill" line shows today, and
`CPRestoreDrillStale` clears within the hour. Write the RTO into the incident record if the drill
was run because of one.
