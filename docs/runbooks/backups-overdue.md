# CPBackupsOverdue / CPBackupsFailing — automatic backups (DAT-01)

**Severity:** warning for both.
- **Overdue:** some branches have had no backup in twice their plan's interval (free: daily;
  paid: hourly).
- **Failing:** more than 3 backups failed in 24 hours.

Neither counts a branch sealed at a customer-key cutoff: the customer withdrew the key, so nothing
can be read and no backup is attempted until it is back (for example, during the guided tour's
key-revocation chapter). Those show in `cp_backups_key_unavailable_24h` and in
[CPCustomerKeyCutOff](customer-key-cutoff.md). Nor does a backup of a branch deleted after it was
scheduled: it is skipped (the canary deletes its project within seconds, every five minutes).

A tenant being offboarded is not counted either: its existing backups are kept until their
retention ends, and no new ones start. If its offboarding **failed** (for example while the engine
was unreachable), it stays half-done until retried: find the `tenant.offboard` operation and run
`deploy/aws/deploy.sh retry-operation <op_id>` once the cause is fixed.

**First:** `deploy/aws/deploy.sh diagnose <region>` lists the failed backups of the last 24 hours
by failure class, with an example reason.

**Impact:** a restore would lose more than the plan promises. Point-in-time restore still works
from the change journal back to the last good backup.

## Check

1. **Which branches:**

   ```
   deploy/aws/deploy.sh sql primary -c "SELECT r.id, r.project_id, max(b.created_at) AS last_backup
     FROM resources r LEFT JOIN backups b ON b.resource_id = r.id AND b.state = 'ready'
     WHERE r.kind = 'branch' AND r.state = 'ready' AND r.deleted_at IS NULL
     GROUP BY 1, 2 ORDER BY last_backup NULLS FIRST LIMIT 20"
   ```

2. **Recent failures and why:**

   ```
   deploy/aws/deploy.sh sql primary -c "SELECT o.id, o.failure_reason, o.finished_at FROM operations o
     WHERE o.type = 'backup.create' AND o.state = 'failed' ORDER BY o.finished_at DESC LIMIT 10"
   ```

3. **Common causes:**
   - **Engine unreachable:** see [engine-degraded](engine-degraded.md).
   - **Shared storage full or unmounted:** EFS, the `cp-control-plane-data` PVC. Check
     `kubectl -n cp describe pvc`.
   - **The tenant's customer-managed key is refused:** their backups pause by design. See
     [customer-key-cutoff](customer-key-cutoff.md).
   - **The controller isn't running:** see [controller-stalled](controller-stalled.md).

## Mitigate

Fix the cause, and the next backup sweep (`CP_BACKUP_SWEEP_EVERY_S`, every 5 minutes) schedules the missing backups, at most `CP_BACKUP_MAX_PER_SWEEP` (2,000) a sweep, the longest-waiting first: a large backlog drains over several sweeps. A database whose computes have all been suspended since its last good backup isn't backed up again, and isn't counted as overdue, until it is used: it can't have changed.
To take one now for a customer: `POST /v1/projects/{id}/backups {"resource_id": "<branch>"}`.

## Verify

`cp_backups_overdue` returns to 0 within a sweep or two.
