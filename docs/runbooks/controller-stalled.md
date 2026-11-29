# CPControllerStalled / CPControllerPassSlow / CPControllerPassesFailing

**Severity:**
- **Stalled (page):** no controller replica has finished a pass in over 2 minutes.
- **Slow (warning):** passes take longer than 60 s.
- **Failing (warning):** passes raise errors.

**Impact when stalled:** nothing that needs the controller progresses. That covers:
- accepted operations (project creates, resumes, backups, restores);
- scale-to-zero, metering and allowance renewal;
- customer-managed key checks (the 10-minute cutoff bound is at risk);
- alert delivery, and Tier 1/2 shipping to the recovery region.

The API still accepts requests; their operations wait. Customer databases keep serving.

## Check

Start with `deploy/aws/deploy.sh diagnose <primary|recovery>`. It prints each replica's recent
errors with their tracebacks, the heartbeats below, the pods and warning events. The staging
workflow runs it whenever a deploy or monitoring step fails. The steps below are the same checks
done by hand.

1. Replicas: `kubectl -n cp get pods -l app.kubernetes.io/component=controller -o wide`. Are any
   not Ready or restarting? Liveness follows the heartbeat file, so a stuck replica is restarted
   automatically.
2. Logs: `kubectl -n cp logs deploy/cp-control-plane-controller --tail=200`. Look for
   `controller pass failed` and the traceback after it.
3. Heartbeats, per replica:

   ```
   deploy/aws/deploy.sh sql primary -c "SELECT replica, role, last_pass_at, last_pass_s, passes, failures
     FROM controller_heartbeats ORDER BY last_pass_at DESC"
   ```

   - `role = standby` on the primary means it is configured as a standby. Check the release values.
   - `role = fenced` means a failover happened: see [region-failover](region-failover.md).
4. Slow passes (`last_pass_s` high): which part is slow? `python -m loadtest.bench` profiles the
   passes on a copy. In production, look at the store's slow queries (RDS Performance Insights) and
   at engine reachability. Every Postgres action goes to the engine.

## Mitigate

| Cause | Action |
|---|---|
| Crash loop after a deploy | `helm -n cp rollback cp` |
| Store unreachable | See [api-down](api-down.md): the store is shared. |
| Engine unreachable (passes hang on Postgres actions) | See [engine-degraded](engine-degraded.md). |
| One replica wedged | `kubectl -n cp delete pod <name>`. Its leases expire and another replica resumes its operations exactly once. |
| `UniqueViolation` in `ship` (shipping to the recovery region) | A row in the recovery store clashes with the writer's on a unique key. Since the fix for this, shipping replaces the clashing row; on an older release, upgrade. |
| `UniqueViolation` on `uq_idempotency` in `run_schedules` | Two replicas took the same scheduled run. Since the fix for this, a replica skips schedules another holds; on an older release, upgrade. |
| Passes slow from volume | Raise `CP_SWEEP_EVERY_S`, `CP_BACKUP_SWEEP_EVERY_S` and `CP_METER_EVERY_S` (periodic work runs less often), or add cells. Database wakes don't wait for a pass: they run on the express lane (`CP_EXPRESS_INTERVAL_S`). |

## Verify

`time() - max(cp_controller_last_pass_timestamp_seconds)` stays under 10 s, and
`cp_operations{state="accepted"}` drains.
