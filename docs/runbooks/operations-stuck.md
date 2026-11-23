# CPOperationsStuck / CPOperationsFailing

**Severity:** warning for both.
- **Stuck:** an operation has been accepted or running for over 30 minutes.
- **Failing:** more than 10 operations failed in 30 minutes.

Operations waiting for a person's approval are excluded.

**Impact:** a customer's change (create, resume, restore, backup) hasn't completed. A burst of
failures often means one dependency is refusing work.

## Check

1. **Find them:**

   ```
   deploy/aws/deploy.sh sql primary -c "SELECT id, type, state, attempts, created_at, failure_class, failure_reason,
     lease_owner, lease_until FROM operations WHERE state IN ('accepted','running') ORDER BY created_at LIMIT 20"
   deploy/aws/deploy.sh sql primary -c "SELECT type, failure_class, count(*) FROM operations
     WHERE state = 'failed' AND finished_at > now() - interval '1 hour' GROUP BY 1, 2 ORDER BY 3 DESC"
   ```

2. **Read the lease and the failure:**
   - **A `lease_owner` with a future `lease_until`:** a controller replica is working on it right
     now. Check that replica's logs.
   - **Many `attempts`:** it's retrying with backoff. `failure_reason` says why.
   - **One type failing, one `failure_class`:** usually a single engine or service. Check
     [engine-degraded](engine-degraded.md), or that adapter's health.
3. **For a customer:** `GET /v1/operations/{id}` shows the steps, and the `next_step` the customer sees.

## Mitigate

| Cause | Action |
|---|---|
| A dependency is down | Fix it. Operations resume by themselves, each step at most once (idempotent). |
| Can never succeed (bad input, missing resource) | `POST /v1/operations/{id}:cancel` (as the operator). Compensation runs. |
| Controller not running | See [controller-stalled](controller-stalled.md). |

Never edit operations in the store by hand. Cancel them through the API, so compensation and the
audit trail stay correct.

## Verify

`cp_operation_oldest_active_age_seconds` drops, and failures fall back to their usual rate.
