# CPWorkflowStepStuck / CPEngineSetupsFailing

**Severity:** warning for both.
- **Step stuck:** an operation's current step has been running or waiting for over 15 minutes.
  It's usually an engine's readiness check that never passes. This fires before CPOperationsStuck,
  which looks at the whole operation after 30 minutes.
- **Engine setups failing:** more than three engines (project services) are in the `failed` state.

**Impact:** a customer's change hasn't completed. For an orchestration (enabling Vector starts EC
first), the engines that finished stay ready and are charged once. The customer is waiting on the
step that is pending.

## How durable workflows behave

Each operation is a workflow of steps, recorded as it goes:
- **Crash or restart:** the operation resumes at the step it reached when its lease expires,
  under the same operation ID. That step may run again, so every step is idempotent: engine
  calls and charges are keyed so that a repeat changes nothing.
- **Failure:** the operation is `failed` at the step that failed, and earlier steps keep their
  effects. `POST /v1/operations/{id}:retry` resumes the same operation from that step.
- **History:** `GET /v1/operations/{id}/events` is the timeline. It shows, for each step, when it
  started, what it waited for, which attempts failed and why, when it resumed after an
  interruption, when it was retried, and when it completed.

## Check

1. **Find the step:**

   ```
   deploy/aws/deploy.sh sql primary -c "SELECT id, type, state, current_step,
     steps->current_step->>'name' AS step, steps->current_step->>'state' AS step_state,
     steps->current_step->>'waiting_for' AS waiting_for, steps->current_step->>'started_at' AS since
     FROM operations WHERE state IN ('accepted','running') ORDER BY created_at LIMIT 20"
   ```

2. **Read it:**
   - **`waiting_for: <engine>: readiness check pending`:** the engine was set up but doesn't
     pass its readiness check. Check that engine's health ([engine-degraded](engine-degraded.md)
     for the Postgres engine) and the resource's `state_reason`.
   - **`step_state = error`:** it is retrying with backoff; `steps->current_step->>'last_error'`
     says why.
   - **For a customer:** `GET /v1/operations/{id}` shows `pending_step` and each step's
     `waiting_for` or `last_error`; `/events` shows the whole timeline.
3. **Engines failing:**

   ```
   deploy/aws/deploy.sh sql primary -c "SELECT service, state_reason, count(*) FROM resources
     WHERE kind = 'service' AND state = 'failed' AND deleted_at IS NULL GROUP BY 1, 2 ORDER BY 3 DESC"
   ```

   One service and one reason is usually that engine's own problem. Several services at once
   points at a shared dependency.

## Mitigate

- **An engine that comes back:** nothing to do. The waiting step passes at its next check.
- **A failed orchestration, once the cause is fixed:** retry it under the same ID, so the
  engines already set up (and charged) are reused:
  `POST /v1/operations/{id}:retry` (as the customer, or the operator token).
- **A step that can never pass** (an engine removed, a plan changed): cancel or let it time out.
  The customer then enables the engine again.

## Afterwards

If one engine type keeps failing its setup, open an issue against that engine's adapter with
the step's `last_error` and the operation's `/events` timeline.
