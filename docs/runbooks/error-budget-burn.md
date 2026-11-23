# CPErrorBudgetBurnFast / CPErrorBudgetBurnSlow — critical requests failing

**Severity:**
- **Fast (page):** at the current rate, the month's error budget is gone in about two days. More
  than 14.4× the allowed error rate, over both the last hour and the last 5 minutes.
- **Slow (warning):** the budget is gone in about five days. More than 6× the allowed rate, over
  both the last 6 hours and the last 30 minutes.

**What counts:**
- **Classes:** requests to the management API are counted by function class (HA-01). These alerts
  cover the critical class.
- **Bad:** a request is bad if it returned a server error, or took longer than its latency target
  (750 ms for reads, 500 ms for changes).
- **Excluded:** customer errors (4xx).
- **Targets:** 99.9%, or 99.5% in a region without a recovery pair. This is `cp_sli_target`.

**Two units, one target.** The alert compares **request** error ratios; the monthly report
(`/v1/platform/availability`, `deploy.sh report`) counts the budget in **weighted bad minutes**.
So a few bad requests among many barely move the minutes. That's expected; both are measured
against the same target.

## Check

1. **Slow or failing?** In Prometheus (port-forward 9090):
   - `cp:sli_error_ratio:rate5m`: the error ratio now.
   - `sum by (code) (rate(...))`: not available, so use the logs instead:
     `kubectl -n cp logs deploy/cp-control-plane-api --since=15m | grep -E " 5[0-9][0-9] "`.
   - The console's project pages show p95/p99 per project (Management API, last hour).
2. **Since when?** Compare with recent deploys: `helm -n cp history cp`.
3. **Dependencies:** check the store (RDS), the engine ([engine-degraded](engine-degraded.md)), and
   the controller ([controller-stalled](controller-stalled.md)). Slow changes often mean a
   saturated store connection pool: look for `QueuePool limit` in the API logs.
4. **Load:** `kubectl -n cp top pods`. CPU-bound API pods mean scaling out: raise `api.replicas`,
   or enable the HPA in the chart values.

## Mitigate

| Cause | Action |
|---|---|
| A bad release | `helm -n cp rollback cp` |
| API saturated | Scale out: `kubectl -n cp scale deploy/cp-control-plane-api --replicas=6`, then make it permanent in the values. |
| Store slow or failing over | Wait for the RDS failover (1–2 minutes), and watch the error ratio fall. |
| One dependency down | Its degraded mode is published (`GET /v1/platform/degraded-modes`). If it isn't recovering, mark it impaired so behaviour follows that mode: `POST /v1/platform/impairments {"dependency": "secrets", "impaired": true}`. |

Open an incident (see the [index](README.md)) if customers are affected for more than a few minutes.

## Verify

`cp:sli_error_ratio:rate5m{class="critical"}` falls below the target's error budget. The fast alert
clears within about 5 minutes of the cause being fixed; the slow one within 30.
