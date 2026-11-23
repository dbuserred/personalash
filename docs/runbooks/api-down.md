# CPApiDown — the management API isn't answering

**Severity:** page. Prometheus can't scrape `/metrics` through the API's Service, or the target has
disappeared.

**Impact:** customers can't use the console, CLI, SDK, Terraform or agents to manage anything.
Their databases keep serving: the data path doesn't go through the API (HA-03).
`CPControllerStalled` and the canary alerts are suppressed while this fires, because they would
fire for the same cause.

## Check

1. `kubectl -n cp get pods -l app.kubernetes.io/component=api -o wide`. Look for pods that aren't
   Ready, are restarting, or sit in one zone.
2. `kubectl -n cp logs deploy/cp-control-plane-api --tail=100`. Look for tracebacks, `database`,
   `TLS` or `migrate` errors.
3. Check whether only metrics are broken: `deploy/aws/deploy.sh proxy primary`, then
   `curl localhost:8080/healthz`.
   - If `/healthz` answers, the API is up and only the scrape fails. Usually that means a
     `cp-metrics-token` mismatch after a secret change: redeploy with `deploy.sh primary`, which
     rewrites both.
4. Check the store: `deploy/aws/deploy.sh sql primary -c "SELECT 1"`. In AWS, check RDS events for
   a failover or maintenance window.

## Mitigate

| Cause | Action |
|---|---|
| Crash loop after a deploy | Roll back: `helm -n cp rollback cp`, or redeploy the previous image tag with `deploy.sh primary --image <tag>`. |
| Store unreachable | RDS Multi-AZ fails over by itself in 1–2 minutes; the API reconnects (`pool_pre_ping`). If it doesn't recover, follow the AWS RDS console. |
| Pods unschedulable | `kubectl describe pod`. In a zone outage see [zone loss](zone-loss.md). |
| Region-wide | Decide on [region failover](region-failover.md). |

## Verify

The alert resolves, and `deploy/aws/deploy.sh verify primary` passes.
