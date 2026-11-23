# CPCanaryFailing / CPCanaryNotRunning

The canary (`deploy/aws/k8s/canary.py`, a CronJob every 5 minutes) does what a new customer does:
1. sign up;
2. create a project and wait for it;
3. read it and its resources;
4. connect to its database through the connection layer;
5. delete it and offboard the tenant.

**Severity:**
- **CPCanaryFailing (page):** two runs failed within 30 minutes. A customer doing the same thing
  would fail.
- **CPCanaryNotRunning (warning):** no successful run in 30 minutes. The failures may come from
  the canary itself, so availability isn't being measured continuously.

## Check

```bash
kubectl -n cp get jobs --sort-by=.metadata.creationTimestamp | tail -5
kubectl -n cp logs job/<failed canary job>        # prints CANARY-FAIL and what failed
kubectl -n cp get cronjob canary                  # suspended? last schedule?
```

The `CANARY-FAIL` line names the step:

| Step | Next |
|---|---|
| signup, or a `ConnectError` | [api-down](api-down.md) |
| project operation `failed` or timed out | [operations-stuck](operations-stuck.md), [controller-stalled](controller-stalled.md) |
| connect 5xx | [engine-degraded](engine-degraded.md) |
| offboard | operations again: offboarding is a workflow |

**Not running at all:** the CronJob was deleted or suspended, or the image can't be pulled. The
image is the deployed tag in ECR; check `kubectl -n cp describe job`.

## Mitigate

Fix what the canary found. Then run it once by hand to confirm:
`kubectl -n cp create job canary-manual-$(date +%s) --from=cronjob/canary`.
