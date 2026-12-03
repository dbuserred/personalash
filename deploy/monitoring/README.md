# Monitoring and alerting

What tells an operator, before a customer does, that something is wrong, and where to look.

| | |
|---|---|
| `GET /metrics` on the control plane | Operator metrics in Prometheus format, computed from the regional store, so any API pod answers for the whole region. Needs `CP_METRICS_TOKEN`; without it the endpoint doesn't exist. Nothing in it identifies a tenant. |
| [`rules/`](rules) | Alert rules: the control plane (`control-plane.yaml`) and the engine (`engine.yaml`, CloudNativePG). Every alert has a severity (`page`, `warning`, `info`) and a `runbook_url`. |
| [`tests/`](tests) | `scenarios.yaml` says what goes in and whether each alert fires; `generate.py` turns it into a promtool test file. |
| [`cnpg-queries.yaml`](cnpg-queries.yaml) | The queries every CloudNativePG cluster's exporter runs (`cnpg_pg_*`), installed as the operator's default set in place of the chart's: none runs in a tenant's database (`tests/test_cnpg_monitoring.py`). |
| [`k8s/monitoring.yaml`](k8s/monitoring.yaml) | Prometheus, Alertmanager and kube-state-metrics for one region (namespace `cp-monitoring`). |
| [`../../docs/runbooks`](../../docs/runbooks/README.md) | One runbook per alert, and the region-failover and zone-loss procedures. |

## What's measured

| Area | Metrics | Alerts |
|---|---|---|
| Availability (HA-01) | `cp_sli_requests_total`, `cp_sli_good_requests_total`, `cp_sli_target` by class | Multi-window burn rate, fast (page) and slow (warning) |
| API | `up{job="cp-api"}` | CPApiDown |
| Controller | `cp_controller_last_pass_timestamp_seconds`, `cp_controller_pass_seconds` and failures per replica, from the heartbeat each pass writes | Stalled (page), slow, failing |
| Operations | `cp_operations` by state, oldest active age, finished by outcome | Stuck, failing |
| Backups (DAT-01) | branches covered, overdue, failed in 24 h | Overdue, failing |
| Customer-managed keys (CMP-02) | keys by state | Cutoff (info), cutoff slower than the bound (page) |
| Region (HA-05, HA-09) | `cp_writer_fenced`, drill last pass per scenario | Fenced (page), drills stale |
| Delivery (OBS-04, HA-06) | oldest pending notification, notifications given up in the last 15 minutes by channel kind, usage outbox | Notifications stuck, alert emails failing, usage held back |
| Shared limits | `cp_shared_limits_fallback` (1 while the answering API process can't reach Valkey and uses its own limits) and `cp_shared_limits_fallbacks_total`: the one per-process reading here (control_plane/shared.py) | None yet: `/healthz` says `"shared_limits": "fallback"` too |
| Canary | kube-state-metrics on the canary CronJob | Failing twice in 30 minutes (page), not running |
| Tenant isolation | `cp_isolation_canary_*`: each probe refused, positive controls, breaches (control_plane/isolation_canary.py, from each run's report) | Any breach (page, at once), no run in 20 minutes, a positive control failing |
| Engine | CloudNativePG: streaming standbys, lag, WAL archiver, last backup; kube-state-metrics: instance readiness | No synchronous standby (page), instances not ready, lag, archiving, stale backup |

## How it's checked

- **CI (`infra`):**
  - `promtool check rules`;
  - `promtool test rules` on every scenario, so each alert has at least one that fires it, and
    quiet ones where it must not;
  - `amtool check-config` on the generated Alertmanager configuration, with and without receivers.
- **pytest (`tests/test_monitoring.py`, `tests/test_metrics.py`):**
  - every alert has a severity, a static summary and a runbook that exists and is indexed;
  - every `cp_*` metric a rule uses is exported;
  - `/metrics` needs its own token, a standby answers it, and the numbers reflect the store,
    including overdue backups and a stopped controller.
- **CI (`staging-rehearsal`), `deploy.sh alerts-check rehearsal --inject`** on the kind cluster:
  - every target is up (API, three engine instances, kube-state-metrics);
  - every rule is loaded and healthy, and nothing at `warning` or `page` fires at steady state (`info`
    alerts describe a tenant's own situation, such as its customer-managed key being cut off);
  - then the controller is stopped, and `CPControllerStalled` must reach Alertmanager. That proves
    metrics → Prometheus → rule → Alertmanager end to end.
- **Staging:** the deploy workflow runs `alerts-check` (without `--inject`) in each region after
  every deploy.

## Where alerts go

`deploy.sh` builds Alertmanager's configuration from the environment:
- `ALERT_SLACK_WEBHOOK_URL`: a Slack incoming webhook.
- `ALERT_WEBHOOK_URL`: any webhook, such as PagerDuty's or Opsgenie's Events API, or a chat bridge.

In the staging workflow these come from repository secrets of the same names. With neither set,
alerts are visible only in Alertmanager:
`kubectl -n cp-monitoring port-forward svc/alertmanager 9093`.

`info` alerts are routed to a receiver that sends nothing. A firing `CPApiDown` suppresses the
controller-stalled and canary alerts (the isolation canary's stale and broken ones too, never its
breach), because they would fire for the same cause.
