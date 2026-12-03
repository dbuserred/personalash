# Runbooks

One runbook per alert (each alert's `runbook_url` points here), plus the procedures they lead to.
Alerts are defined in [`deploy/monitoring/rules`](../../deploy/monitoring/rules) and unit-tested in CI.

| Alert | Severity | Runbook |
|---|---|---|
| CPApiDown | page | [api-down](api-down.md) |
| CPErrorBudgetBurnFast | page | [error-budget-burn](error-budget-burn.md) |
| CPErrorBudgetBurnSlow | warning | [error-budget-burn](error-budget-burn.md) |
| CPControllerStalled | page | [controller-stalled](controller-stalled.md) |
| CPControllerPassSlow, CPControllerPassesFailing | warning | [controller-stalled](controller-stalled.md) |
| CPOperationsStuck, CPOperationsFailing | warning | [operations-stuck](operations-stuck.md) |
| CPWorkflowStepStuck, CPEngineSetupsFailing | warning | [workflow-step-stuck](workflow-step-stuck.md) |
| CPBackupsOverdue, CPBackupsFailing | warning | [backups-overdue](backups-overdue.md) |
| CPCustomerKeyCutOff | info | [customer-key-cutoff](customer-key-cutoff.md) |
| CPCustomerKeyCutoffSlow | page | [customer-key-cutoff](customer-key-cutoff.md) |
| CPWriterFenced | page | [region-failover](region-failover.md) |
| CPRecoveryDrillsStale | warning | [recovery-drills](recovery-drills.md) |
| CPRestoreDrillStale | warning | [restore-drills](restore-drills.md) |
| CPNotificationsStuck, CPNotificationsFailing, CPUsageHeldBack | warning | [delivery-backlog](delivery-backlog.md) |
| CPCanaryFailing | page | [canary-failing](canary-failing.md) |
| CPCanaryNotRunning | warning | [canary-failing](canary-failing.md) |
| CPIsolationBreach | page | [isolation-breach](isolation-breach.md) |
| CPIsolationCanaryStale, CPIsolationCanaryBroken | warning | [isolation-breach](isolation-breach.md) |
| EngineSyncStandbyMissing | page | [engine-degraded](engine-degraded.md) |
| EngineInstancesNotReady, EngineReplicationLag, EngineRecoveryReplicaBehind | warning | [engine-degraded](engine-degraded.md) |
| EngineArchivingFailing, EngineBackupStale | warning | [engine-backups](engine-backups.md) |
| EngineReadReplicaLag | warning | [pg-read-replicas](pg-read-replicas.md) |
| CPStrataCacheDown | page | [strata-cache](strata-cache.md) |
| CPStrataCacheMemoryHigh, CPStrataCacheMeterStale, CPStrataCacheUsersFailing | warning | [strata-cache](strata-cache.md) |

Procedures: [region failover](region-failover.md) · [zone loss](zone-loss.md) · [CloudNativePG operator upgrade](cnpg-upgrade.md)

## Severity

- **page:** customers are affected now or will be soon. Acknowledge within 5 minutes and work it until it is resolved or handed over.
- **warning:** act within the working day. Something is degraded or a safety margin is shrinking.
- **info:** no action unless it persists. It gives context for other alerts; for example, a customer revoking their own key.

## Tools every runbook uses

Every command assumes the staging setup in [`deploy/aws`](../../deploy/aws/README.md). Replace
`primary` with `recovery` for the us-east-2 region.

| | |
|---|---|
| Console and API | `deploy/aws/deploy.sh proxy primary`, then http://localhost:8080/console. The operator token is `CP_ADMIN_TOKEN` in the `cp-staging/control-plane` secret. |
| Prometheus and Alertmanager | `kubectl -n cp-monitoring port-forward svc/prometheus 9090` and `svc/alertmanager 9093` |
| The control plane's store | `deploy/aws/deploy.sh sql primary` (psql), or `-c "SELECT …"` for a single query |
| Pods and logs | `kubectl -n cp get pods -o wide`; `kubectl -n cp logs deploy/cp-control-plane-api` (or `-controller`) |
| Engine | `kubectl -n cp get cluster engine` and `kubectl -n cp describe cluster engine` (CloudNativePG) |
| Health end to end | `deploy/aws/deploy.sh verify primary` (the guided tour; about 5 minutes) |
| Monitoring itself | `deploy/aws/deploy.sh alerts-check primary` |

Write down what you saw and did in the incident record:
`POST /v1/platform/incidents {"region": "us-east-1", "title": "…", "services": ["mercury"]}`.
Every affected project's health page then shows it, and its owners are alerted (OBS-04).
