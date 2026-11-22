# Deploying the control plane

For a staging region pair on AWS built on this chart (Terraform, EKS, CloudNativePG, RDS), see
[`aws/`](aws/README.md).

One Helm release is one regional control plane. The image (`Dockerfile`) runs every part of it:

| Command | Runs as |
|---|---|
| `serve` | the API: a Deployment behind a Service, `CP_WORKERS` processes per pod, no controller |
| `controller` | the controller loop: its own Deployment; replicas share work through operation leases |
| `migrate` | a Helm pre-install / pre-upgrade hook (migrations are additive, so old pods keep working) |

```bash
docker build -t ghcr.io/you/control-plane:0.7.0 .
kubectl create secret generic cp-secrets \
  --from-literal=CP_ADMIN_TOKEN=... --from-literal=CP_MASTER_KEY=... \
  --from-literal=CP_DATABASE_URL=postgresql+psycopg://...  --from-literal=CP_MERCURY_ADMIN_URL=postgresql://...
helm install cp deploy/helm/control-plane -f deploy/helm/control-plane/values-primary.yaml \
  --set image.repository=ghcr.io/you/control-plane --set secrets.existingSecret=cp-secrets
```

The recovery region runs a second release with `values-standby.yaml` against the replica store; it
serves nothing until promoted (`POST /v1/platform/failover:promote`).

## No downtime for planned work or a single failure (HA-02)

- **Spread across zones.** The API and controller spread one per zone (`topologySpreadConstraints`
  on `topology.kubernetes.io/zone`, `DoNotSchedule`), and across hosts within a zone. A lost or
  cordoned zone is ignored (`nodeTaintsPolicy: Honor`), so its pods reschedule into the zones left.
- **Rolling changes.** `maxUnavailable: 0`: a new pod is ready before an old one stops. Readiness
  checks every 2 s. On stop, the API stays up for 8 s while load balancers drop it, then drains.
- **Disruption budgets.** At least 2 API pods and 1 controller during drains and node upgrades.
- **Controllers.** Any controller can finish an operation another started: a lost controller's
  operations are picked up when their lease lapses (30 s). Nothing accepted is lost.
- **Proof in CI.** The `deploy` job installs the chart on a kind cluster with three zones
  (`deploy/ci/kind.yaml`). Under continuous client load (`deploy/ci/probe.py`, behaving like the SDK:
  idempotency keys, retry on 502/503/504 and lost connections), it rolls every pod to a new
  revision, then cordons zone-a and kills every control-plane pod in it at once. `check_probe.py`
  fails the job on any failed request, any lost operation, or a p99 over the targets
  (750 ms reads, 500 ms changes).

What CI can't cover, and a real deployment must provide:
- **A managed Postgres that survives a zone loss.** CI's Postgres runs outside the simulated zones.
- **Load balancer health checks that react within seconds.** CI's zone loss deletes pods
  immediately, so endpoints update at once. A network partition, where nothing is deleted, relies on
  those health checks to stop routing traffic to the lost zone.

## Storage

Backup artifacts, sealed data and analytics session files live under `/data`. Every pod must see
the same files, so the chart claims a `ReadWriteMany` volume (`persistence.*`). Disable it only for
throwaway environments. In production, use an encrypted storage class (CMP-01).

## Security

- **Pods:**
  - They run as UID 10001 with a read-only root filesystem, every capability dropped and the
    `RuntimeDefault` seccomp profile.
  - They mount no service-account token.
- **Network:** network policies admit traffic only to the API port. The controller accepts no
  connections.
- **TLS:**
  - Set `tls.secretName` to serve TLS from the pods, or terminate it at the Ingress.
  - `CP_REQUIRE_DB_TLS=1` (the default here) refuses Postgres connections without TLS.

## Sizing

See `loadtest/README.md`. One API pod with 2 workers serves about 60 requests/s per 4 vCPU within
the latency targets; add replicas for more. One controller keeps up with 100,000 projects.
