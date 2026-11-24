#!/usr/bin/env bash
# Deploy the control plane to one staging region, or rehearse the same deployment on kind.
#
#   deploy/aws/deploy.sh primary   --image <repo:tag>   writer control plane, engine, test fixtures
#   deploy/aws/deploy.sh recovery  --image <repo:tag>   standby control plane, engine replica
#                                  [--as-writer]        after a failover: the engine and control plane here write
#   deploy/aws/deploy.sh rehearsal                      the same on the current kubectl context (kind)
#   deploy/aws/deploy.sh verify    <primary|rehearsal>  run the guided tour in the cluster; fails on any failed check
#   deploy/aws/deploy.sh demo      [primary|rehearsal]  the same tour for a live audience: pauses before each
#                                                       chapter, no operator token printed (docs/demo-script.md)
#   deploy/aws/deploy.sh tokens    [primary|rehearsal]  the console tokens the last tour printed
#   deploy/aws/deploy.sh operator-token [primary|rehearsal]  the platform operator token (off-screen only)
#   deploy/aws/deploy.sh console-service <install|remove|status>
#                                   keep the console reachable on this machine's port 8080 (systemd)
#   deploy/aws/deploy.sh proxy     <primary|recovery>   port-forward the API to localhost:8080
#   deploy/aws/deploy.sh report    [primary|rehearsal]  this month's measured availability and drill record (markdown)
#   deploy/aws/deploy.sh alerts-check <primary|recovery|rehearsal> [--inject]
#                                   monitoring works: targets up, rules loaded, nothing firing;
#                                   --inject also stops the controller until its alert fires
#   deploy/aws/deploy.sh sql       <primary|recovery|rehearsal> [-c "SQL"]   psql on the control plane's store
#   deploy/aws/deploy.sh diagnose  <primary|recovery|rehearsal>  controller errors, heartbeats, pods, warning events
#
# Needs kubectl, helm, python3; for staging also the AWS CLI with credentials (the deploy role,
# or an operator's), and the deploy config Terraform wrote to SSM (/cp-<env>/deploy-config).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
HERE="$ROOT/deploy/aws"
CHART="$ROOT/deploy/helm/control-plane"
ENV_NAME="${CP_ENV:-staging}"
CONFIG_REGION="${CP_CONFIG_REGION:-us-east-1}"   # where to read the deploy config from (it is in both)
CNPG_CHART_VERSION="${CNPG_CHART_VERSION:-0.23.0}"
ENGINE_IMAGE="${ENGINE_IMAGE:-ghcr.io/cloudnative-pg/postgresql:17.5}"  # not newer than the image's pg_dump
NS=cp

log() { printf '\033[1m==> %s\033[0m\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

# ---- configuration ------------------------------------------------------------------------------

cfg() {  # cfg <python expression over `c`, the deploy config>
  python3 -c "import json,sys; c=json.load(open(sys.argv[1])); print($1)" "$CFG_FILE"
}

load_config() {
  CFG_FILE="$(mktemp)"
  aws ssm get-parameter --region "$CONFIG_REGION" --name "/cp-$ENV_NAME/deploy-config" \
    --query Parameter.Value --output text >"$CFG_FILE"
  PRIMARY_REGION="$(cfg "c['regions']['primary']['region']")"
  RECOVERY_REGION="$(cfg "c['regions']['recovery']['region']")"
}

use_cluster() {  # use_cluster <primary|recovery>
  local region cluster
  region="$(cfg "c['regions']['$1']['region']")"
  cluster="$(cfg "c['regions']['$1']['cluster']")"
  aws eks update-kubeconfig --region "$region" --name "$cluster" --alias "cp-$ENV_NAME-$1" >/dev/null
  kubectl config use-context "cp-$ENV_NAME-$1" >/dev/null
}

secret_json() {  # the credentials Terraform generated (Secrets Manager, replicated to both regions)
  aws secretsmanager get-secret-value --region "$1" --secret-id "$(cfg "c['secret_name']")" \
    --query SecretString --output text
}

# ---- cluster pieces --------------------------------------------------------------------------------

operator() {
  log "CloudNativePG operator $CNPG_CHART_VERSION"
  helm repo add cnpg https://cloudnative-pg.github.io/charts >/dev/null 2>&1 || true
  helm repo update cnpg >/dev/null
  helm upgrade --install cnpg cnpg/cloudnative-pg --version "$CNPG_CHART_VERSION" \
    --namespace cnpg-system --create-namespace --wait --timeout 10m
}

storage_classes() {  # staging only: encrypted gp3 for the engine, EFS for shared files
  local role=$1 kms efs
  kms="$(cfg "c['regions']['$role']['kms_key_arn']")"
  efs="$(cfg "c['regions']['$role']['efs_id']")"
  kubectl apply -f - <<EOF
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata: {name: cp-gp3}
provisioner: ebs.csi.aws.com
volumeBindingMode: WaitForFirstConsumer
allowVolumeExpansion: true
parameters: {type: gp3, encrypted: "true", kmsKeyId: "$kms"}
---
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata: {name: cp-efs}
provisioner: efs.csi.aws.com
parameters:
  provisioningMode: efs-ap
  fileSystemId: "$efs"
  directoryPerms: "700"
  uid: "10001"
  gid: "10001"
EOF
}

# The engine customers' databases live in: three instances, one per zone, a synchronous standby,
# and (staging) WAL and base backups in S3. In the recovery region it is a replica cluster that
# follows the primary's archive.
engine() {
  local mode=$1 storage_class="" size=2Gi cpu=100m mem=256Mi sa="" backup="" bootstrap="" replica="" external=""
  if [ "$mode" != rehearsal ]; then
    local bucket role_arn primary_bucket
    bucket="$(cfg "c['regions']['$mode']['engine_bucket']")"
    role_arn="$(cfg "c['regions']['$mode']['engine_role']")"
    storage_class=", storageClass: cp-gp3"
    size=50Gi; cpu=500m; mem=1Gi
    sa="serviceAccountTemplate: {metadata: {annotations: {eks.amazonaws.com/role-arn: \"$role_arn\"}}}"
    backup="backup:
    retentionPolicy: 14d
    barmanObjectStore:
      destinationPath: s3://$bucket/engine
      s3Credentials: {inheritFromIAMRole: true}
      wal: {compression: gzip}
      data: {compression: gzip}"
    if [ "$mode" = recovery ]; then
      primary_bucket="$(cfg "c['regions']['primary']['engine_bucket']")"
      bootstrap="bootstrap: {recovery: {source: primary-engine}}"
      replica="replica: {enabled: true, source: primary-engine}"
      # After a failover the engine here is the primary: it stops following the old region's archive.
      [ -n "${AS_WRITER:-}" ] && replica="replica: {enabled: false, source: primary-engine}"
      external="externalClusters:
    - name: primary-engine
      barmanObjectStore:
        destinationPath: s3://$primary_bucket/engine
        serverName: engine
        s3Credentials: {inheritFromIAMRole: true}
        wal: {compression: gzip}"
    fi
  fi
  log "engine cluster ($mode)"
  kubectl apply -n "$NS" -f - <<EOF
apiVersion: postgresql.cnpg.io/v1
kind: Cluster
metadata: {name: engine}
spec:
  instances: 3
  imageName: $ENGINE_IMAGE
  enableSuperuserAccess: true      # the engine adapter creates databases, roles and grants
  minSyncReplicas: 1               # a commit is on two zones before it is acknowledged (DAT-06)
  maxSyncReplicas: 1
  postgresql:
    parameters: {max_connections: "400"}
  affinity:
    topologyKey: topology.kubernetes.io/zone
    podAntiAffinityType: required
  storage: {size: $size$storage_class}
  resources: {requests: {cpu: $cpu, memory: $mem}}
  $sa
  $backup
  $bootstrap
  $replica
  $external
EOF
  if [ "$mode" = primary ]; then
    kubectl apply -n "$NS" -f - <<EOF
apiVersion: postgresql.cnpg.io/v1
kind: ScheduledBackup
metadata: {name: engine-daily}
spec:
  schedule: "0 0 3 * * *"
  immediate: true                  # the recovery region's replica bootstraps from this first one
  backupOwnerReference: self
  cluster: {name: engine}
EOF
  fi
}

# Rehearsal only: a one-instance CloudNativePG cluster standing in for RDS.
store_standin() {
  log "store (stand-in for RDS)"
  kubectl apply -n "$NS" -f - <<EOF
apiVersion: postgresql.cnpg.io/v1
kind: Cluster
metadata: {name: store}
spec:
  instances: 1
  imageName: $ENGINE_IMAGE
  bootstrap: {initdb: {database: cp, owner: cp}}
  storage: {size: 1Gi}
  resources: {requests: {cpu: 100m, memory: 256Mi}}
EOF
}

wait_cluster() {
  log "waiting for Postgres cluster $1"
  for _ in $(seq 120); do
    kubectl get cluster -n "$NS" "$1" >/dev/null 2>&1 && break
    sleep 2
  done
  kubectl wait -n "$NS" --for=condition=Ready "cluster/$1" --timeout=20m
}

secret_field() {  # secret_field <secret> <key>
  kubectl get secret -n "$NS" "$1" -o "jsonpath={.data.$2}" | base64 -d
}

# Secrets never go on a command line (any process can read another's argv in /proc): they are
# passed on stdin or through a file descriptor. printf is a shell builtin, so it has no argv.
pg_url() {  # pg_url <driver> <user> <password> <host> <db>
  printf '%s\n%s\n%s\n%s\n%s\n' "$@" | python3 -c "import sys,urllib.parse as u; d,usr,pw,h,db=sys.stdin.read().split('\n')[:5]; print(f'{d}://{u.quote(usr,safe=\"\")}:{u.quote(pw,safe=\"\")}@{h}/{db}')"
}

# ---- the control plane -------------------------------------------------------------------------

# cp-secrets: the credentials each control plane gets. Which store URLs depends on its role.
control_plane_secret() {
  local mode=$1 eng_user eng_pw admin master metrics db replica="" directory=""
  eng_user="$(secret_field engine-superuser username)"
  eng_pw="$(secret_field engine-superuser password)"
  if [ "$mode" = rehearsal ]; then
    admin="rehearsal-admin-token"
    master="$(python3 -c "import base64,os;print(base64.urlsafe_b64encode(os.urandom(32)).decode())")"
    metrics="$(python3 -c "import secrets;print(secrets.token_urlsafe(32))")"
    if kubectl get secret -n "$NS" cp-secrets >/dev/null 2>&1; then
      master="$(secret_field cp-secrets CP_MASTER_KEY)"
      local kept
      kept="$(secret_field cp-secrets CP_METRICS_TOKEN 2>/dev/null || true)"
      [ -n "$kept" ] && metrics="$kept"
    fi
    db="$(pg_url postgresql+psycopg "$(secret_field store-app username)" "$(secret_field store-app password)" store-rw.$NS.svc:5432 cp)"
  else
    local creds region
    region="$(cfg "c['regions']['$mode']['region']")"
    creds="$(secret_json "$region")"
    field() {
      printf '%s' "$creds" | python3 -c "import json,sys; v=json.load(sys.stdin).get(sys.argv[1]); print(v) if v else sys.exit(1)" "$1" \
        || die "the credentials secret has no $1: run terraform apply in deploy/aws/terraform/staging"
    }
    admin="$(field CP_ADMIN_TOKEN)"
    master="$(field CP_MASTER_KEY)"
    metrics="$(field CP_METRICS_TOKEN)"
    directory="$(field DIRECTORY_URL)"
    if [ "$mode" = primary ]; then
      db="$(field PRIMARY_STORE_URL)"
      replica="$(field RECOVERY_STORE_URL)"
    else
      db="$(field RECOVERY_STORE_URL)"
    fi
  fi
  local engine_url dataplane
  engine_url="$(pg_url postgresql "$eng_user" "$eng_pw" engine-rw.$NS.svc:5432 postgres)"
  dataplane="$(secret_field cp-secrets CP_DATAPLANE_TOKEN 2>/dev/null || true)"
  [ -n "$dataplane" ] || dataplane="$(python3 -c "import secrets;print(secrets.token_urlsafe(32))")"
  env_file() {
    printf 'CP_ADMIN_TOKEN=%s\nCP_MASTER_KEY=%s\nCP_DATABASE_URL=%s\nCP_METRICS_TOKEN=%s\n' \
      "$admin" "$master" "$db" "$metrics"
    printf 'CP_MERCURY_ADMIN_URL=%s\nCP_DATAPLANE_TOKEN=%s\n' "$engine_url" "$dataplane"
    [ -n "$replica" ] && printf 'CP_REPLICA_URL=%s\n' "$replica"
    [ -n "$directory" ] && printf 'CP_DIRECTORY_URL=%s\n' "$directory"
    true
  }
  kubectl create secret generic cp-secrets -n "$NS" --from-env-file=<(env_file) --dry-run=client -o yaml \
    | kubectl apply -f -
}

# The recovery region's store holds two databases: the replica (created with the instance) and the
# global directory. The primary reaches it over the VPC peering.
ensure_directory_db() {
  local image=$1 admin_url
  admin_url="$(secret_json "$PRIMARY_REGION" | python3 -c "import json,sys; print(json.load(sys.stdin)['RECOVERY_ADMIN_URL'])")"
  log "directory database on the recovery store"
  kubectl delete pod -n "$NS" cp-dbinit --ignore-not-found >/dev/null
  # The URL goes in on stdin, not --env: a pod's env is readable by anyone who can read the pod.
  printf '%s\n' "$admin_url" | kubectl run cp-dbinit -n "$NS" --rm -i --restart=Never --image="$image" \
    --command -- sh -c 'read -r URL; psql "$URL?sslmode=require" -tAc "SELECT datname FROM pg_database" | grep -qx cp_directory \
      || psql "$URL?sslmode=require" -c "CREATE DATABASE cp_directory"'
}

# A new recovery region (moved, or its store replaced) starts empty. Before the primary writes to
# it, copy the primary's confirmed writes and re-register the directory's names and tombstones.
# Does nothing once the recovery store has data: the primary keeps it current from then on.
seed_recovery() {
  local image=$1
  log "recovery region: seeded from the primary if its store is empty"
  kubectl delete pod -n "$NS" cp-seed --ignore-not-found >/dev/null
  secret_json "$PRIMARY_REGION" \
    | python3 -c "import json,sys; c=json.load(sys.stdin); print(c['PRIMARY_STORE_URL']); print(c['RECOVERY_STORE_URL']); print(c['DIRECTORY_URL'])" \
    | kubectl run cp-seed -n "$NS" --rm -i --restart=Never --image="$image" --env=CP_REQUIRE_DB_TLS=1 \
        --command -- python -m control_plane seed-recovery --if-empty
}

control_plane() {
  local mode=$1 image=$2 repo tag
  repo="${image%:*}"; tag="${image##*:}"
  local values=(-f "$HERE/values-staging.yaml")
  local sets=(--set-string "image.repository=$repo" --set-string "image.tag=$tag")
  case "$mode" in
    rehearsal)
      values+=(-f "$HERE/values-rehearsal.yaml")
      sets=() ;;
    primary)
      sets+=(--set-string "region=$PRIMARY_REGION" --set-string "config.CP_RECOVERY_REGION=$RECOVERY_REGION") ;;
    recovery)
      if [ -n "${AS_WRITER:-}" ]; then
        # After a failover: this region writes for the primary's home region (no standby overlay).
        sets+=(--set-string "region=$PRIMARY_REGION" --set-string "config.CP_WRITER_REGION=$RECOVERY_REGION")
      else
        values+=(-f "$HERE/values-staging-standby.yaml")
        # The standby serves the primary's region, from the recovery region.
        sets+=(--set-string "region=$PRIMARY_REGION" --set-string "config.CP_RECOVERY_REGION=$RECOVERY_REGION"
               --set-string "config.CP_WRITER_REGION=$PRIMARY_REGION")
      fi ;;
  esac
  log "control plane ($mode) $image"
  helm upgrade --install cp "$CHART" -n "$NS" "${values[@]}" "${sets[@]}" --wait --timeout 15m
  kubectl get pods -n "$NS" -o wide
}

fixtures() {
  log "test fixtures: the test tenant's Vault, and the canary"
  kubectl apply -f "$HERE/k8s/test-vault.yaml"
  kubectl rollout status -n cp-testing deploy/vault --timeout=5m
  kubectl create configmap canary -n "$NS" --from-file=canary.py="$HERE/k8s/canary.py" --dry-run=client -o yaml \
    | kubectl apply -f -
  sed "s#__IMAGE__#$1#; s#__PULL__#$2#" "$HERE/k8s/canary-cronjob.yaml" | kubectl apply -n "$NS" -f -
}

# ---- monitoring (deploy/monitoring) ------------------------------------------------------------

alertmanager_config() {
  # Where alerts go: Slack and/or any webhook (PagerDuty, Opsgenie, chat), from the environment
  # (ALERT_SLACK_WEBHOOK_URL, ALERT_WEBHOOK_URL). With neither, alerts are only in Alertmanager.
  python3 - <<'PY'
import json, os
default = {"name": "default"}
if os.environ.get("ALERT_SLACK_WEBHOOK_URL"):
    default["slack_configs"] = [{
        "api_url": os.environ["ALERT_SLACK_WEBHOOK_URL"], "send_resolved": True,
        "title": "[{{ .Status | toUpper }}] {{ .CommonLabels.alertname }} ({{ .CommonLabels.region }})",
        "text": "{{ range .Alerts }}{{ .Annotations.summary }}\nRunbook: {{ .Annotations.runbook_url }}\n{{ end }}"}]
if os.environ.get("ALERT_WEBHOOK_URL"):
    default["webhook_configs"] = [{"url": os.environ["ALERT_WEBHOOK_URL"], "send_resolved": True}]
print(json.dumps({
    "route": {"receiver": "default", "group_by": ["alertname", "region"], "group_wait": "30s",
              "group_interval": "5m", "repeat_interval": "4h",
              "routes": [{"matchers": ['severity="info"'], "receiver": "quiet"}]},
    "receivers": [default, {"name": "quiet"}],
    # A page silences the warnings it explains.
    "inhibit_rules": [{"source_matchers": ['alertname="CPApiDown"'],
                       "target_matchers": ['alertname=~"CPControllerStalled|CPCanary.*"']}],
}, indent=2))  # JSON is YAML: Alertmanager reads it as is
PY
}

monitoring() {
  local mode=$1 region env_name=$ENV_NAME token rules_sum am_sum am
  region="${PRIMARY_REGION:-us-east-1}"
  [ "$mode" = recovery ] && region="$RECOVERY_REGION"
  [ "$mode" = rehearsal ] && env_name=rehearsal
  log "monitoring: Prometheus, Alertmanager, kube-state-metrics ($region)"
  kubectl create namespace cp-monitoring --dry-run=client -o yaml | kubectl apply -f -
  token="$(secret_field cp-secrets CP_METRICS_TOKEN)"
  kubectl create secret generic cp-metrics-token -n cp-monitoring --from-file=metrics-token=<(printf '%s' "$token") \
    --dry-run=client -o yaml | kubectl apply -f -
  kubectl create configmap prometheus-rules -n cp-monitoring --from-file="$ROOT/deploy/monitoring/rules" \
    --dry-run=client -o yaml | kubectl apply -f -
  am="$(alertmanager_config)"
  kubectl create secret generic alertmanager-config -n cp-monitoring --from-file=alertmanager.yml=<(printf '%s' "$am") \
    --dry-run=client -o yaml | kubectl apply -f -
  rules_sum="$(cat "$ROOT"/deploy/monitoring/rules/*.yaml | python3 -c "import hashlib,sys;print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest()[:16])")"
  am_sum="$(printf '%s' "$am" | python3 -c "import hashlib,sys;print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest()[:16])")"
  local engine_role=primary
  [ "$mode" = recovery ] && [ -z "${AS_WRITER:-}" ] && engine_role=replica
  sed "s#__REGION__#$region#; s#__ENVIRONMENT__#$env_name#; s#__CP_NAMESPACE__#$NS#; s#__ENGINE_ROLE__#$engine_role#; s#__RULES_CHECKSUM__#\"$rules_sum\"#; s#__ALERTMANAGER_CHECKSUM__#\"$am_sum\"#" \
    "$ROOT/deploy/monitoring/k8s/monitoring.yaml" | kubectl apply -f -
  for d in prometheus alertmanager kube-state-metrics; do
    kubectl rollout status -n cp-monitoring "deploy/$d" --timeout=5m
  done
}

# Ask Prometheus and Alertmanager (from inside an API pod) whether monitoring works end to end.
# With --inject: stop the controller and wait for CPControllerStalled to reach Alertmanager.
alerts_check() {
  local mode=${1:-primary} inject=${2:-}
  if [ "$mode" != rehearsal ]; then
    load_config
    use_cluster "$mode"
  fi
  local rules
  rules="$(cat "$ROOT"/deploy/monitoring/rules/*.yaml | grep -c '^      - alert:')"
  log "monitoring: targets, $rules alert rules, nothing firing"
  kubectl exec -i -n "$NS" deploy/cp-control-plane-api -c api -- env RULES="$rules" python - <<'PY'
import json, os, sys, time, urllib.request
P = "http://prometheus.cp-monitoring.svc:9090"
def get(url):
    return json.load(urllib.request.urlopen(url, timeout=10))
want = {"cp-api": 1, "engine": 3, "kube-state-metrics": 1}
deadline = time.time() + 300
while True:
    up = {}
    for t in get(P + "/api/v1/targets")["data"]["activeTargets"]:
        if t["health"] == "up":
            up[t["labels"]["job"]] = up.get(t["labels"]["job"], 0) + 1
    if all(up.get(j, 0) >= n for j, n in want.items()) or time.time() > deadline:
        break
    time.sleep(5)
print("targets up:", up)
missing = {j: n for j, n in want.items() if up.get(j, 0) < n}
groups = get(P + "/api/v1/rules")["data"]["groups"]
alerting = [r for g in groups for r in g["rules"] if r["type"] == "alerting"]
broken = [r["name"] for g in groups for r in g["rules"] if r.get("health") != "ok"]
time.sleep(35)  # one more evaluation with every target up
alerts = get(P + "/api/v1/alerts")["data"]["alerts"]
# info alerts state a tenant's own situation (a customer-managed key cut off), not the platform's
# health; Alertmanager sends them nowhere, and they don't block a deploy.
firing = [a["labels"]["alertname"] for a in alerts
          if a["state"] == "firing" and a["labels"].get("severity") != "info"]
info = [a["labels"]["alertname"] for a in alerts if a["state"] == "firing" and a["labels"].get("severity") == "info"]
pending = [a["labels"]["alertname"] for a in alerts if a["state"] == "pending"]
print(f"alert rules loaded: {len(alerting)} (expected {os.environ['RULES']}); unhealthy: {broken or 'none'}")
print(f"firing: {firing or 'none'}; info: {info or 'none'}; pending: {pending or 'none'}")
ok = not missing and len(alerting) == int(os.environ["RULES"]) and not broken and not firing
sys.exit(0 if ok else 1)
PY
  if [ "$inject" = --inject ]; then
    log "fault injection: stop the controller; CPControllerStalled must reach Alertmanager"
    kubectl scale -n "$NS" deploy/cp-control-plane-controller --replicas=0
    local rc=0
    kubectl exec -i -n "$NS" deploy/cp-control-plane-api -c api -- python - <<'PY' || rc=$?
import json, sys, time, urllib.request
P, A = "http://prometheus.cp-monitoring.svc:9090", "http://alertmanager.cp-monitoring.svc:9093"
t0, seen = time.time(), None
while time.time() - t0 < 480:
    states = {a["labels"]["alertname"]: a["state"] for a in
              json.load(urllib.request.urlopen(P + "/api/v1/alerts", timeout=10))["data"]["alerts"]}
    st = states.get("CPControllerStalled")
    if st != seen:
        print(f"{time.time() - t0:5.0f} s  CPControllerStalled: {st or 'inactive'}", flush=True)
        seen = st
    if st == "firing":
        am = json.load(urllib.request.urlopen(A + "/api/v2/alerts", timeout=10))
        if any(a["labels"].get("alertname") == "CPControllerStalled" for a in am):
            print(f"{time.time() - t0:5.0f} s  Alertmanager has it; runbook: "
                  + next(a["annotations"]["runbook_url"] for a in am if a["labels"]["alertname"] == "CPControllerStalled"))
            sys.exit(0)
    time.sleep(10)
sys.exit(1)
PY
    # Always bring the controller back, whatever the check said.
    kubectl scale -n "$NS" deploy/cp-control-plane-controller --replicas=1
    kubectl rollout status -n "$NS" deploy/cp-control-plane-controller --timeout=5m
    [ $rc -eq 0 ] || die "CPControllerStalled did not reach Alertmanager"
  fi
  log "monitoring checks passed"
}

# ---- commands -----------------------------------------------------------------------------------

deploy() {
  local mode=$1 image=$2
  if [ "$mode" != rehearsal ]; then
    load_config
    use_cluster "$mode"
    [ -n "$image" ] || die "--image <repo:tag> is required"
    case "$image" in */*) ;; *) image="$(aws sts get-caller-identity --query Account --output text).dkr.ecr.$(cfg "c['regions']['$mode']['region']").amazonaws.com/$(cfg "c['image_repo']"):$image" ;; esac
  else
    image="control-plane:ci"
  fi
  kubectl create namespace "$NS" --dry-run=client -o yaml | kubectl apply -f -
  operator
  if [ "$mode" = rehearsal ]; then
    store_standin
  else
    storage_classes "$mode"
  fi
  engine "$mode"
  [ "$mode" = rehearsal ] && wait_cluster store
  wait_cluster engine
  control_plane_secret "$mode"
  [ "$mode" = primary ] && ensure_directory_db "$image"
  [ "$mode" = primary ] && seed_recovery "$image"
  control_plane "$mode" "$image"
  monitoring "$mode"
  if [ "$mode" = primary ]; then
    # The recovery region's engine is bootstrapped from this archive: it needs one finished backup.
    log "waiting for the engine's first base backup"
    for _ in $(seq 180); do
      kubectl get backup -n "$NS" -o jsonpath='{.items[*].status.phase}' 2>/dev/null | grep -q completed && break
      sleep 10
    done
    kubectl get backup -n "$NS" -o jsonpath='{.items[*].status.phase}' | grep -q completed \
      || die "the engine's first backup didn't complete; see kubectl describe backup -n $NS"
  fi
  if [ "$mode" != recovery ]; then
    local pull=IfNotPresent
    [ "$mode" = rehearsal ] && pull=Never
    fixtures "$image" "$pull"
  fi
  log "deployed ($mode)"
}

verify() {
  # In CI the tour's output goes to the workflow log, so it shows no credentials there.
  local hide=0
  [ -n "${GITHUB_ACTIONS:-}" ] && hide=1
  run_tour "${1:-primary}" "$hide" ""
}

# The same tour for a live audience (docs/demo-script.md). In a terminal it is interactive: it waits
# for Enter, then pauses before every chapter so the presenter can narrate. Without a terminal it
# streams without pauses. The platform operator token is never printed (the test tenants' tokens are,
# to sign in to the console; `tokens` shows them again later).
demo() {
  local mode=${1:-primary} image pull=IfNotPresent phase="" pipe=${CP_DEMO_PIPE:-}
  # CP_DEMO_PIPE=1 (CI): the interactive pod, with Enter pressed at every pause.
  if [ -z "$pipe" ] && { [ ! -t 0 ] || [ ! -t 1 ]; }; then
    run_tour "$mode" operator follow
    return
  fi
  if [ "$mode" != rehearsal ]; then
    load_config
    use_cluster primary
  fi
  image="$(kubectl get deploy -n "$NS" cp-control-plane-api -o jsonpath='{.spec.template.spec.containers[0].image}')"
  [ "$mode" = rehearsal ] && pull=Never
  log "guided tour against $(kubectl config current-context)"
  kubectl create configmap tour -n "$NS" --from-file=tour.py="$ROOT/demo/tour.py" --dry-run=client -o yaml \
    | kubectl apply -f - >/dev/null
  kubectl delete pod -n "$NS" tour-live --ignore-not-found --wait=true >/dev/null
  # The links the tour prints point where the presenter's browser finds the console.
  sed "s#__IMAGE__#$image#; s#__PULL__#$pull#; s#__PUBLIC_URL__#$(console_url)#" "$HERE/k8s/tour-live.yaml" \
    | kubectl apply -n "$NS" -f - >/dev/null
  kubectl wait -n "$NS" --for=condition=Ready pod/tour-live --timeout=5m >/dev/null
  printf '\n  \033[1mThe tour is ready.\033[0m Press Enter to start. It pauses before each chapter:\n'
  printf '  press Enter to go on. (Ctrl-C stops it.)\n\n'
  if [ -n "$pipe" ]; then
    # The pod has a TTY, so attach as a presenter does (-it), through a pseudo-terminal (script);
    # attaching to a TTY container without -t fails ("error stream protocol error"). Enter is
    # pressed every 2 s, like a presenter would: a burst sent up front can be discarded by the
    # terminal before the tour reads it, leaving it waiting at a pause.
    timeout 900 script -qefc "kubectl attach -n $NS -it -q tour-live -c tour" /dev/null \
      < <(for _ in $(seq 600); do sleep 2; printf '\n'; done) || true
  else
    kubectl attach -n "$NS" -it -q tour-live -c tour || true
  fi
  for _ in $(seq 30); do
    phase="$(kubectl get pod -n "$NS" tour-live -o jsonpath='{.status.phase}' 2>/dev/null || true)"
    case "$phase" in Succeeded|Failed) break ;; esac
    sleep 1
  done
  case "$phase" in
    Succeeded) log "tour finished: deploy.sh tokens shows the console tokens again" ;;
    Failed) die "the tour stopped or a check failed (kubectl -n $NS logs tour-live shows it all)" ;;
    *) if [ -n "$pipe" ]; then
         kubectl logs -n "$NS" tour-live --tail=40 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' || true
         die "the tour didn't finish (${phase:-no pod})"
       fi
       log "the tour is still running: attach again with  kubectl -n $NS attach -it tour-live -c tour" ;;
  esac
}

# The console tokens the last tour printed (deploy.sh demo or verify), so a presenter can sign in for
# as many demos as they like without running the tour again. Valid until the next tour runs.
tokens() {
  local mode=${1:-primary} pod out
  if [ "$mode" != rehearsal ]; then
    load_config
    use_cluster primary
  fi
  pod="$(kubectl get pods -n "$NS" -l cp-tour --sort-by=.metadata.creationTimestamp -o name 2>/dev/null | tail -n 1)"
  [ -n "$pod" ] || die "no tour has run yet: run  deploy/aws/deploy.sh demo"
  local logs
  logs="$(kubectl logs -n "$NS" "$pod" 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g; s/\r$//' || true)"
  # The closing list, or while a tour is still running, the lines chapters 1 and 6 print.
  out="$(grep -E '^ *(Dana|Acme) \(' <<<"$logs" || true)"
  [ -n "$out" ] || out="$(grep -E 'console token for (Dana|Acme)' <<<"$logs" | sed 's/^ *//' || true)"
  [ -n "$out" ] || die "the last tour printed no tokens yet (it prints Dana's in chapter 1): run  deploy/aws/deploy.sh demo"
  if grep -q 'hidden' <<<"$out"; then
    die "the last tour ran in GitHub Actions, which hides tokens: run  deploy/aws/deploy.sh demo  for usable ones"
  fi
  log "console tokens from the last tour; valid until the next tour runs"
  printf '%s\n' "$out"
}

# The platform operator token, for signing in to the console's operator view during a demo. It is
# the platform's master key, so it is printed only here, on request: never by the tour, and never in
# CI (where the output is kept in a log). Run it in a terminal the audience can't see.
operator_token() {
  local mode=${1:-primary}
  [ -z "${GITHUB_ACTIONS:-}" ] || die "not in GitHub Actions: its log would keep the platform operator token"
  if [ "$mode" != rehearsal ]; then
    load_config
    use_cluster primary
  fi
  {
    printf '\033[1m==> the platform operator token\033[0m: full control of every tenant.\n'
    printf '    Keep this tab off the shared screen, sign in at %s/console (the box shows dots),\n' "$(console_url)"
    printf '    then close this tab. Rotate it after the demos: deploy/aws/README.md, "Rotate the operator token".\n'
  } >&2
  kubectl get secret -n "$NS" cp-secrets -o jsonpath='{.data.CP_ADMIN_TOKEN}' | base64 -d
  echo
}

# Where a presenter's browser finds the console (console-service): this machine's public address on
# port 8080 when it is an EC2 instance (IMDSv2), else a placeholder that says so.
console_url() {
  local t ip=""
  t="$(curl -s -m 2 -X PUT http://169.254.169.254/latest/api/token \
    -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' 2>/dev/null || true)"
  [ -n "$t" ] && ip="$(curl -s -m 2 -H "X-aws-ec2-metadata-token: $t" \
    http://169.254.169.254/latest/meta-data/public-ipv4 2>/dev/null || true)"
  case "$ip" in
    *[!0-9.]*|"") echo "http://<this-machine-public-address>:8080" ;;
    *) echo "http://$ip:8080" ;;
  esac
}

# Keep the console reachable at http://<this machine>:8080/console: a systemd service on the machine
# you present from (e.g. the EC2 instance) that runs the port-forward, restarts it whenever it drops
# (a closed terminal, an API rollout) and starts it again after a reboot. Its port needs a firewall
# rule that admits only the presenter's address (docs/demo-script.md).
console_service() {  # console_service <install|remove|status>
  local action=${1:-install} unit=/etc/systemd/system/cp-console.service kubectl_bin
  command -v systemctl >/dev/null || die "this needs systemd: run it on the Linux machine you present from (e.g. the EC2 instance)"
  case "$action" in
    install)
      load_config
      use_cluster primary
      kubectl_bin="$(command -v kubectl)"
      log "installing $unit"
      sudo tee "$unit" >/dev/null <<UNIT
[Unit]
Description=Control plane console on port 8080 (deploy/aws/deploy.sh console-service)
After=network-online.target
Wants=network-online.target

[Service]
User=$(id -un)
Environment=HOME=$HOME
Environment=PATH=$PATH
ExecStart=$kubectl_bin --context cp-$ENV_NAME-primary port-forward --address 0.0.0.0 -n $NS svc/cp-control-plane 8080:8080
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
UNIT
      sudo systemctl daemon-reload
      sudo systemctl enable --now cp-console >/dev/null 2>&1
      sudo systemctl restart cp-console
      sleep 4
      systemctl is-active --quiet cp-console || { systemctl --no-pager status cp-console | tail -n 15; die "the console service didn't start"; }
      log "console running: $(console_url)/console (kept running, also after a reboot)"
      ;;
    remove)
      sudo systemctl disable --now cp-console >/dev/null 2>&1 || true
      sudo rm -f "$unit"
      sudo systemctl daemon-reload
      log "console service removed; also delete the port 8080 firewall rule"
      ;;
    status)
      systemctl --no-pager status cp-console | head -n 15 || true
      ;;
    *) die "usage: deploy/aws/deploy.sh console-service <install|remove|status>" ;;
  esac
}

run_tour() {  # run_tour <primary|rehearsal> <hide: 0|1|operator> <follow: ""|follow>
  local mode=$1 hide=$2 follow=$3 image pull=IfNotPresent
  if [ "$mode" != rehearsal ]; then
    load_config
    use_cluster primary
  fi
  image="$(kubectl get deploy -n "$NS" cp-control-plane-api -o jsonpath='{.spec.template.spec.containers[0].image}')"
  [ "$mode" = rehearsal ] && pull=Never
  log "verification tour against $(kubectl config current-context)"
  kubectl create configmap tour -n "$NS" --from-file=tour.py="$ROOT/demo/tour.py" --dry-run=client -o yaml | kubectl apply -f -
  kubectl delete job -n "$NS" tour --ignore-not-found
  sed "s#__IMAGE__#$image#; s#__PULL__#$pull#; s#__HIDE_SECRETS__#$hide#" "$HERE/k8s/tour-job.yaml" \
    | kubectl apply -n "$NS" -f -
  if [ -n "$follow" ]; then
    log "the tour is starting; its output follows (about 5 minutes)"
    kubectl logs -n "$NS" -f job/tour --pod-running-timeout=5m || true
  fi
  # The tour waits for real key checks (60 s in staging), so allow it time.
  local status=""
  for _ in $(seq 180); do
    status="$(kubectl get job -n "$NS" tour -o jsonpath='{.status.conditions[?(@.status=="True")].type}' 2>/dev/null || true)"
    case "$status" in *Complete*|*Failed*) break ;; esac
    sleep 5
  done
  [ -z "$follow" ] && { kubectl logs -n "$NS" job/tour --tail=-1 || true; }
  case "$status" in
    *Complete*) log "verification passed" ;;
    *) die "verification failed (${status:-timed out})" ;;
  esac
}

report() {
  local mode=${1:-primary}
  if [ "$mode" != rehearsal ]; then
    load_config
    use_cluster primary
  fi
  # Asked from inside an API pod, with the operator token it already holds.
  kubectl exec -i -n "$NS" deploy/cp-control-plane-api -c api -- python - <<'PY'
import json, os, urllib.request

def get(path):
    req = urllib.request.Request("http://127.0.0.1:8080" + path,
                                 headers={"Authorization": "Bearer " + os.environ["CP_ADMIN_TOKEN"]})
    return json.load(urllib.request.urlopen(req, timeout=10))

av = get("/v1/platform/availability")
rec = get("/v1/platform/recovery-tests")["record"]
print(f"## Availability, {av['region']}, {av['month']}\n")
print("| Class | Requests | Availability | Target | Met | Error budget left |")
print("|---|---|---|---|---|---|")
for cls, v in av["classes"].items():
    print(f"| {cls} | {v['requests']} | {v['availability'] * 100:.3f}% | {v['target'] * 100:.1f}% | "
          f"{'yes' if v['met'] else 'NO'} | {v['error_budget_remaining_minutes']:.0f} of {v['error_budget_minutes']:.0f} min |")
if av.get("note"):
    print(f"\n{av['note']}")
print("\n## Recovery drills\n")
for name, s in rec["scenarios"].items():
    print(f"- {name}: {'passed ' + s['last_pass'][:10] if s['last_pass'] else 'not run'}{'' if s['current'] else ' (not current)'}")
print(f"\nLaunch ready: {'yes' if rec['launch_ready'] else 'no'}")
PY
}

# psql on the control plane's own store, from inside an API pod with its credentials (runbooks).
store_sql() {
  local mode=${1:-primary} query=${2:-}
  if [ "$mode" != rehearsal ]; then
    load_config
    use_cluster "$mode"
  fi
  local tty=(-i)
  [ -t 0 ] && [ -z "$query" ] && tty=(-it)
  kubectl exec "${tty[@]}" -n "$NS" deploy/cp-control-plane-api -c api -- \
    sh -c 'exec psql "$(printf %s "$CP_DATABASE_URL" | sed "s/+psycopg//")" "$@"' psql ${query:+-c "$query"}
}

# What a failed deploy or monitoring check needs to be understood (the staging workflow runs it when
# a job fails): controller errors, each controller replica's pass record, pods and recent events.
# Error lines only: request logs and credentials aren't printed.
diagnose() {
  local mode=${1:-primary}
  if [ "$mode" != rehearsal ]; then
    load_config
    use_cluster "$mode"
  fi
  log "pods"
  kubectl get pods -n "$NS" -o wide || true
  log "controller errors in the last hour (each replica, and its previous run if it restarted)"
  local pod
  for pod in $(kubectl get pods -n "$NS" -l app.kubernetes.io/component=controller -o name 2>/dev/null); do
    echo "--- $pod"
    { kubectl logs -n "$NS" "$pod" --since=1h --previous 2>/dev/null; kubectl logs -n "$NS" "$pod" --since=1h 2>/dev/null; } \
      | grep -E -A25 'Traceback|ERROR|Exception|failed' | grep -v -i -E 'password|token|secret' | tail -n 150 || true
  done
  log "controller heartbeats"
  store_sql "$mode" "select replica, role, passes, failures, last_pass_at, last_pass_s from controller_heartbeats order by last_pass_at desc limit 10" || true
  log "recent warning events"
  kubectl get events -n "$NS" --field-selector type=Warning --sort-by=.lastTimestamp 2>/dev/null | tail -n 20 || true
}

proxy() {
  load_config
  use_cluster "${1:-primary}"
  log "API at http://localhost:8080 (console: /console) — Ctrl-C to stop"
  kubectl port-forward -n "$NS" svc/cp-control-plane 8080:8080
}

cmd="${1:-}"; shift || true
image=""; inject=""; query=""
while [ $# -gt 0 ]; do
  case "$1" in
    --image) image="$2"; shift 2 ;;
    --inject) inject=--inject; shift ;;
    -c) query="$2"; shift 2 ;;
    --as-writer) AS_WRITER=1; shift ;;
    *) arg="$1"; shift ;;
  esac
done
case "$cmd" in
  primary|recovery|rehearsal) deploy "$cmd" "$image" ;;
  verify) verify "${arg:-primary}" ;;
  demo) demo "${arg:-primary}" ;;
  tokens) tokens "${arg:-primary}" ;;
  operator-token) operator_token "${arg:-primary}" ;;
  console-service) console_service "${arg:-install}" ;;
  diagnose) diagnose "${arg:-primary}" ;;
  proxy) proxy "${arg:-primary}" ;;
  report) report "${arg:-primary}" ;;
  alerts-check) alerts_check "${arg:-primary}" "${inject:-}" ;;
  sql) store_sql "${arg:-primary}" "${query:-}" ;;
  *) sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
