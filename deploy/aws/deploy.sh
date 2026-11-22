#!/usr/bin/env bash
# Deploy the control plane to one staging region, or rehearse the same deployment on kind.
#
#   deploy/aws/deploy.sh primary   --image <repo:tag>   writer control plane, engine, test fixtures
#   deploy/aws/deploy.sh recovery  --image <repo:tag>   standby control plane, engine replica
#   deploy/aws/deploy.sh rehearsal                      the same on the current kubectl context (kind)
#   deploy/aws/deploy.sh verify    <primary|rehearsal>  run the guided tour in the cluster; fails on any failed check
#   deploy/aws/deploy.sh proxy     <primary|recovery>   port-forward the API to localhost:8080
#   deploy/aws/deploy.sh report    [primary|rehearsal]  this month's measured availability and drill record (markdown)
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

pg_url() {  # pg_url <driver> <user> <password> <host> <db>
  python3 -c "import sys,urllib.parse as u; d,usr,pw,h,db=sys.argv[1:]; print(f'{d}://{u.quote(usr,safe=\"\")}:{u.quote(pw,safe=\"\")}@{h}/{db}')" "$@"
}

# ---- the control plane -------------------------------------------------------------------------

# cp-secrets: the credentials each control plane gets. Which store URLs depends on its role.
control_plane_secret() {
  local mode=$1 eng_user eng_pw admin master db replica="" directory=""
  eng_user="$(secret_field engine-superuser username)"
  eng_pw="$(secret_field engine-superuser password)"
  if [ "$mode" = rehearsal ]; then
    admin="rehearsal-admin-token"
    master="$(python3 -c "import base64,os;print(base64.urlsafe_b64encode(os.urandom(32)).decode())")"
    kubectl get secret -n "$NS" cp-secrets >/dev/null 2>&1 && master="$(secret_field cp-secrets CP_MASTER_KEY)"
    db="$(pg_url postgresql+psycopg "$(secret_field store-app username)" "$(secret_field store-app password)" store-rw.$NS.svc:5432 cp)"
  else
    local creds region
    region="$(cfg "c['regions']['$mode']['region']")"
    creds="$(secret_json "$region")"
    field() { python3 -c "import json,sys; print(json.loads(sys.argv[1])[sys.argv[2]])" "$creds" "$1"; }
    admin="$(field CP_ADMIN_TOKEN)"
    master="$(field CP_MASTER_KEY)"
    directory="$(field DIRECTORY_URL)"
    if [ "$mode" = primary ]; then
      db="$(field PRIMARY_STORE_URL)"
      replica="$(field RECOVERY_STORE_URL)"
    else
      db="$(field RECOVERY_STORE_URL)"
    fi
  fi
  local args=(--from-literal=CP_ADMIN_TOKEN="$admin" --from-literal=CP_MASTER_KEY="$master"
              --from-literal=CP_DATABASE_URL="$db"
              --from-literal=CP_MERCURY_ADMIN_URL="$(pg_url postgresql "$eng_user" "$eng_pw" engine-rw.$NS.svc:5432 postgres)")
  [ -n "$replica" ] && args+=(--from-literal=CP_REPLICA_URL="$replica")
  [ -n "$directory" ] && args+=(--from-literal=CP_DIRECTORY_URL="$directory")
  kubectl create secret generic cp-secrets -n "$NS" "${args[@]}" --dry-run=client -o yaml | kubectl apply -f -
}

# The recovery region's store holds two databases: the replica (created with the instance) and the
# global directory. The primary reaches it over the VPC peering.
ensure_directory_db() {
  local image=$1 admin_url
  admin_url="$(python3 -c "import json,sys; print(json.loads(sys.argv[1])['RECOVERY_ADMIN_URL'])" "$(secret_json "$PRIMARY_REGION")")"
  log "directory database on the recovery store"
  kubectl delete pod -n "$NS" cp-dbinit --ignore-not-found >/dev/null
  kubectl run cp-dbinit -n "$NS" --rm -i --restart=Never --image="$image" --env="URL=$admin_url" \
    --command -- sh -c 'psql "$URL?sslmode=require" -tAc "SELECT datname FROM pg_database" | grep -qx cp_directory \
      || psql "$URL?sslmode=require" -c "CREATE DATABASE cp_directory"'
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
      values+=(-f "$HERE/values-staging-standby.yaml")
      # The standby serves the primary's region, from the recovery region.
      sets+=(--set-string "region=$PRIMARY_REGION" --set-string "config.CP_RECOVERY_REGION=$RECOVERY_REGION"
             --set-string "config.CP_WRITER_REGION=$PRIMARY_REGION") ;;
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
  control_plane "$mode" "$image"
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
  local mode=${1:-primary} image pull=IfNotPresent
  if [ "$mode" != rehearsal ]; then
    load_config
    use_cluster primary
  fi
  image="$(kubectl get deploy -n "$NS" cp-control-plane-api -o jsonpath='{.spec.template.spec.containers[0].image}')"
  [ "$mode" = rehearsal ] && pull=Never
  log "verification tour against $(kubectl config current-context)"
  kubectl create configmap tour -n "$NS" --from-file=tour.py="$ROOT/demo/tour.py" --dry-run=client -o yaml | kubectl apply -f -
  kubectl delete job -n "$NS" tour --ignore-not-found
  sed "s#__IMAGE__#$image#; s#__PULL__#$pull#" "$HERE/k8s/tour-job.yaml" | kubectl apply -n "$NS" -f -
  # The tour waits for real key checks (60 s in staging), so allow it time.
  local status=""
  for _ in $(seq 180); do
    status="$(kubectl get job -n "$NS" tour -o jsonpath='{.status.conditions[?(@.status=="True")].type}' 2>/dev/null || true)"
    case "$status" in *Complete*|*Failed*) break ;; esac
    sleep 5
  done
  kubectl logs -n "$NS" job/tour --tail=-1 || true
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

proxy() {
  load_config
  use_cluster "${1:-primary}"
  log "API at http://localhost:8080 (console: /console) — Ctrl-C to stop"
  kubectl port-forward -n "$NS" svc/cp-control-plane 8080:8080
}

cmd="${1:-}"; shift || true
image=""
while [ $# -gt 0 ]; do
  case "$1" in
    --image) image="$2"; shift 2 ;;
    *) arg="$1"; shift ;;
  esac
done
case "$cmd" in
  primary|recovery|rehearsal) deploy "$cmd" "$image" ;;
  verify) verify "${arg:-primary}" ;;
  proxy) proxy "${arg:-primary}" ;;
  report) report "${arg:-primary}" ;;
  *) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
