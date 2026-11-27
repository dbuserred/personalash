#!/usr/bin/env bash
# Stop paying for staging: pause it (resumable in minutes) or destroy it (close to zero).
#
#   deploy/aws/shutdown.sh status                 what is running in both regions, and roughly what it costs
#   deploy/aws/shutdown.sh pause                  nodes to zero, load balancers deleted, the stores stopped
#   deploy/aws/shutdown.sh resume                 nodes and stores back; then run the staging workflow
#   deploy/aws/shutdown.sh destroy [--keep-backups] [--yes]
#                                                 delete everything Terraform made in both regions,
#                                                 after removing what Kubernetes made (load balancers,
#                                                 disks), then list anything left behind
#
# What each leaves running:
#   pause   ~ $215/month: the two EKS control planes and two NAT gateways keep charging (AWS has no
#           "stop" for them), plus disks and backups, and with enable_valkey the two ElastiCache
#           Valkey nodes (~$19/month; they can't be stopped either). RDS starts itself again after 7 days: run
#           pause again then, or destroy. CloudFront stays (it costs nothing idle; it answers 502
#           until the next deploy), and so does WAF (~$10/month). The mail relay is scaled to zero
#           (the next deploy starts it); an SES identity costs nothing.
#   destroy ~ $0-2/month: the Terraform state bucket, its lock table and the CI role (bootstrap/),
#           plus the backup buckets with --keep-backups. Recreate with terraform apply and the
#           staging workflow (about 30 minutes). terraform destroy disables CloudFront, then
#           deletes it, with its WAF: about 15 minutes of the run.
#
# Needs the AWS CLI with credentials (the operator's), kubectl, helm and terraform. Nothing is
# deleted without a typed confirmation (or --yes).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TF_DIR="${CP_TF_DIR:-$ROOT/deploy/aws/terraform/staging}"
ENV_NAME="${CP_ENV:-staging}"
CONFIG_REGION="${CP_CONFIG_REGION:-us-east-1}"
NS=cp
SLOTS=(primary recovery)

log() { printf '\033[1m==> %s\033[0m\n' "$*"; }
warn() { printf '\033[33m!!  %s\033[0m\n' "$*" >&2; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

cfg() { python3 -c "import json,sys; c=json.load(open(sys.argv[1])); print($1)" "$CFG_FILE"; }

load_config() {
  CFG_FILE="$(mktemp)"
  if ! aws ssm get-parameter --region "$CONFIG_REGION" --name "/cp-$ENV_NAME/deploy-config" \
      --query Parameter.Value --output text >"$CFG_FILE" 2>/dev/null; then
    rm -f "$CFG_FILE"; CFG_FILE=""
  fi
}
have_config() { [ -n "${CFG_FILE:-}" ]; }
region_of() { cfg "c['regions']['$1']['region']"; }
cluster_of() { cfg "c['regions']['$1']['cluster']"; }

use_cluster() {  # use_cluster <slot>: false when the cluster is gone or unreachable
  aws eks update-kubeconfig --region "$(region_of "$1")" --name "$(cluster_of "$1")" \
    --alias "cp-$ENV_NAME-$1" >/dev/null 2>&1 && kubectl config use-context "cp-$ENV_NAME-$1" >/dev/null
}

confirm() {  # confirm <phrase>
  [ -n "${YES:-}" ] && return 0
  local got
  printf 'Type "%s" to continue: ' "$1" >&2
  read -r got || true
  [ "$got" = "$1" ] || die "not confirmed; nothing was changed"
}

nodegroups() {  # nodegroups <slot>
  aws eks list-nodegroups --region "$(region_of "$1")" --cluster-name "$(cluster_of "$1")" \
    --query 'nodegroups[]' --output text 2>/dev/null | tr '\t' '\n' | sed '/^$/d' || true
}

stores() {  # stores <slot>: this environment's RDS instances in that region
  aws rds describe-db-instances --region "$(region_of "$1")" \
    --query "DBInstances[?starts_with(DBInstanceIdentifier, 'cp-$ENV_NAME')].DBInstanceIdentifier" \
    --output text 2>/dev/null | tr '\t' '\n' | sed '/^$/d' || true
}

# ---- status: what is billing ---------------------------------------------------------------------

# Rough on-demand prices (us-east-1/2), per month. Good enough to see what dominates.
status() {
  local total=0
  add() { total=$(python3 -c "print(round($total + $1, 2))"); }
  for slot in "${SLOTS[@]}"; do
    local r; r="$(region_of "$slot")"
    log "$slot ($r)"
    local eks nodes nat lbs vols rds eips cache
    eks=$(aws eks describe-cluster --region "$r" --name "$(cluster_of "$slot")" --query cluster.status --output text 2>/dev/null || echo none)
    nodes=$(aws ec2 describe-instances --region "$r" --filters "Name=tag:eks:cluster-name,Values=$(cluster_of "$slot")" \
      "Name=instance-state-name,Values=running,pending" --query 'length(Reservations[].Instances[])' --output text 2>/dev/null || echo 0)
    nat=$(aws ec2 describe-nat-gateways --region "$r" --filter "Name=state,Values=available,pending" \
      "Name=tag:Name,Values=cp-$ENV_NAME*" --query 'length(NatGateways)' --output text 2>/dev/null || echo 0)
    lbs=$(aws elbv2 describe-load-balancers --region "$r" --query \
      "length(LoadBalancers[?contains(LoadBalancerName, 'k8s-') || starts_with(LoadBalancerName, 'cp-')])" --output text 2>/dev/null || echo 0)
    vols=$(aws ec2 describe-volumes --region "$r" --filters "Name=tag-key,Values=kubernetes.io/created-for/pvc/name" \
      --query 'sum(Volumes[].Size)' --output text 2>/dev/null || echo 0)
    rds=$(aws rds describe-db-instances --region "$r" --query \
      "DBInstances[?starts_with(DBInstanceIdentifier, 'cp-$ENV_NAME')].DBInstanceStatus" --output text 2>/dev/null || echo "")
    eips=$(aws ec2 describe-addresses --region "$r" --query 'length(Addresses[?AssociationId==null])' --output text 2>/dev/null || echo 0)
    # Shared limits (terraform/modules/region/valkey.tf): one cache.t4g.micro node per region.
    cache=$(aws elasticache describe-replication-groups --region "$r" --query \
      "length(ReplicationGroups[?starts_with(ReplicationGroupId, 'cp-$ENV_NAME')])" --output text 2>/dev/null || echo 0)
    num() { case "$1" in ''|None|*[!0-9]*) echo 0 ;; *) echo "$1" ;; esac; }
    nodes=$(num "$nodes"); nat=$(num "$nat"); lbs=$(num "$lbs"); vols=$(num "$vols"); eips=$(num "$eips")
    cache=$(num "$cache")
    printf '  %-28s %s\n' "EKS control plane" "$eks" "EC2 nodes running" "$nodes" "NAT gateways" "$nat" \
      "load balancers" "$lbs" "Kubernetes disks (GB)" "$vols" "RDS store" "${rds:-none}" "unattached Elastic IPs" "$eips" \
      "Valkey caches (ElastiCache)" "$cache"
    [ "$eks" = none ] || add 73
    add "$nodes * 73.6"
    add "$nat * 32.9"
    add "$lbs * 16.4"
    add "$vols * 0.08"
    case "$rds" in *available*|*starting*) add 47.5 ;; *stopped*) add 5 ;; esac
    add "$eips * 3.6"
    add "$cache * 9.3"  # cache.t4g.micro for Valkey, \$0.0128/hour
  done
  local cf_id cf_state waf
  cf_id="$(cfg "(c.get('cloudfront') or {}).get('distribution_id') or ''" 2>/dev/null || true)"
  if [ -n "$cf_id" ]; then
    waf="$(cfg "'yes' if (c.get('cloudfront') or {}).get('waf') else ''" 2>/dev/null || true)"
    cf_state=$(aws cloudfront get-distribution --id "$cf_id" --query Distribution.Status --output text 2>/dev/null || echo none)
    log "edge (global)"
    printf '  %-28s %s\n' "CloudFront $cf_id" "${cf_state:-none}" "WAF web ACL" "$([ -n "$waf" ] && echo "on" || echo off)"
    printf '  %s\n' "CloudFront bills per use: idle it is ~\$0 (free tier: 1 TB out and 10M requests a month)."
    # WAF: \$5 per web ACL, \$1 per rule (5), plus \$0.60 per million requests.
    [ -n "$waf" ] && [ "$cf_state" != none ] && add 10
  fi
  log "roughly \$$total/month, before data transfer, S3, EFS, KMS (\$1/key) and Secrets Manager (\$0.40/secret)"
}

# ---- pause / resume ------------------------------------------------------------------------------

pause() {
  log "pause: nodes to zero, load balancers deleted, stores stopped (both regions)"
  confirm "pause $ENV_NAME"
  for slot in "${SLOTS[@]}"; do
    local r; r="$(region_of "$slot")"
    if use_cluster "$slot"; then
      # The load balancer is made by Kubernetes, not Terraform: delete it while its controller runs.
      kubectl delete ingress -n "$NS" --all --ignore-not-found --wait=true --timeout=5m >/dev/null 2>&1 \
        || warn "$slot: couldn't delete the ingress; check the load balancers in $r"
      # The Postgres endpoint's poolers own Network Load Balancers (deploy.sh pg_endpoint): they go
      # too, and the next deploy makes them again (the controller rewrites the allow-lists).
      kubectl delete pooler.postgresql.cnpg.io -n "$NS" --all --ignore-not-found --wait=true --timeout=5m >/dev/null 2>&1 \
        || warn "$slot: couldn't delete the Postgres endpoint's poolers; check the load balancers in $r"
      # The mail relay (deploy.sh mail) stays stopped until the next deploy starts it again; mail
      # still waiting in Postfix's queue is lost with its pod.
      kubectl scale deployment -n "$NS" -l app.kubernetes.io/part-of=cp-mail --replicas=0 >/dev/null 2>&1 || true
    else
      warn "$slot: cluster unreachable; skipping Kubernetes"
    fi
    for ng in $(nodegroups "$slot"); do
      log "$slot: node group $ng -> 0"
      aws eks update-nodegroup-config --region "$r" --cluster-name "$(cluster_of "$slot")" --nodegroup-name "$ng" \
        --scaling-config minSize=0,maxSize=1,desiredSize=0 >/dev/null
    done
    for db in $(stores "$slot"); do
      log "$slot: stopping RDS $db (AWS starts it again after 7 days)"
      aws rds stop-db-instance --region "$r" --db-instance-identifier "$db" >/dev/null 2>&1 \
        || warn "$slot: $db didn't stop (already stopped, or a replica that can't be)"
    done
  done
  log "paused. The EKS control planes and NAT gateways still bill (~\$210/month for both regions)."
  log "ElastiCache Valkey (enable_valkey) has no stop either: ~\$19/month for both regions, until destroy."
  if [ -n "$(cfg "(c.get('cloudfront') or {}).get('distribution_id') or ''" 2>/dev/null || true)" ]; then
    log "CloudFront stays (~\$0 idle; it answers 502 until the next deploy), and WAF if on (~\$10/month)."
  fi
  log "resume:  deploy/aws/shutdown.sh resume, then run the staging workflow"
}

resume() {
  local min="${NODE_MIN:-3}" max="${NODE_MAX:-6}" desired="${NODE_DESIRED:-3}"
  log "resume: stores started, nodes back to $desired (min $min, max $max)"
  for slot in "${SLOTS[@]}"; do
    local r; r="$(region_of "$slot")"
    for db in $(stores "$slot"); do
      aws rds start-db-instance --region "$r" --db-instance-identifier "$db" >/dev/null 2>&1 || true
    done
    for ng in $(nodegroups "$slot"); do
      aws eks update-nodegroup-config --region "$r" --cluster-name "$(cluster_of "$slot")" --nodegroup-name "$ng" \
        --scaling-config "minSize=$min,maxSize=$max,desiredSize=$desired" >/dev/null
    done
  done
  log "nodes are starting (a few minutes). Then run the staging workflow: it recreates the load balancer."
}

# ---- destroy -------------------------------------------------------------------------------------

# What Kubernetes made in AWS has to go before its cluster: the load balancers (and their security
# groups) and the engine's disks. Deleting the cluster first would orphan them, still billing.
k8s_cleanup() {  # k8s_cleanup <slot>
  local slot=$1
  use_cluster "$slot" || { warn "$slot: cluster unreachable; Kubernetes-made resources are checked afterwards"; return 0; }
  log "$slot: deleting load balancers (ingress)"
  kubectl delete ingress -n "$NS" --all --ignore-not-found --wait=true --timeout=10m >/dev/null 2>&1 || true
  kubectl delete pooler.postgresql.cnpg.io -n "$NS" --all --ignore-not-found --wait=true --timeout=10m >/dev/null 2>&1 || true
  log "$slot: deleting the control plane, the engine and their disks"
  helm uninstall cp -n "$NS" --wait --timeout 10m >/dev/null 2>&1 || true
  # The mail relay and its secrets (deploy.sh mail). The SES identity and its DNS records are
  # Terraform's: terraform destroy below removes them (README, "Email").
  kubectl delete deployment,service,networkpolicy,configmap -n "$NS" -l app.kubernetes.io/part-of=cp-mail \
    --ignore-not-found --wait=true --timeout=5m >/dev/null 2>&1 || true
  kubectl delete secret -n "$NS" cp-mail-relay cp-mail-dkim --ignore-not-found >/dev/null 2>&1 || true
  kubectl delete cluster.postgresql.cnpg.io -n "$NS" --all --ignore-not-found --wait=true --timeout=10m >/dev/null 2>&1 || true
  kubectl delete pvc -n "$NS" --all --ignore-not-found --wait=true --timeout=10m >/dev/null 2>&1 || true
  kubectl delete pvc -n cp-monitoring --all --ignore-not-found --wait=true --timeout=5m >/dev/null 2>&1 || true
  helm uninstall aws-load-balancer-controller -n kube-system --wait >/dev/null 2>&1 || true
}

keep_backups() {
  log "keeping the engine backup buckets (removed from Terraform's state, so destroy leaves them)"
  local addr
  for addr in $(terraform -chdir="$TF_DIR" state list 2>/dev/null | grep 'engine_backups' || true); do
    terraform -chdir="$TF_DIR" state rm "$addr" >/dev/null
    echo "  kept: $addr"
  done
}

leftovers() {
  log "checking for anything left behind"
  local found=0
  for slot in "${SLOTS[@]}"; do
    local r cl; r="$(region_of "$slot")"; cl="$(cluster_of "$slot")"
    local lbs vols nats eips
    lbs=$(aws elbv2 describe-load-balancers --region "$r" --query "LoadBalancers[?contains(LoadBalancerName, 'k8s-')].LoadBalancerArn" --output text 2>/dev/null || true)
    vols=$(aws ec2 describe-volumes --region "$r" --filters "Name=tag:kubernetes.io/cluster/$cl,Values=owned" "Name=status,Values=available" \
      --query 'Volumes[].VolumeId' --output text 2>/dev/null || true)
    nats=$(aws ec2 describe-nat-gateways --region "$r" --filter "Name=state,Values=available" "Name=tag:Name,Values=cp-$ENV_NAME*" \
      --query 'NatGateways[].NatGatewayId' --output text 2>/dev/null || true)
    eips=$(aws ec2 describe-addresses --region "$r" --query 'Addresses[?AssociationId==null].AllocationId' --output text 2>/dev/null || true)
    for kind in "load balancer:$lbs" "unattached disk:$vols" "NAT gateway:$nats" "unattached Elastic IP:$eips"; do
      local what="${kind%%:*}" ids="${kind#*:}"
      for id in $ids; do warn "$slot ($r): $what $id is still there"; found=1; done
    done
  done
  local cfs
  cfs=$(aws cloudfront list-distributions --query "DistributionList.Items[?Comment=='cp-$ENV_NAME'].Id" \
    --output text 2>/dev/null || true)
  for id in $cfs; do
    case "$id" in None|"") continue ;; esac
    warn "CloudFront distribution $id is still there (disable it, wait until Deployed, then delete it)"; found=1
  done
  if [ "$found" = 0 ]; then
    log "nothing left behind. What remains: the Terraform state bucket, lock table and CI role (bootstrap/)."
  else
    warn "delete these in the AWS console (or with the AWS CLI) so they stop billing"
  fi
}

destroy() {
  command -v terraform >/dev/null || die "terraform is needed (the same one you ran apply with)"
  [ -d "$TF_DIR/.terraform" ] || die "run terraform init in $TF_DIR first (with the backend you used for apply)"
  warn "This deletes staging in BOTH regions: clusters, databases (customers' projects and the"
  warn "control plane's store), files, secrets and images. $([ -n "${KEEP_BACKUPS:-}" ] && echo "Engine backups are kept." || echo "Backups are deleted too (use --keep-backups to keep them).")"
  confirm "destroy $ENV_NAME"
  if have_config; then
    for slot in "${SLOTS[@]}"; do k8s_cleanup "$slot"; done
  else
    warn "no deploy config: clusters were already removed or never deployed"
  fi
  [ -z "${KEEP_BACKUPS:-}" ] || keep_backups
  log "terraform destroy (CloudFront, if on, is disabled and then deleted: allow about 15 minutes for it)"
  local tf=(-chdir="$TF_DIR" destroy -input=false)
  [ -n "${YES:-}" ] && tf+=(-auto-approve)
  [ -n "${TF_VAR_FILE:-}" ] && tf+=(-var-file="$TF_VAR_FILE")
  terraform "${tf[@]}"
  have_config && leftovers || true
  log "destroyed. To bring staging back: terraform apply in $TF_DIR, then the staging workflow."
  log "This machine (if it's an EC2 instance) still bills while running: stop it from the EC2 console."
}

cmd="${1:-}"; shift || true
YES=""; KEEP_BACKUPS=""
for a in "$@"; do
  case "$a" in
    --yes) YES=1 ;;
    --keep-backups) KEEP_BACKUPS=1 ;;
    *) die "unknown option $a" ;;
  esac
done
case "$cmd" in
  status|pause|resume)
    load_config; have_config || die "no deploy config in SSM (/cp-$ENV_NAME/deploy-config, $CONFIG_REGION): nothing deployed?"
    "$cmd" ;;
  destroy) load_config; destroy ;;
  *) sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
