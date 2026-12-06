#!/usr/bin/env bash
# Stop paying for staging: pause it (resumable in minutes) or destroy it (close to zero).
#
#   deploy/aws/shutdown.sh status                 what is running in both regions, and roughly what it costs;
#                                                 after a destroy, anything still left behind
#   deploy/aws/shutdown.sh pause                  nodes to zero, load balancers deleted, the stores stopped
#   deploy/aws/shutdown.sh resume                 nodes and stores back; then run the staging workflow
#   deploy/aws/shutdown.sh destroy [--keep-backups] [--yes]
#                                                 delete everything Terraform made in both regions,
#                                                 after removing what Kubernetes made (load balancers,
#                                                 disks), then list anything left behind (with how to
#                                                 remove each) and fail if there is any
#
# What each leaves running:
#   pause   ~ $215/month: the two EKS control planes and two NAT gateways keep charging (AWS has no
#           "stop" for them), plus disks and backups, and with enable_valkey the two ElastiCache
#           Valkey nodes (~$19/month; they can't be stopped either). RDS starts itself again after 7 days: run
#           pause again then, or destroy. CloudFront stays (it costs nothing idle; it answers 502
#           until the next deploy), and so does WAF (~$10/month). The mail relay is scaled to zero
#           (the next deploy starts it); an SES identity costs nothing.
#   destroy ~ $0-5/month: the Terraform state bucket, its lock table, the CI role and the account's
#           CloudTrail trail (bootstrap/), plus the backup buckets with --keep-backups. Recreate
#           with terraform apply and the staging workflow (about 30 minutes). terraform destroy
#           disables CloudFront, then deletes it, with its WAF: about 15 minutes of the run. The
#           credentials secret is only scheduled for deletion (a 7-day recovery window): an apply
#           within those 7 days needs it restored or deleted for good first (printed at the end).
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
# Without a deploy config (destroyed, or never applied) the regions and clusters are Terraform's
# defaults (terraform/staging/variables.tf), or CP_PRIMARY_REGION / CP_RECOVERY_REGION.
default_region() { [ "$1" = primary ] && echo "${CP_PRIMARY_REGION:-us-east-1}" || echo "${CP_RECOVERY_REGION:-us-east-2}"; }
default_cluster() { [ "$1" = primary ] && echo "cp-$ENV_NAME-${CP_PRIMARY_SHORT:-use1}" || echo "cp-$ENV_NAME-${CP_RECOVERY_SHORT:-use2}"; }
region_of() { if have_config; then cfg "c['regions']['$1']['region']"; else default_region "$1"; fi; }
cluster_of() { if have_config; then cfg "c['regions']['$1']['cluster']"; else default_cluster "$1"; fi; }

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
      # Strata Cache's TLS proxy owns a Network Load Balancer (deploy.sh strata_cache): it goes too,
      # and the next deploy makes it again. The cache keeps its keys (append-only file on its volume).
      kubectl delete deployment,service -n cp-cache cache-proxy --ignore-not-found --wait=true --timeout=5m >/dev/null 2>&1 \
        || warn "$slot: couldn't delete Strata Cache's proxy; check the load balancers in $r"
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
  # Strata Cache (deploy.sh strata_cache): its proxy's load balancer, then the cache and its disk.
  kubectl delete service -n cp-cache cache-proxy --ignore-not-found --wait=true --timeout=10m >/dev/null 2>&1 || true
  kubectl delete namespace cp-cache --ignore-not-found --wait=true --timeout=10m >/dev/null 2>&1 || true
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
  # The buckets and their settings only: the IAM policy that reads them has a fixed name, so a kept
  # policy would stop the next apply (EntityAlreadyExists). Destroy deletes it; apply recreates it.
  local addr
  for addr in $(terraform -chdir="$TF_DIR" state list 2>/dev/null | grep -E '\.aws_s3_bucket[a-z_]*\.engine_backups$' || true); do
    terraform -chdir="$TF_DIR" state rm "$addr" >/dev/null
    echo "  kept: $addr"
  done
}

# Everything that still bills after a destroy, in both regions, each with the command that removes
# it. Prints nothing but a summary when there is none; returns 1 when there is any. The order is the
# order to remove them in: node groups and their Auto Scaling groups first (they start instances
# again), then the instances, the clusters, and the network's NAT gateways and addresses.
leftovers() {
  log "checking for anything left behind"
  local found=0
  ids() { tr '\t' '\n' | sed '/^$/d; /^None$/d' | sort -u; }
  left() {  # left <slot> <what> <id> <how to remove it>
    warn "$1 ($r): $2 $3 is still there"
    printf '      remove: %s\n' "$4" >&2
    found=1
  }
  for slot in "${SLOTS[@]}"; do
    local r cl id
    r="$(region_of "$slot")"; cl="$(cluster_of "$slot")"
    local status ngs asgs inst lbs vols nats eips dbs
    status="$(aws eks describe-cluster --region "$r" --name "$cl" --query cluster.status --output text 2>/dev/null || true)"
    ngs="$(aws eks list-nodegroups --region "$r" --cluster-name "$cl" --query 'nodegroups[]' --output text 2>/dev/null | ids || true)"
    # A managed node group's Auto Scaling group (eks-<group>-<id>) keeps starting nodes until it goes.
    asgs="$(aws autoscaling describe-auto-scaling-groups --region "$r" --filters "Name=tag:eks:cluster-name,Values=$cl" \
      --query "AutoScalingGroups[?starts_with(AutoScalingGroupName, 'eks-')].AutoScalingGroupName" --output text 2>/dev/null | ids || true)"
    # Nodes, however they are tagged: by EKS, by Kubernetes, or by the node security group's name.
    inst="$({ aws ec2 describe-instances --region "$r" --filters "Name=tag:eks:cluster-name,Values=$cl" \
                "Name=instance-state-name,Values=pending,running,stopping,stopped" --query 'Reservations[].Instances[].InstanceId' --output text 2>/dev/null
              aws ec2 describe-instances --region "$r" --filters "Name=tag-key,Values=kubernetes.io/cluster/$cl" \
                "Name=instance-state-name,Values=pending,running,stopping,stopped" --query 'Reservations[].Instances[].InstanceId' --output text 2>/dev/null
              aws ec2 describe-instances --region "$r" --filters "Name=instance.group-name,Values=cp-$ENV_NAME-*" \
                "Name=instance-state-name,Values=pending,running,stopping,stopped" --query 'Reservations[].Instances[].InstanceId' --output text 2>/dev/null
            } | ids || true)"
    lbs="$(aws elbv2 describe-load-balancers --region "$r" --query \
      "LoadBalancers[?contains(LoadBalancerName, 'k8s-') || starts_with(LoadBalancerName, 'cp-')].LoadBalancerArn" --output text 2>/dev/null | ids || true)"
    vols="$({ aws ec2 describe-volumes --region "$r" --filters "Name=status,Values=available" "Name=tag-key,Values=kubernetes.io/cluster/$cl" \
                --query 'Volumes[].VolumeId' --output text 2>/dev/null
              aws ec2 describe-volumes --region "$r" --filters "Name=status,Values=available" "Name=tag:eks:cluster-name,Values=$cl" \
                --query 'Volumes[].VolumeId' --output text 2>/dev/null
              aws ec2 describe-volumes --region "$r" --filters "Name=status,Values=available" "Name=tag-key,Values=kubernetes.io/created-for/pvc/name" \
                --query 'Volumes[].VolumeId' --output text 2>/dev/null
            } | ids || true)"
    nats="$(aws ec2 describe-nat-gateways --region "$r" --filter "Name=state,Values=pending,available,deleting,failed" \
      "Name=tag:Name,Values=cp-$ENV_NAME*" --query 'NatGateways[].NatGatewayId' --output text 2>/dev/null | ids || true)"
    eips="$(aws ec2 describe-addresses --region "$r" --query 'Addresses[?AssociationId==null].AllocationId' --output text 2>/dev/null | ids || true)"
    dbs="$(aws rds describe-db-instances --region "$r" \
      --query "DBInstances[?starts_with(DBInstanceIdentifier, 'cp-$ENV_NAME')].DBInstanceIdentifier" --output text 2>/dev/null | ids || true)"
    for id in $ngs; do
      left "$slot" "EKS node group" "$id" "aws eks delete-nodegroup --region $r --cluster-name $cl --nodegroup-name $id (then wait: aws eks wait nodegroup-deleted --region $r --cluster-name $cl --nodegroup-name $id)"
    done
    for id in $asgs; do
      left "$slot" "Auto Scaling group" "$id" "aws autoscaling delete-auto-scaling-group --region $r --auto-scaling-group-name $id --force-delete (EC2 console → Auto Scaling groups → $id → Delete)"
    done
    for id in $inst; do
      left "$slot" "EC2 instance" "$id" "aws ec2 terminate-instances --region $r --instance-ids $id (after its Auto Scaling group is gone, or it starts another; EC2 console → Instances → $id → Instance state → Terminate)"
    done
    case "$status" in ""|None) ;; *)
      left "$slot" "EKS cluster" "$cl ($status)" "aws eks delete-cluster --region $r --name $cl (after its node groups)" ;;
    esac
    for id in $lbs; do
      left "$slot" "load balancer" "$id" "aws elbv2 delete-load-balancer --region $r --load-balancer-arn $id"
    done
    for id in $dbs; do
      left "$slot" "RDS instance" "$id" "aws rds delete-db-instance --region $r --db-instance-identifier $id --skip-final-snapshot --delete-automated-backups"
    done
    for id in $vols; do
      left "$slot" "unattached disk" "$id" "aws ec2 delete-volume --region $r --volume-id $id"
    done
    for id in $nats; do
      left "$slot" "NAT gateway" "$id" "aws ec2 delete-nat-gateway --region $r --nat-gateway-id $id (one in state deleting is going: check again in a few minutes)"
    done
    for id in $eips; do
      left "$slot" "unattached Elastic IP" "$id" "aws ec2 release-address --region $r --allocation-id $id (after its NAT gateway is deleted)"
    done
  done
  local cfs r=global
  cfs=$(aws cloudfront list-distributions --query "DistributionList.Items[?Comment=='cp-$ENV_NAME'].Id" \
    --output text 2>/dev/null | ids || true)
  for id in $cfs; do
    left edge "CloudFront distribution" "$id" "disable it, wait until Deployed, then delete it: CloudFront console → Distributions → $id → Disable, then Delete (or: aws cloudfront get-distribution-config --id $id, set Enabled false, update-distribution --if-match <ETag>, then delete-distribution --id $id --if-match <new ETag>)"
  done
  if [ "$found" = 0 ]; then
    log "nothing left behind. What remains: the Terraform state bucket, lock table, CI role and CloudTrail trail (bootstrap/)."
    return 0
  fi
  warn "the resources above still bill: remove them (in that order) with the commands shown, or in the AWS console"
  return 1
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
  local rc=0
  leftovers || rc=$?
  log "This machine (if it's an EC2 instance) still bills while running: stop it from the EC2 console."
  [ "$rc" = 0 ] || die "terraform destroy finished, but the resources listed above are still there (and billing)"
  log "destroyed. To bring staging back: terraform apply in $TF_DIR, then the staging workflow."
  # The credentials secrets have a 7-day recovery window: their names stay taken until it ends, and
  # an apply before then fails ("already scheduled for deletion"). Nothing is deleted for good here;
  # the operator chooses (deploy/aws/README.md, "Tear down").
  local sr
  sr="$(region_of primary)"
  log "The credentials secret cp-$ENV_NAME/control-plane (and cp-$ENV_NAME/mail-*, if mail was on) can be restored for 7 days."
  printf '      to apply again within 7 days, either keep the old values:\n' >&2
  printf '        aws secretsmanager restore-secret --region %s --secret-id cp-%s/control-plane, then terraform import (README, Tear down)\n' "$sr" "$ENV_NAME" >&2
  printf '      or delete it for good, deliberately:\n' >&2
  printf '        aws secretsmanager delete-secret --region %s --secret-id cp-%s/control-plane --force-delete-without-recovery\n' "$sr" "$ENV_NAME" >&2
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
  status)
    load_config
    if have_config; then
      status
    else
      # After a destroy (or before the first apply) there is no deploy config: say so, and still
      # look for anything a destroy left behind.
      log "$ENV_NAME is not deployed (destroyed or never applied): no deploy config in SSM (/cp-$ENV_NAME/deploy-config, $CONFIG_REGION)"
      leftovers || true
    fi ;;
  pause|resume)
    load_config; have_config || die "$ENV_NAME is not deployed (destroyed or never applied): nothing to $cmd"
    "$cmd" ;;
  destroy) load_config; destroy ;;
  *) sed -n '2,26p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
