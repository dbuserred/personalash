#!/usr/bin/env bash
# Deploy the control plane to one staging region, or rehearse the same deployment on kind.
#
#   deploy/aws/deploy.sh primary   --image <repo:tag>   us-east-1: control plane, engine (and test fixtures
#   deploy/aws/deploy.sh recovery  --image <repo:tag>   us-east-2   in whichever region writes; see topology)
#                                  [--as-writer]        emergency failover: the recovery region writes from now on
#   deploy/aws/deploy.sh switchover <primary|recovery> --image <tag>   planned, nothing lost: that region writes
#                                   (failover = switchover recovery, failback = switchover primary)
#   deploy/aws/deploy.sh topology                       which region writes, which is the standby
#   deploy/aws/deploy.sh switchover-unlock              after finishing a switchover that stopped part-way
#   deploy/aws/deploy.sh reseed-standby --image <tag>   after an emergency failover: rebuild the standby's store
#   deploy/aws/deploy.sh rehearsal                      the same on the current kubectl context (kind)
#   deploy/aws/deploy.sh verify    <primary|rehearsal>  run the guided tour in the cluster; fails on any failed check
#   deploy/aws/deploy.sh demo      [primary|rehearsal]  the same tour for a live audience: pauses before each
#                                                       chapter, no operator token printed (docs/demo-script.md)
#   deploy/aws/deploy.sh tokens    [primary|rehearsal]  the console tokens the last tour printed
#   deploy/aws/deploy.sh operator-token [primary|rehearsal]  the platform operator token (off-screen only)
#   deploy/aws/deploy.sh console-service <install|remove|status>
#                                   keep the console reachable on this machine's port 8080 (systemd)
#   deploy/aws/deploy.sh proxy     [primary|recovery]   port-forward the API to localhost:8080 (default: the writer)
#   deploy/aws/deploy.sh report    [primary|rehearsal]  this month's measured availability and drill record (markdown)
#   deploy/aws/deploy.sh alerts-check <primary|recovery|rehearsal> [--inject]
#                                   monitoring works: targets up, rules loaded, nothing firing;
#                                   --inject also stops the controller until its alert fires
#   deploy/aws/deploy.sh sql       <primary|recovery|rehearsal> [-c "SQL"]   psql on the control plane's store
#   deploy/aws/deploy.sh diagnose  <primary|recovery|rehearsal>  controller errors, heartbeats, pods, warning events
#   deploy/aws/deploy.sh retry-operation <op_…>        retry a failed operation from the step that failed
#   deploy/aws/deploy.sh wipe-projects [rehearsal] [--include-legal-hold] [--yes] [--purge-engine-backups]
#                                   staging only: delete EVERY project in every organization, with its
#                                   databases, branches and backups (accounts and organizations stay);
#                                   shows the list, then asks you to type "wipe staging";
#                                   --purge-engine-backups then also empties the engine's S3 archives
#                                   of older data (asks again: "purge backups staging")
#   deploy/aws/deploy.sh assistant-key [both|remove]    set Strata's AI assistant key (asked for, hidden)
#   deploy/aws/deploy.sh url       [primary|recovery]   the public address: https://<dXXXX>.cloudfront.net, your own
#                                                       domain, or the load balancer's (default: the writer)
#   deploy/aws/deploy.sh cloudfront                     point CloudFront at the writer's load balancer (every
#                                                       deploy of the writer does this; to re-run by hand)
#   deploy/aws/deploy.sh datasets  [--image <tag>]      build Strata's shared sample datasets (Iceberg, S3) once in
#                                                       the region that writes, then mirror them in both regions
#   deploy/aws/deploy.sh mail <capture|relay|direct|off> [both|primary|recovery|rehearsal]
#                                   Strata's outbound email (README, "Email"): capture = Mailpit catches
#                                   every email; relay = Postfix through Amazon SES; direct = Postfix to
#                                   recipients' servers (advanced); off = none. Deploys keep the mode.
#   deploy/aws/deploy.sh mail status [primary|recovery]  mode, queue, last delivery errors, SES quota
#   deploy/aws/deploy.sh mail ui     [primary|recovery]  Mailpit's inbox at http://localhost:8025 (port-forward)
#   deploy/aws/deploy.sh mail check  [relay|direct] [primary|recovery]  what is still missing (DNS, AWS)
#   deploy/aws/deploy.sh capacity <start|status|report|stop> [--fleet-steps …] [--activity-steps …]
#                                   staging only: find the control plane's limits on this hardware: a
#                                   separate control plane (namespace cp-capacity, database cp_capacity on
#                                   the store) under the real-world workload, growing until a budget is
#                                   missed (loadtest/README.md, "Capacity test"); stop deletes both
#   deploy/aws/deploy.sh rotate    [both|primary|recovery]  after a secret changed in Secrets Manager: sync
#                                   cp-secrets now (External Secrets Operator) and restart the control plane
#   deploy/aws/deploy.sh restore-drill [primary|recovery] [--store]
#                                   restore the engine's newest backup into a throwaway cluster, check its
#                                   canary, delete it, record the RTO (weekly by itself, in the writer);
#                                   --store also restores the control plane's RDS store to a throwaway
#                                   instance and checks it (operator credentials; docs/runbooks/restore-drills.md)
#   deploy/aws/deploy.sh isolation-canary [primary|rehearsal] [run|setup]
#                                   the tenant isolation canary (docs/runbooks/isolation-breach.md): run it now
#                                   and fail on any breach; setup makes or repairs its two canary tenants and
#                                   their credentials (every deploy of the writer does it too)
#   deploy/aws/deploy.sh policies [install|report|selftest|remove] [primary|recovery|rehearsal] [--strict]
#                                   the admission policies (Kyverno; README, "Admission policies"): every deploy
#                                   installs them (CP_POLICY_MODE: Audit by default in staging, Enforce in CI's
#                                   rehearsal); report lists what they found (--strict: exit 1 on any);
#                                   selftest checks Enforce refuses what it should; remove is the emergency stop
#   deploy/aws/deploy.sh sign --image <tag>@<digest> [--sbom <cyclonedx.json>]
#                                   staging workflow: sign the image keyless in both regions' ECR, with provenance
#   deploy/aws/deploy.sh pg-read-check [primary|recovery|rehearsal]
#                                   the Postgres endpoint's read pooler (CP_PG_READ_POOLER) end to end in the
#                                   cluster: type ro, same rules and TLS, reads from a replica, writes refused
#   deploy/aws/deploy.sh sandbox-check [primary|recovery|rehearsal]
#                                   the sandbox workers end to end (gVisor where the chart asks for it)
#   deploy/aws/deploy.sh netpol-check [primary|recovery]
#                                   with NetworkPolicies enforced (README, "Turning on NetworkPolicy enforcement"):
#                                   staging's flows work (ALB, NLBs, engine, Prometheus, ESO, RDS, Valkey) and
#                                   isolation holds; before enforcement, a baseline (isolation shows OPEN)
#   deploy/aws/deploy.sh efs-imds-check [primary|recovery]
#                                   between the two phases of README, "EFS and the metadata service": every
#                                   EFS mount has tls and iam, every AWS caller off the host network its own
#                                   role; says which phase is in effect, and fails on what phase 2 would break
#   deploy/aws/deploy.sh node-swap <primary|recovery>
#                                   phase 2's hop limit: every pod from the old node group to 'hardened', one
#                                   node at a time (the engine's primary switched over first); then
#                                   legacy_node_group = false removes the old nodes
#   deploy/aws/deploy.sh phase2     all of phase 2 from the operator machine: Terraform (each plan checked
#                                   first), node-swap in both regions, the checks, Terraform again
#
# The tour, tokens, operator-token, report and console-service always use the region that writes.
#
# Needs kubectl, helm, python3; for staging also the AWS CLI with credentials (the deploy role,
# or an operator's), and the deploy config Terraform wrote to SSM (/cp-<env>/deploy-config).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
HERE="$ROOT/deploy/aws"
CHART="$ROOT/deploy/helm/control-plane"
ENV_NAME="${CP_ENV:-staging}"
CONFIG_REGION="${CP_CONFIG_REGION:-us-east-1}"   # where to read the deploy config from (it is in both)
# Charts and images are pinned here; Renovate proposes updates once they are two weeks old
# (renovate.json reads the "# renovate:" comments and the *_IMAGE pins).
# CloudNativePG: chart 0.29.2 (2026-11-17), operator 1.30.2 (CNPG_OPERATOR_IMAGE below) and its
# PgBouncer (deploy/aws/pg_endpoint.py PGBOUNCER_IMAGE) move together, one minor at a time or by
# the upgrade runbook (docs/runbooks/cnpg-upgrade.md); a bump is rehearsed in place by
# .github/workflows/cnpg-upgrade.yml from the pins in deploy/ci/cnpg-upgrade-from.env.
# renovate: datasource=helm registryUrl=https://cloudnative-pg.github.io/charts depName=cloudnative-pg
CNPG_CHART_VERSION="${CNPG_CHART_VERSION:-0.29.2}"
CNPG_CHART_SHA256="${CNPG_CHART_SHA256-9df3f074ecaa8af10277ad155899470618ea9a565d7c7c48187bdc7887655960}"  # the .tgz's SHA-256 (fetch_chart); update it with the version. Set empty, a chart is unpinned (a warning)
ENGINE_IMAGE="${ENGINE_IMAGE:-ghcr.io/cloudnative-pg/postgresql:17.12-system-trixie@sha256:3ff66fa8a4f0debce875b8c5d58d6ce7c3218736a976f70d9dd658ffa81698cc}"  # by digest (admission policies); major 17: not newer than the image's pg_dump; "system" has barman-cloud for backups, and pgvector
# renovate: datasource=helm registryUrl=https://aws.github.io/eks-charts depName=aws-load-balancer-controller
LBC_CHART_VERSION="${LBC_CHART_VERSION:-1.13.0}"  # eks/aws-load-balancer-controller
LBC_CHART_SHA256="${LBC_CHART_SHA256-fb73e7ef946419f571ae4bc8b2d15b775e29c9546e638190b2f82ef380404ae6}"
# Outbound email (deploy/aws/mail.py): pinned by tag and digest.
MAILPIT_IMAGE="${MAILPIT_IMAGE:-axllent/mailpit:v1.34.0@sha256:23a2ef85bc50853ab3093645d1d64679afd8887e89da5e48a88940c172591a4e}"
POSTFIX_IMAGE="${POSTFIX_IMAGE:-boky/postfix:v5.2.1-alpine@sha256:f88cc3667ca4f48e0f96edc63fb1689b8f47430724b383938908449d17aa060b}"
export MAILPIT_IMAGE POSTFIX_IMAGE
# External Secrets Operator (staging; terraform/staging/external_secrets.tf): chart 2.15.0 and its
# image, released 2026-11-10, pinned by tag and digest.
# renovate: datasource=helm registryUrl=https://charts.external-secrets.io depName=external-secrets
ESO_CHART_VERSION="${ESO_CHART_VERSION:-2.15.0}"
ESO_CHART_SHA256="${ESO_CHART_SHA256-ed94d41cc67e392ea45e370345eb491b0fdc21387f1aaaefcf8e2e6c85089e1d}"
ESO_IMAGE="${ESO_IMAGE:-ghcr.io/external-secrets/external-secrets:v2.15.0@sha256:6888f243e5f8f7592c6d7fae2a5547c9e33531441b47b53807b9093b25a00e31}"
# ---- admission policies: pins (deploy/aws/policies/, policies() below) ----------------------------
# The CloudNativePG operator's own image, by digest (the admission policies admit third-party images
# by digest only): the chart's appVersion, so update it with CNPG_CHART_VERSION. 1.30.2, the
# multi-arch index (2026-11-17).
CNPG_OPERATOR_IMAGE="${CNPG_OPERATOR_IMAGE:-ghcr.io/cloudnative-pg/cloudnative-pg:1.30.2@sha256:f96f6be3d81ec93819b443c665c575c609342fca840df90d4d87dae314a5b913}"
# Kyverno 1.19.2 (chart 3.9.2, released 2026-10-21); its images are in policies/kyverno-values.yaml.
# renovate: datasource=helm registryUrl=https://kyverno.github.io/kyverno depName=kyverno
KYVERNO_CHART_VERSION="${KYVERNO_CHART_VERSION:-3.9.2}"
KYVERNO_CHART_SHA256="${KYVERNO_CHART_SHA256-f6fe7184544d5e2ee33a77808c09e67aa603ce6560cc197038fde31d727c861e}"
# The rehearsal's image: control-plane:ci loaded into kind, or (CI) pushed to the kind registry and
# signed (CP_REHEARSAL_COSIGN_PUB: the public key it was signed with).
REHEARSAL_REF="${CP_REHEARSAL_IMAGE:-control-plane:ci}"  # ours, not a pin: CI sets the signed copy in the kind registry
# ---- end of admission policies: pins ---------------------------------------------------------------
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

other_slot() { [ "$1" = primary ] && echo recovery || echo primary; }
region_of() { cfg "c['regions']['$1']['region']"; }

# ---- which region writes ------------------------------------------------------------------------
# Either region can write; the other is its standby. The cp-topology ConfigMap in each cluster
# records which, with an epoch every switchover or failover raises. The higher epoch wins, so a
# cluster that missed a change (it was down) is corrected the next time it is deployed. With no
# record yet, the primary region writes.

topology_of() {  # topology_of <primary|recovery>: "<epoch> <writer>", "0 -" with no record, "?" if unreachable
  local out
  aws eks update-kubeconfig --region "$(region_of "$1")" --name "$(cfg "c['regions']['$1']['cluster']")" \
    --alias "cp-$ENV_NAME-$1" >/dev/null 2>&1 || { echo "?"; return; }
  out="$(kubectl --context "cp-$ENV_NAME-$1" --request-timeout=20s get configmap -n "$NS" cp-topology \
    --ignore-not-found -o jsonpath='{.data.epoch} {.data.writer}' 2>/dev/null)" || { echo "?"; return; }
  [ -n "${out// /}" ] && echo "$out" || echo "0 -"
}

load_topology() {  # load_topology <strict|lenient>: sets WRITER, STANDBY, TOPO_EPOCH
  [ -n "${WRITER:-}" ] && return 0
  local a b ea wa eb wb
  a="$(topology_of primary)"; b="$(topology_of recovery)"
  if [ "$a" = "?" ] || [ "$b" = "?" ]; then
    [ "$a" = "?" ] && [ "$b" = "?" ] && die "can reach neither region's cluster"
    local down=primary; [ "$b" = "?" ] && down=recovery
    [ "$1" = strict ] && die "can't reach the $down region's cluster to check which region writes (an emergency failover uses: deploy.sh recovery --as-writer)"
    printf 'warning: the %s region is unreachable; going by the other region'"'"'s record\n' "$down" >&2
    [ "$a" = "?" ] && a="0 -"; [ "$b" = "?" ] && b="0 -"
  fi
  read -r ea wa <<<"$a"; read -r eb wb <<<"$b"
  if [ "$ea" -gt "$eb" ]; then WRITER=$wa; TOPO_EPOCH=$ea
  elif [ "$eb" -gt "$ea" ]; then WRITER=$wb; TOPO_EPOCH=$eb
  elif [ "$ea" = 0 ]; then WRITER=primary; TOPO_EPOCH=0
  elif [ "$wa" = "$wb" ]; then WRITER=$wa; TOPO_EPOCH=$ea
  else die "the regions disagree on which writes at epoch $ea ($wa, $wb): fix cp-topology by hand (docs/runbooks/region-failover.md)"
  fi
  case "$WRITER" in primary|recovery) ;; *) die "cp-topology names an unknown writer: $WRITER" ;; esac
  STANDBY="$(other_slot "$WRITER")"
}

set_topology() {  # set_topology <cluster slot>: record WRITER at TOPO_EPOCH there
  kubectl --context "cp-$ENV_NAME-$1" create configmap cp-topology -n "$NS" \
    --from-env-file=<(printf 'writer=%s\nepoch=%s\n' "$WRITER" "$TOPO_EPOCH") --dry-run=client -o yaml \
    | kubectl --context "cp-$ENV_NAME-$1" apply -f - >/dev/null
}

# While a switchover runs, a cp-switchover ConfigMap in each cluster stops any other deploy (the
# nightly staging workflow, say) from deploying a region mid-change. A failed switchover leaves it,
# on purpose: the runbook says how to finish, then remove it (deploy.sh switchover-unlock).
switch_locked() {  # switch_locked <slot>: succeeds if a switchover is in progress there
  [ -n "$(kubectl --context "cp-$ENV_NAME-$1" --request-timeout=20s get configmap -n "$NS" cp-switchover \
    --ignore-not-found -o name 2>/dev/null)" ]
}

switch_lock() {  # switch_lock <on|off>
  local slot
  for slot in primary recovery; do
    if [ "$1" = on ]; then
      kubectl --context "cp-$ENV_NAME-$slot" create configmap cp-switchover -n "$NS" \
        --from-env-file=<(printf 'started=%s\nto=%s\n' "$(date -u +%FT%TZ)" "${2:-}") --dry-run=client -o yaml \
        | kubectl --context "cp-$ENV_NAME-$slot" apply -f - >/dev/null
    else
      kubectl --context "cp-$ENV_NAME-$slot" delete configmap cp-switchover -n "$NS" --ignore-not-found >/dev/null || true
    fi
  done
}

use_writer() {  # the cluster of the region that writes (staging), for the tour and the console
  load_config
  load_topology lenient
  use_cluster "$WRITER"
}

topology() {
  load_config
  load_topology lenient
  log "the $WRITER region ($(region_of "$WRITER")) writes; the $STANDBY region ($(region_of "$STANDBY")) is its standby (epoch $TOPO_EPOCH)"
  local slot img
  for slot in primary recovery; do
    img="$(kubectl --context "cp-$ENV_NAME-$slot" --request-timeout=20s get deploy -n "$NS" cp-control-plane-api \
      -o jsonpath='{.spec.template.spec.containers[0].image}' 2>/dev/null || true)"
    printf '    %-8s %s  image tag: %s\n' "$slot" "$(region_of "$slot")" "${img##*:}"
  done
}

resolve_image() {  # resolve_image <slot> <tag or repo:tag>: the image in that region's ECR
  case "$2" in
    */*) echo "$2" ;;
    *) echo "$(aws sts get-caller-identity --query Account --output text).dkr.ecr.$(region_of "$1").amazonaws.com/$(cfg "c['image_repo']"):$2" ;;
  esac
}

secret_json() {  # the credentials Terraform generated (Secrets Manager, replicated to both regions)
  aws secretsmanager get-secret-value --region "$1" --secret-id "$(cfg "c['secret_name']")" \
    --query SecretString --output text
}

# ---- cluster pieces --------------------------------------------------------------------------------

# Third-party charts are downloaded from their publishers (GitHub release assets, mostly), which
# now and then fail a fetch ("failed to fetch ... : 618" failed two staging runs in a row). The
# download is retried with backoff; the install itself runs once, from the downloaded file.
# The cache is the operator's own (not a shared /tmp path another user of the machine could fill
# first), and every chart, cached or just downloaded, is checked against its pinned SHA-256 before
# it is installed with cluster-admin: a version number alone doesn't stop a publisher's release
# asset being replaced under the same version.
CHART_CACHE="${CHART_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/cp-charts}"

retry_net() {  # retry_net <what> <command...>: up to 5 tries, 5/10/20/40 s apart
  local what=$1 i delay=5
  shift
  for i in 1 2 3 4 5; do
    "$@" && return 0
    [ "$i" = 5 ] && break
    printf 'warning: %s failed (try %s of 5); retrying in %ss\n' "$what" "$i" "$delay" >&2
    sleep "$delay"
    delay=$((delay * 2))
  done
  return 1
}

chart_sha256() {  # chart_sha256 <file>
  python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$1"
}

fetch_chart() {  # fetch_chart <repo>/<chart> <version> [sha256]: prints the verified chart's path
  local name=${1#*/} want=${3:-} f got
  f="$CHART_CACHE/$name-$2.tgz"
  (umask 077 && mkdir -p "$CHART_CACHE") || return 1
  if [ ! -O "$CHART_CACHE" ] || [ -n "$(find "$CHART_CACHE" -maxdepth 0 -perm /077)" ]; then
    die "chart cache $CHART_CACHE must be yours and private (chmod 700); set CHART_CACHE to one that is"
  fi
  if [ -s "$f" ] && [ -n "$want" ] && [ "$(chart_sha256 "$f")" != "$want" ]; then
    rm -f "$f"  # a stale or tampered copy: download it again, then check again
  fi
  if [ ! -s "$f" ]; then
    retry_net "repo index for ${1%%/*}" helm repo update "${1%%/*}" >/dev/null || return 1
    retry_net "download of chart $1 $2" helm pull "$1" --version "$2" -d "$CHART_CACHE" >/dev/null || return 1
  fi
  [ -s "$f" ] || return 1
  got="$(chart_sha256 "$f")"
  if [ -z "$want" ]; then
    printf 'warning: chart %s %s is not pinned (sha256 %s); pin it next to its version\n' "$1" "$2" "$got" >&2
  elif [ "$got" != "$want" ]; then
    rm -f "$f"
    printf 'error: chart %s %s has sha256 %s, not the pinned %s: not installing it\n' "$1" "$2" "$got" "$want" >&2
    return 1
  fi
  printf '%s\n' "$f"
}

# The operator, its CRDs, RBAC and webhooks, from the pinned chart. The chart carries the CRDs as
# templates (templates/crds, crds.create: true, each with helm.sh/resource-policy: keep), so this
# `helm upgrade` updates them with the operator (no `helm upgrade` CRD caveat applies) and an
# uninstall never deletes them; cnpg_crds_check then proves the cluster serves the chart's schemas
# before any Cluster or Pooler spec that may use a new field is applied. An operator upgrade
# restarts every CloudNativePG instance once with the new instance manager (docs/runbooks/
# cnpg-upgrade.md): replicas first, one at a time, then the primary by switchover (engine_rollout,
# set before the new operator starts); wait_cluster waits for it.
operator() {
  log "CloudNativePG operator $CNPG_CHART_VERSION (${CNPG_OPERATOR_IMAGE%@*})"
  helm repo add cnpg https://cloudnative-pg.github.io/charts >/dev/null 2>&1 || true
  local chart
  chart="$(fetch_chart cnpg/cloudnative-pg "$CNPG_CHART_VERSION" "$CNPG_CHART_SHA256")" \
    || die "couldn't download the CloudNativePG chart $CNPG_CHART_VERSION (see the warnings above)"
  engine_rollout
  # Admission policies: the operator's image by digest, and what it requests (the chart sets none).
  # Metrics: our own default queries in place of the chart's (deploy/monitoring/cnpg-queries.yaml:
  # none runs in a tenant's database).
  helm upgrade --install cnpg "$chart" \
    --set-string "image.repository=${CNPG_OPERATOR_IMAGE%%:*}" --set-string "image.tag=${CNPG_OPERATOR_IMAGE#*:}" \
    --set-string resources.requests.cpu=50m --set-string resources.requests.memory=128Mi \
    --set-file "monitoringQueriesConfigMap.queries=$ROOT/deploy/monitoring/cnpg-queries.yaml" \
    --namespace cnpg-system --create-namespace --wait --timeout 10m
  cnpg_crds_check "$chart"
}

# The chart's CRDs, as the API server now serves them: every CRD the chart has exists, serving each
# of the chart's versions with every field the chart's schema has. A stale CRD (applied by hand, a
# chart install with crds.create=false) stops the deploy before a spec with fields the old schema
# would silently prune is applied.
cnpg_crds_check() {  # cnpg_crds_check <chart .tgz>
  local dir
  dir="$(mktemp -d)"
  helm template cnpg "$1" --namespace cnpg-system --show-only templates/crds/crds.yaml >"$dir/crds.yaml" \
    || { rm -rf "$dir"; die "couldn't render the CloudNativePG chart's CRDs"; }
  kubectl get crd -o json >"$dir/live.json"
  python3 - "$dir/crds.yaml" "$dir/live.json" <<'PY' || { rm -rf "$dir"; die "the CloudNativePG CRDs in the cluster aren't the chart's (above): see docs/runbooks/cnpg-upgrade.md, \"CRDs\""; }
import json, subprocess, sys
out = subprocess.run(["kubectl", "create", "--dry-run=client", "-o", "json", "-f", sys.argv[1]],
                     capture_output=True, text=True, check=True).stdout
# kubectl prints one JSON object per document of a multi-document file, one after the other (not a
# List): read them all, and flatten a List should a kubectl version return one.
want, dec, i = [], json.JSONDecoder(), 0
while i < len(out):
    while i < len(out) and out[i].isspace():
        i += 1
    if i == len(out):
        break
    obj, i = dec.raw_decode(out, i)
    want += obj.get("items", [obj]) if obj.get("kind") == "List" else [obj]
live = {c["metadata"]["name"]: c for c in json.load(open(sys.argv[2]))["items"]}


def fields(schema, path=""):
    out = set()
    if isinstance(schema, dict):
        for k, v in (schema.get("properties") or {}).items():
            out |= {f"{path}.{k}"} | fields(v, f"{path}.{k}")
        out |= fields(schema.get("items"), path + "[]")
        out |= fields(schema.get("additionalProperties"), path + "{}")
    return out


def versions(crd):
    return {v["name"]: fields((v.get("schema") or {}).get("openAPIV3Schema")) for v in crd["spec"]["versions"]
            if v.get("served")}


bad = []
for c in want:
    name = c["metadata"]["name"]
    have = live.get(name)
    if not have:
        bad.append(f"{name}: missing")
        continue
    hv = versions(have)
    for v, f in versions(c).items():
        if v not in hv:
            bad.append(f"{name}: version {v} not served")
        elif f - hv[v]:
            bad.append(f"{name} {v}: no {', '.join(sorted(f - hv[v])[:5])}")
for b in bad:
    print("  " + b, file=sys.stderr)
print(f"CloudNativePG CRDs: {len(want) - len(bad)} of {len(want)} as the chart has them", file=sys.stderr)
sys.exit(1 if bad else 0)
PY
  rm -rf "$dir"
}

# How CloudNativePG rolls the engine's instances, set on an existing engine BEFORE the operator is
# upgraded (the new operator starts rolling at once, before engine() re-applies the spec): replicas
# first, then the primary moves by switchover to an already-updated replica (seconds without
# writes) instead of restarting in place (the default, `restart`: the primary's pod recreated).
# engine() writes the same two fields.
engine_rollout() {
  kubectl get cluster -n "$NS" engine >/dev/null 2>&1 || return 0
  kubectl patch cluster -n "$NS" engine --type merge \
    -p '{"spec":{"primaryUpdateStrategy":"unsupervised","primaryUpdateMethod":"switchover"}}' >/dev/null
}

# A standby region deployed before the writer: CloudNativePG 1.28.3+ makes its metrics exporter's
# role (cnpg_metrics_exporter) on the writer's primary, and it reaches the standby's replica cluster
# by replication, so the writer's operator goes first (docs/runbooks/cnpg-upgrade.md). Not a stop:
# an emergency deploy of the standby must still work while the writer is down.
writer_operator_check() {  # writer_operator_check <slot>, staging only
  local mode=$1 img
  [ "$mode" != "$WRITER" ] || return 0
  img="$(kubectl --context "cp-$ENV_NAME-$WRITER" --request-timeout=20s get deploy -n cnpg-system cnpg-cloudnative-pg \
    -o jsonpath='{.spec.template.spec.containers[0].image}' 2>/dev/null || true)"
  if [ -n "$img" ] && [ "$img" != "$CNPG_OPERATOR_IMAGE" ]; then
    printf 'warning: the %s region (the writer) runs CloudNativePG %s, not %s: upgrade the writer first (docs/runbooks/cnpg-upgrade.md); until it is, this standby'"'"'s engine metrics may be missing\n' \
      "$WRITER" "${img%@*}" "${CNPG_OPERATOR_IMAGE%@*}" >&2
  fi
}

# ---- EFS: TLS and IAM mounts (BH3-INFRA-4; README, "EFS and the metadata service") ----------------
# Every EFS volume mounts with `tls` (efs-utils' TLS tunnel; the driver adds it to every access point
# mount anyway, and with it listed a volume set to encryptInTransit: false fails to mount instead of
# mounting in plain text) and `iam` (efs-utils signs the mount with the CSI driver's credentials). The
# StorageClass carries them for new volumes; a volume made before has none, so storage_classes adds
# them to every EFS PersistentVolume (spec.mountOptions may change; a pod's mount reads it when the
# pod starts) and stamps the volume. The stamp becomes a pod annotation of the chart's pods
# (control_plane), so the deploy rolls them, one new pod ready before an old one stops, and every
# pod mounts again with the options. Without a file system policy (phase 2) IAM mounts work as before.
EFS_MOUNT_OPTIONS="tls,iam"
# The namespaces whose every pod must be ready: efs-imds-check judges them, node-swap waits for them.
READY_NAMESPACES="$NS,cp-monitoring,cp-cache,cnpg-system,external-secrets,kyverno,kube-system"

storage_classes() {  # staging only: encrypted gp3 for the engine, EFS for shared files
  local role=$1 kms efs manifest
  kms="$(cfg "c['regions']['$role']['kms_key_arn']")"
  efs="$(cfg "c['regions']['$role']['efs_id']")"
  manifest="$(cat <<EOF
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
mountOptions: [$EFS_MOUNT_OPTIONS]
EOF
)"
  # mountOptions may change on a StorageClass (only parameters, provisioner, reclaimPolicy and
  # volumeBindingMode may not), so this applies to the existing class in place.
  printf '%s\n' "$manifest" | kubectl apply -f -
  efs_volumes
}

efs_volumes() {  # staging only: every EFS PersistentVolume mounts with EFS_MOUNT_OPTIONS
  local patches name patch
  patches="$(kubectl get pv -o json | python3 "$HERE/efs_imds.py" pv-patches "$EFS_MOUNT_OPTIONS" "$(date +%s)")" \
    || die "couldn't read the PersistentVolumes to give the EFS ones their mount options"
  while read -r name patch; do
    [ -n "$name" ] || continue
    log "EFS volume $name: mounts with $EFS_MOUNT_OPTIONS from now on (its pods mount it again in the control plane's rollout)"
    kubectl patch pv "$name" --type merge -p "$patch" >/dev/null
  done <<<"$patches"
}

efs_mounts_stamp() {  # the newest EFS options stamp ("" if none): a pod annotation, so a new one rolls the pods
  kubectl get pv -o json 2>/dev/null | python3 "$HERE/efs_imds.py" stamp 2>/dev/null || true
}

efs_mounts_report() {  # after the control plane's rollout: a warning for any pod still on an old EFS mount
  local out
  out="$(printf '{"pvs":%s,"pods":%s}' "$(kubectl get pv -o json)" "$(kubectl get pods -A -o json)" \
    | python3 "$HERE/efs_imds.py" mounts "$EFS_MOUNT_OPTIONS")" && return 0
  printf 'warning: not every EFS mount has %s yet (deploy/aws/deploy.sh efs-imds-check):\n%s\n' "$EFS_MOUNT_OPTIONS" "$out" >&2
}

# The engine customers' databases live in: three instances, one per zone, a synchronous standby,
# and (staging) WAL and base backups in S3. Both regions' engines form one CloudNativePG distributed
# topology: the writer's engine is the primary, the standby's is a replica cluster that follows the
# writer's archive. A switchover moves the primary with a demotion and a promotion token, so the
# new primary has replayed every WAL record the old one wrote (switchover below).
engine() {
  # temp_file_limit: the engine-wide default for any session the platform doesn't give a plan's limit
  # (branch databases get theirs, mercury.TEMP_FILE_LIMITS: Free 1GB, Pay as you go 5GB, Committed
  # 10GB). Superuser-only, so no tenant can raise it; sized against the volume (TM-ENGINE-4).
  local mode=$1 storage_class="" size=2Gi cpu=100m mem=256Mi temp_limit=512MB sa="" backup="" bootstrap="" replica="" external=""
  if [ "$mode" != rehearsal ]; then
    local bucket role_arn primary_bucket recovery_bucket
    bucket="$(cfg "c['regions']['$mode']['engine_bucket']")"
    role_arn="$(cfg "c['regions']['$mode']['engine_role']")"
    storage_class=", storageClass: cp-gp3"
    size=50Gi; cpu=500m; mem=1Gi; temp_limit=5GB
    sa="serviceAccountTemplate: {metadata: {annotations: {eks.amazonaws.com/role-arn: \"$role_arn\"}}}"
    backup="backup:
    retentionPolicy: 14d
    barmanObjectStore:
      destinationPath: s3://$bucket/engine
      s3Credentials: {inheritFromIAMRole: true}
      wal: {compression: gzip}
      data: {compression: gzip}"
    primary_bucket="$(cfg "c['regions']['primary']['engine_bucket']")"
    recovery_bucket="$(cfg "c['regions']['recovery']['engine_bucket']")"
    # Bootstrap can't change once a cluster exists: the recovery region's was created from the
    # primary's archive. A new standby engine (e.g. one rebuilt after an emergency failover) starts
    # from the writer's archive.
    if kubectl get cluster -n "$NS" engine >/dev/null 2>&1; then
      if [ "$mode" = recovery ]; then bootstrap="bootstrap: {recovery: {source: primary-engine}}"; fi
    elif [ "$mode" != "$WRITER" ]; then
      bootstrap="bootstrap: {recovery: {source: $WRITER-engine}}"
    fi
    replica="replica: {primary: $WRITER-engine, source: $(other_slot "$mode")-engine, self: $mode-engine}"
    external="externalClusters:
    - name: primary-engine
      barmanObjectStore:
        destinationPath: s3://$primary_bucket/engine
        serverName: engine
        s3Credentials: {inheritFromIAMRole: true}
        wal: {compression: gzip}
    - name: recovery-engine
      barmanObjectStore:
        destinationPath: s3://$recovery_bucket/engine
        serverName: engine
        s3Credentials: {inheritFromIAMRole: true}
        wal: {compression: gzip}"
  fi
  # An engine made by initdb (not restored from an archive) starts with its own databases closed to
  # tenant logins and other databases' activity counters hidden (TM-DATAPLANE-8, -9), by the same
  # SQL the controller runs on every start (control_plane/adapters/mercury.py, harden_cluster),
  # which covers engines made before this. Bootstrap can't change once a cluster exists, so it is
  # given only to a new one, or to one made with it.
  if [ -z "$bootstrap" ] && { ! kubectl get cluster -n "$NS" engine >/dev/null 2>&1 \
      || kubectl get cluster -n "$NS" engine -o jsonpath='{.spec.bootstrap.initdb.postInitSQL}' 2>/dev/null | grep -q 'FROM PUBLIC'; }; then
    bootstrap="$(engine_initdb)"
  fi
  log "engine cluster ($mode)"
  cnpg_queries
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
  # A rolling update (an operator upgrade, a new image) restarts the replicas one at a time, then
  # moves the primary to an updated replica by switchover, without waiting for a person
  # (engine_rollout; docs/runbooks/cnpg-upgrade.md). With switchover, CloudNativePG refuses a change
  # of imageName together with postgresql.parameters: change them in separate deploys.
  primaryUpdateStrategy: unsupervised
  primaryUpdateMethod: switchover
  # Metrics: only our queries (deploy/monitoring/cnpg-queries.yaml, applied as cp-cnpg-queries): the
  # chart's defaults include one that runs in every database (tenants own theirs), and an operator
  # upgrade doesn't refresh its earlier copy in this namespace, so they are switched off here.
  monitoring:
    disableDefaultQueries: true
    customQueriesConfigMap: [{name: cp-cnpg-queries, key: queries}]
  postgresql:
    parameters: {max_connections: "400", temp_file_limit: "$temp_limit"}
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
  # Only the control plane, the poolers, the engine's own pods, the restore drill and the operator
  # may connect to 5432 (k8s/engine-netpol.yaml).
  kubectl apply -n "$NS" -f "$HERE/k8s/engine-netpol.yaml"
  if [ "$mode" != rehearsal ] && [ "$mode" = "$WRITER" ]; then
    kubectl apply -n "$NS" -f - <<EOF
apiVersion: postgresql.cnpg.io/v1
kind: ScheduledBackup
metadata: {name: engine-daily}
spec:
  schedule: "0 0 3 * * *"
  immediate: true                  # the standby's replica bootstraps from this first one
  backupOwnerReference: self
  cluster: {name: engine}
EOF
  elif [ "$mode" != rehearsal ]; then
    kubectl delete scheduledbackup -n "$NS" engine-daily --ignore-not-found >/dev/null  # backups follow the writer
  fi
}

# The initdb bootstrap of a new engine (see engine), as a YAML flow mapping. postInitSQL runs in
# `postgres`, postInitTemplateSQL in template1 (a database created later copies its catalogs, so its
# statistics privileges), postInitApplicationSQL in CloudNativePG's `app` database. A database's
# CONNECT is not copied from its template, hence a REVOKE for each. CloudNativePG's replication user
# keeps CONNECT on `postgres` (pg_rewind connects there), and pg_monitor (metrics exporters); the
# controller grants it again, and PgBouncer's auth user, if a role didn't exist yet.
engine_initdb() {
  python3 - <<'PY'
import json
# The controller's STATS_SQL (control_plane/adapters/mercury.py), word for word.
stats = ('DO $cp_stats$ DECLARE f regprocedure; v regclass; BEGIN FOR v IN SELECT c.oid::regclass FROM '
         "pg_catalog.pg_class c WHERE c.relnamespace = 'pg_catalog'::regnamespace AND (c.relname = ANY "
         "(ARRAY['pg_stat_database', 'pg_stat_database_conflicts', 'pg_stat_activity', 'pg_locks', "
         "'pg_stat_ssl', 'pg_stat_gssapi', 'pg_prepared_xacts', 'pg_shdescription']) OR c.relname ~ "
         "'^pg_stat_progress_') LOOP EXECUTE pg_catalog.format('REVOKE SELECT ON %s FROM PUBLIC', v); "
         "EXECUTE pg_catalog.format('GRANT SELECT ON %s TO pg_read_all_stats', v); END LOOP; REVOKE "
         'SELECT ON pg_catalog.pg_db_role_setting FROM PUBLIC; GRANT SELECT ON '
         'pg_catalog.pg_db_role_setting TO pg_read_all_settings; FOR f IN SELECT p.oid::regprocedure '
         "FROM pg_catalog.pg_proc p WHERE p.pronamespace = 'pg_catalog'::regnamespace AND p.proname ~ "
         "'^(pg_stat_get_db_|pg_stat_get_backend_|pg_stat_get_activity$|pg_stat_get_progress_info$|pg_lock_status$|pg_blocking_pids$|pg_safe_snapshot_blocking_pids$|txid_status$|pg_xact_status$|pg_prepared_xact$)' "
         "LOOP EXECUTE pg_catalog.format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC', f); EXECUTE "
         "pg_catalog.format('GRANT EXECUTE ON FUNCTION %s TO pg_read_all_stats', f); END LOOP; END "
         '$cp_stats$')
keep = ("DO $cp_keep$ BEGIN IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'streaming_replica') "
        "THEN GRANT CONNECT ON DATABASE postgres TO streaming_replica; END IF; END $cp_keep$")
print("bootstrap: " + json.dumps({"initdb": {
    "postInitSQL": ["REVOKE CONNECT, TEMPORARY ON DATABASE postgres FROM PUBLIC",
                    "REVOKE CONNECT, TEMPORARY ON DATABASE template1 FROM PUBLIC",
                    "GRANT CONNECT ON DATABASE postgres TO pg_monitor", keep, stats],
    "postInitTemplateSQL": [stats],
    # CloudNativePG's metrics exporter (cnpg_metrics_exporter, in pg_monitor) runs its queries in
    # the application database: it keeps CONNECT there, no one else does.
    "postInitApplicationSQL": ["REVOKE CONNECT, TEMPORARY ON DATABASE app FROM PUBLIC",
                               "GRANT CONNECT ON DATABASE app TO pg_monitor", stats],
}}))
PY
}

# Rehearsal only: a Valkey in the cluster standing in for ElastiCache (k8s/valkey.yaml), so the API
# replicas share their limits and caches as on AWS. Its AUTH token is made once and kept in the
# cp-valkey secret, which Valkey mounts as its config file; it reaches cp-secrets in an env file,
# never on a command line.
valkey_standin() {
  log "Valkey (stand-in for ElastiCache)"
  local token
  token="$(secret_field cp-valkey token 2>/dev/null || true)"
  [ -n "$token" ] || token="$(python3 -c "import secrets;print(secrets.token_urlsafe(32))")"
  kubectl create secret generic cp-valkey -n "$NS" --from-file=token=<(printf '%s' "$token") \
    --from-file=valkey.conf=<(printf 'requirepass %s\nsave ""\nappendonly no\nmaxmemory 64mb\nmaxmemory-policy noeviction\n' "$token") \
    --dry-run=client -o yaml | kubectl apply -f -
  kubectl apply -n "$NS" -f "$HERE/k8s/valkey.yaml"
  kubectl rollout status -n "$NS" deploy/valkey --timeout=5m
}

# The metrics queries every CloudNativePG cluster here uses (engine, store stand-in, restore drill), in
# place of the operator's defaults: reloaded by the instances when it changes (cnpg.io/reload).
cnpg_queries() {
  kubectl create configmap cp-cnpg-queries -n "$NS" --from-file=queries="$ROOT/deploy/monitoring/cnpg-queries.yaml" \
    --dry-run=client -o yaml | kubectl label --local -f - cnpg.io/reload=true -o yaml | kubectl apply -f - >/dev/null
}

# Rehearsal only: a one-instance CloudNativePG cluster standing in for RDS.
store_standin() {
  log "store (stand-in for RDS)"
  cnpg_queries
  kubectl apply -n "$NS" -f - <<EOF
apiVersion: postgresql.cnpg.io/v1
kind: Cluster
metadata: {name: store}
spec:
  instances: 1
  imageName: $ENGINE_IMAGE
  bootstrap: {initdb: {database: cp, owner: cp}}
  monitoring:
    disableDefaultQueries: true
    customQueriesConfigMap: [{name: cp-cnpg-queries, key: queries}]
  storage: {size: 1Gi}
  resources: {requests: {cpu: 100m, memory: 256Mi}}
EOF
}

# Ready, and every instance on this operator's instance manager. Right after an operator upgrade the
# cluster still reports Ready until the new operator starts its rolling update (each instance pod is
# recreated with the new image in its bootstrap-controller init container), so Ready alone would let
# the deploy run on mid-rollout: it waits until spec.instances pods run the pinned operator image
# and are ready, then for Ready (the switchover done).
wait_cluster() {
  log "waiting for Postgres cluster $1"
  for _ in $(seq 120); do
    kubectl get cluster -n "$NS" "$1" >/dev/null 2>&1 && break
    sleep 2
  done
  local deadline=$((SECONDS + ${CNPG_ROLLOUT_TIMEOUT_S:-2400})) left shown=""
  while :; do
    left="$(kubectl get cluster -n "$NS" "$1" -o json 2>/dev/null \
      | python3 -c 'import json,subprocess,sys
c = json.load(sys.stdin); want = int(c["spec"].get("instances", 1))
pods = json.loads(subprocess.run(["kubectl", "get", "pods", "-n", c["metadata"]["namespace"], "-o", "json", "-l",
                  "cnpg.io/cluster=%s,cnpg.io/podRole=instance" % c["metadata"]["name"]],
                  capture_output=True, text=True, check=True).stdout)["items"]
cur = [p for p in pods if not p["metadata"].get("deletionTimestamp")
       and any(i["name"] == "bootstrap-controller" and i["image"] == sys.argv[1] for i in p["spec"].get("initContainers", []))
       and any(s["type"] == "Ready" and s["status"] == "True" for s in (p.get("status") or {}).get("conditions", []))]
print(max(want - len(cur), 0))' "$CNPG_OPERATOR_IMAGE" 2>/dev/null || echo "?")"
    [ "$left" = 0 ] && break
    [ "$SECONDS" -lt "$deadline" ] || die "cluster $1: $left instance(s) not on ${CNPG_OPERATOR_IMAGE%@*} or not ready after $(( ${CNPG_ROLLOUT_TIMEOUT_S:-2400} / 60 )) minutes (kubectl get cluster,pods -n $NS; docs/runbooks/cnpg-upgrade.md)"
    if [ "$left" != "$shown" ]; then
      log "cluster $1: $left instance(s) still to start on ${CNPG_OPERATOR_IMAGE%@*}"
      shown=$left
    fi
    sleep 10
  done
  kubectl wait -n "$NS" --for=condition=Ready "cluster/$1" --timeout=20m
}

# The public Postgres endpoint (docs/strata.md, "Connect with a Postgres client"; README, "Postgres
# endpoint"): two PgBouncer Poolers on the engine, transaction and session mode, with Strata's own
# auth_query and allow-list (deploy/aws/pg_endpoint.py). Opt-in: the deploy config's
# pg_endpoint.enabled (staging; each pooler gets an AWS Network Load Balancer), or PG_ENDPOINT=1 for
# a rehearsal (kind has no load balancer: the Services stay ClusterIP). Off, nothing is made, and an
# existing endpoint is removed (its load balancers with it).
pg_endpoint_on() {  # pg_endpoint_on <mode>: succeeds if the endpoint is wanted here
  if [ "$1" = rehearsal ]; then [ "${PG_ENDPOINT:-0}" = 1 ]; else
    [ "$(cfg "str(bool((c.get('pg_endpoint') or {}).get('enabled'))).lower()" 2>/dev/null)" = true ]; fi
}

# ---- the read pooler (CP_PG_READ_POOLER; docs/strata.md, "Read-only connections") ----
# A third Pooler, engine-pooler-read (pg_endpoint.py: type ro, the region's replicas), with its own
# load balancer (about $16 a month per region): opt-in. CP_PG_READ_POOLER=on|off decides when set;
# otherwise the deploy config's pg_endpoint.read_pooler (staging: Terraform's enable_pg_read_pooler,
# off by default), and on for a rehearsal. Never without the endpoint itself: off with it.
pg_read_pooler() {  # pg_read_pooler <mode>: prints on or off
  local v="${CP_PG_READ_POOLER:-}"
  if ! pg_endpoint_on "$1"; then echo off; return 0; fi
  if [ -z "$v" ]; then
    if [ "$1" = rehearsal ]; then v=on
    else v="$(cfg "'on' if (c.get('pg_endpoint') or {}).get('read_pooler') else 'off'" 2>/dev/null || echo off)"; fi
  fi
  case "$v" in on|off) echo "$v" ;; *) die "CP_PG_READ_POOLER is on or off, not '$v'" ;; esac
}

pg_read_host() {  # the read pooler's NLB name ("" until AWS has made it)
  local dir h
  dir="$(mktemp -d)"
  kubectl get service -n "$NS" engine-pooler-read -o json >"$dir/rd.json" 2>/dev/null || echo '{}' >"$dir/rd.json"
  h="$(python3 "$HERE/pg_endpoint.py" host "$dir/rd.json")"
  rm -rf "$dir"
  printf '%s\n' "$h"
}

pg_read_check_cmd() {  # pg_read_check_cmd [primary|recovery|rehearsal]: the read pooler, end to end in the cluster
  local mode=${1:-primary}
  case "$mode" in
    rehearsal) ;;
    primary|recovery) load_config; use_cluster "$mode" ;;
    *) die "usage: deploy/aws/deploy.sh pg-read-check [primary|recovery|rehearsal]" ;;
  esac
  kubectl get pooler -n "$NS" engine-pooler-read >/dev/null 2>&1 \
    || die "no read pooler here: deploy with the endpoint and CP_PG_READ_POOLER=on (README, \"Read pooler\")"
  python3 "$HERE/pg_read_check.py" "$NS" || die "the read pooler check failed (above)"
  if [ "$mode" != rehearsal ]; then
    local h; h="$(pg_read_host)"
    [ -n "$h" ] || die "the read pooler's load balancer has no address yet"
    log "read pooler: $h (psql \"postgresql://<login>@$h:5432/<database>?sslmode=require\")"
  fi
  log "read pooler: every check passed"
}
# ---- end of the read pooler ----

pg_endpoint() {  # pg_endpoint <mode>
  local mode=$1 kind=staging cidrs="" dir read
  if ! pg_endpoint_on "$mode"; then
    if kubectl get pooler -n "$NS" engine-pooler-tx >/dev/null 2>&1; then
      log "Postgres endpoint: off (removing the poolers and their load balancers)"
      kubectl delete pooler -n "$NS" engine-pooler-tx engine-pooler-session engine-pooler-read --ignore-not-found --wait=true --timeout=5m >/dev/null
      kubectl delete networkpolicy -n "$NS" engine-pooler --ignore-not-found >/dev/null
    fi
    return 0
  fi
  [ "$mode" = rehearsal ] && kind=rehearsal
  [ "$mode" = rehearsal ] || cidrs="$(cfg "','.join((c.get('pg_endpoint') or {}).get('source_cidrs') or [])" 2>/dev/null || true)"
  read="$(pg_read_pooler "$mode")"
  log "Postgres endpoint: poolers ($kind; read pooler $read)"
  if [ "$read" = off ] && kubectl get pooler -n "$NS" engine-pooler-read >/dev/null 2>&1; then
    log "Postgres endpoint: read pooler off (removing it and its load balancer)"
    kubectl delete pooler -n "$NS" engine-pooler-read --ignore-not-found --wait=true --timeout=5m >/dev/null
  fi
  # The auth_query user's password: made once, kept across deploys, never on a command line.
  if ! kubectl get secret -n "$NS" engine-pooler-auth >/dev/null 2>&1; then
    kubectl create secret generic engine-pooler-auth -n "$NS" --type=kubernetes.io/basic-auth \
      --from-env-file=<(printf 'username=cp_pooler_auth\npassword=%s\n' "$(python3 -c "import secrets;print(secrets.token_urlsafe(32))")") \
      --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  fi
  # An existing pooler keeps the rules the controller wrote (the projects' allow-lists).
  dir="$(mktemp -d)"
  python3 - "$dir/hba.json" "$NS" <<'PY'
import json, subprocess, sys
out, ns = sys.argv[1], sys.argv[2]
cur = {}
for name in ("engine-pooler-tx", "engine-pooler-session", "engine-pooler-read"):
    r = subprocess.run(["kubectl", "get", "pooler", "-n", ns, name, "-o", "json"], capture_output=True, text=True)
    if r.returncode == 0:
        hba = (json.loads(r.stdout).get("spec", {}).get("pgbouncer") or {}).get("pg_hba")
        if hba:
            cur[name] = hba
json.dump(cur, open(out, "w"))
PY
  python3 "$HERE/pg_endpoint.py" manifests "$kind" "$dir/hba.json" "$cidrs" "$read" | kubectl apply -n "$NS" -f -
  rm -rf "$dir"
}

# ---- Strata Cache (docs/strata.md, "Cache"; README, "Strata Cache"; k8s/cache.yaml, cache.py) ----------
# The customers' Valkey (AOF on a volume), its exporter and the TLS proxy, in namespace cp-cache. On
# in the rehearsal (STRATA_CACHE=0 turns it off); on staging only with the deploy config's
# strata_cache.enabled (off until a rehearsal with it on has passed). Off: nothing is made, the
# control plane stops offering it, and an existing proxy (and its load balancer) is removed; the
# cache and its volume are kept, so turning it back on loses nobody's keys. The platform's ACL
# users' passwords are made once and kept in strata-cache-users; they reach the cache's config as
# hashes and the control plane through cp-secrets, never a command line.
STRATA_CACHE_MAXMEMORY_STAGING=1gb     # three m7i.large nodes: 1 GB for every project together
STRATA_CACHE_MAXMEMORY_REHEARSAL=128mb

strata_cache_on() {  # strata_cache_on <mode>: succeeds if the cache is wanted here
  if [ "$1" = rehearsal ]; then [ "${STRATA_CACHE:-1}" = 1 ]; else
    [ "$(cfg "str(bool((c.get('strata_cache') or {}).get('enabled'))).lower()" 2>/dev/null)" = true ]; fi
}

strata_cache_secret() {  # strata_cache_secret <key>: a platform user's password ("" if none yet)
  kubectl get secret -n cp-cache strata-cache-users -o "jsonpath={.data.$1}" 2>/dev/null | base64 -d 2>/dev/null || true
}

strata_cache() {  # strata_cache <mode> <image> <pull>
  local mode=$1 image=$2 pull=$3 kind=staging maxmemory=$STRATA_CACHE_MAXMEMORY_STAGING class=cp-gp3 size=10Gi
  local req=1280Mi lim=1536Mi replicas=2 cidrs="" admin proxy exporter dir host=""
  if ! strata_cache_on "$mode"; then
    if kubectl get deploy -n cp-cache cache-proxy >/dev/null 2>&1; then
      log "Strata Cache: off (removing the TLS proxy and its load balancer; the cache and its data are kept)"
      kubectl delete deploy,service -n cp-cache cache-proxy --ignore-not-found --wait=true --timeout=5m >/dev/null
    fi
    STRATA_CACHE_STATE=off
    return 0
  fi
  if [ "$mode" = rehearsal ]; then
    kind=rehearsal; maxmemory=$STRATA_CACHE_MAXMEMORY_REHEARSAL; class=standard; size=1Gi
    req=192Mi; lim=256Mi; replicas=1
  else
    cidrs="$(cfg "','.join((c.get('strata_cache') or {}).get('source_cidrs') or [])" 2>/dev/null || true)"
  fi
  log "Strata Cache ($kind): Valkey, its exporter and the TLS proxy in cp-cache"
  kubectl create namespace cp-cache --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  admin="$(strata_cache_secret admin)"; proxy="$(strata_cache_secret proxy)"; exporter="$(strata_cache_secret exporter)"
  [ -n "$admin" ] || admin="$(python3 -c "import secrets;print(secrets.token_urlsafe(32))")"
  [ -n "$proxy" ] || proxy="$(python3 -c "import secrets;print(secrets.token_urlsafe(32))")"
  [ -n "$exporter" ] || exporter="$(python3 -c "import secrets;print(secrets.token_urlsafe(32))")"
  kubectl create secret generic strata-cache-users -n cp-cache \
    --from-env-file=<(printf 'admin=%s\nproxy=%s\nexporter=%s\n' "$admin" "$proxy" "$exporter") \
    --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  dir="$(mktemp -d)"
  CACHE_ADMIN_PASSWORD="$admin" CACHE_PROXY_PASSWORD="$proxy" CACHE_EXPORTER_PASSWORD="$exporter" \
    python3 "$HERE/cache.py" conf "$maxmemory" >"$dir/valkey.conf"
  kubectl create secret generic strata-cache-config -n cp-cache --from-file=valkey.conf="$dir/valkey.conf" \
    --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  # The proxy's Service first: on AWS its load balancer's name goes in the certificate.
  python3 "$HERE/cache.py" service "$kind" "$cidrs" | kubectl apply -f - >/dev/null
  if [ "$kind" = staging ]; then
    log "waiting for the cache proxy's load balancer"
    for _ in $(seq 60); do
      kubectl get service -n cp-cache cache-proxy -o json >"$dir/svc.json" 2>/dev/null || echo '{}' >"$dir/svc.json"
      host="$(python3 "$HERE/cache.py" host "$dir/svc.json")"
      [ -n "$host" ] && break
      sleep 5
    done
  fi
  [ -n "$host" ] || host="cache-proxy.cp-cache.svc"
  strata_cache_tls "$host" "$dir"
  sed "s#__IMAGE__#$image#; s#__PULL__#$pull#; s#__CACHE_STORAGE_CLASS__#$class#; s#__CACHE_STORAGE_SIZE__#$size#; s#__CACHE_MEMORY_REQUEST__#$req#; s#__CACHE_MEMORY_LIMIT__#$lim#; s#__CACHE_PROXY_REPLICAS__#$replicas#g" \
    "$HERE/k8s/cache.yaml" | kubectl apply -f - >/dev/null
  # A changed config (new maxmemory, a user's password) takes a restart; the AOF keeps the keys.
  kubectl patch statefulset -n cp-cache strata-cache --type merge \
    -p "{\"spec\":{\"template\":{\"metadata\":{\"annotations\":{\"cp/config\":\"$(sha256sum "$dir/valkey.conf" | cut -c1-12)\"}}}}}" >/dev/null
  rm -rf "$dir"
  kubectl rollout status -n cp-cache statefulset/strata-cache --timeout=10m
  kubectl rollout status -n cp-cache deploy/cache-proxy --timeout=10m
  STRATA_CACHE_STATE=on
  STRATA_CACHE_HOST=$host
}

strata_cache_tls() {  # strata_cache_tls <host> <dir>: the proxy's CA (kept) and certificate for <host>
  local host=$1 dir=$2 have
  have="$(kubectl get secret -n cp-cache strata-cache-tls -o 'jsonpath={.metadata.annotations.cp/host}' 2>/dev/null || true)"
  if ! kubectl get secret -n cp-cache strata-cache-ca >/dev/null 2>&1; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 -subj "/CN=Strata Cache CA" \
      -keyout "$dir/ca.key" -out "$dir/ca.crt" 2>/dev/null
    kubectl create secret generic strata-cache-ca -n cp-cache --from-file=ca.key="$dir/ca.key" \
      --from-file=ca.crt="$dir/ca.crt" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
    have=""
  fi
  kubectl get secret -n cp-cache strata-cache-ca -o 'jsonpath={.data.ca\.crt}' | base64 -d >"$dir/ca.crt"
  STRATA_CACHE_CA_B64="$(base64 -w0 <"$dir/ca.crt")"
  [ "$have" = "$host" ] && return 0
  kubectl get secret -n cp-cache strata-cache-ca -o 'jsonpath={.data.ca\.key}' | base64 -d >"$dir/ca.key"
  printf 'subjectAltName=DNS:%s,DNS:cache-proxy.cp-cache.svc\nextendedKeyUsage=serverAuth\n' "$host" >"$dir/ext.cnf"
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$host" \
    -keyout "$dir/tls.key" -out "$dir/tls.csr" 2>/dev/null
  openssl x509 -req -in "$dir/tls.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" -CAcreateserial -days 825 \
    -extfile "$dir/ext.cnf" -out "$dir/tls.crt" 2>/dev/null
  kubectl create secret tls strata-cache-tls -n cp-cache --cert="$dir/tls.crt" --key="$dir/tls.key" \
    --dry-run=client -o yaml | kubectl annotate --local -f - "cp/host=$host" -o yaml | kubectl apply -f - >/dev/null
  rm -f "$dir/ca.key" "$dir/tls.key"
}

pg_endpoint_hosts() {  # the NLBs' names, "tx session" ("" until AWS has made them)
  local tx se dir
  dir="$(mktemp -d)"
  kubectl get service -n "$NS" engine-pooler-tx -o json >"$dir/tx.json" 2>/dev/null || echo '{}' >"$dir/tx.json"
  kubectl get service -n "$NS" engine-pooler-session -o json >"$dir/se.json" 2>/dev/null || echo '{}' >"$dir/se.json"
  tx="$(python3 "$HERE/pg_endpoint.py" host "$dir/tx.json")"
  se="$(python3 "$HERE/pg_endpoint.py" host "$dir/se.json")"
  rm -rf "$dir"
  [ -n "$tx" ] && [ -n "$se" ] && printf '%s %s\n' "$tx" "$se"
  true
}

secret_field() {  # secret_field <secret> <key>
  kubectl get secret -n "$NS" "$1" -o "jsonpath={.data.$2}" | base64 -d
}

# Both regions' engines are one replicated database, roles included, but each cluster has its own
# superuser secret. A promotion of the other region's engine sets the postgres password to that
# region's secret, and it replicates here; when this engine is promoted again, its operator doesn't
# set it back. So the writer's engine is given its own cluster's password, which its control plane
# connects with. The password goes on stdin, never in argv, and isn't logged.
engine_own_superuser() {  # engine_own_superuser <kubectl and its flags...>
  local k=("$@") pod pw
  [ ${#k[@]} -gt 0 ] || k=(kubectl -n "$NS")
  pod="$("${k[@]}" get cluster engine -o jsonpath='{.status.currentPrimary}')"
  pw="$("${k[@]}" get secret engine-superuser -o jsonpath='{.data.password}' | base64 -d)"
  printf "SET log_statement = 'none';\nALTER ROLE postgres PASSWORD \$cp_pw\$%s\$cp_pw\$;\n" "$pw" \
    | "${k[@]}" exec -i "$pod" -c postgres -- psql -q -v ON_ERROR_STOP=1 >/dev/null
}

# Secrets never go on a command line (any process can read another's argv in /proc): they are
# passed on stdin or through a file descriptor. printf is a shell builtin, so it has no argv.
pg_url() {  # pg_url <driver> <user> <password> <host> <db>
  printf '%s\n%s\n%s\n%s\n%s\n' "$@" | python3 -c "import sys,urllib.parse as u; d,usr,pw,h,db=sys.stdin.read().split('\n')[:5]; print(f'{d}://{u.quote(usr,safe=\"\")}:{u.quote(pw,safe=\"\")}@{h}/{db}')"
}

# ---- the control plane -------------------------------------------------------------------------

# cp-secrets: the credentials each control plane gets. Which store URLs depends on its role.
# With the External Secrets Operator (eso_on), the half that comes from Secrets Manager is the
# operator's: it owns cp-secrets and keeps it in step (external_secrets_sync), and what is made here
# in the cluster goes to cp-secrets-cluster, which the pods read too. Without it (the kind
# rehearsal, or enable_external_secrets = false) everything goes into cp-secrets, as before.
control_plane_secret() {
  local mode=$1 eng_user eng_pw admin="" master="" metrics="" db="" replica="" directory="" origin="" valkey="" valkey_token=""
  eng_user="$(secret_field engine-superuser username)"
  eng_pw="$(secret_field engine-superuser password)"
  if eso_on "$mode"; then
    :  # the credentials secret's values: the operator's (external_secrets_sync, below)
  elif [ "$mode" = rehearsal ]; then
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
    valkey="redis://valkey.$NS.svc:6379/0"
    valkey_token="$(secret_field cp-valkey token)"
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
    # CloudFront's secret origin header (terraform/staging/cloudfront.tf): the load balancer
    # requires it, and the API trusts CloudFront's viewer address only with it (clientip.py).
    origin="$(printf '%s' "$creds" | python3 -c "import json,sys; print(json.load(sys.stdin).get('CP_ORIGIN_SECRET') or '')")"
    # Each region's control plane uses its own store; the writer also writes Tier 0 synchronously
    # to the standby's store, and ships it the rest.
    local own=PRIMARY_STORE_URL other=RECOVERY_STORE_URL
    [ "$mode" = recovery ] && { own=RECOVERY_STORE_URL; other=PRIMARY_STORE_URL; }
    db="$(field "$own")"
    # After an emergency failover (--as-writer) the old region's store may be gone: no replication
    # until it is rebuilt (reseed-standby).
    if [ "$mode" = "$WRITER" ] && [ -z "${AS_WRITER:-}" ]; then replica="$(field "$other")"; fi
    # The region's own ElastiCache Valkey (terraform/modules/region/valkey.tf), when enable_valkey:
    # its rediss:// address and AUTH token. Without them each API process keeps its own limits.
    local vk=PRIMARY_VALKEY
    [ "$mode" = recovery ] && vk=RECOVERY_VALKEY
    valkey="$(printf '%s' "$creds" | python3 -c "import json,sys; print(json.load(sys.stdin).get(sys.argv[1]) or '')" "${vk}_URL")"
    valkey_token="$(printf '%s' "$creds" | python3 -c "import json,sys; print(json.load(sys.stdin).get(sys.argv[1]) or '')" "${vk}_TOKEN")"
  fi
  local engine_url dataplane
  engine_url="$(pg_url postgresql "$eng_user" "$eng_pw" engine-rw.$NS.svc:5432 postgres)"
  dataplane="$(secret_field cp-secrets-cluster CP_DATAPLANE_TOKEN 2>/dev/null || true)"
  [ -n "$dataplane" ] || dataplane="$(secret_field cp-secrets CP_DATAPLANE_TOKEN 2>/dev/null || true)"
  [ -n "$dataplane" ] || dataplane="$(python3 -c "import secrets;print(secrets.token_urlsafe(32))")"
  # Strata's AI assistant: its key lives in its own secret (assistant-key) and is carried over.
  local anthropic
  anthropic="$(secret_field cp-assistant ANTHROPIC_API_KEY 2>/dev/null || true)"
  # Strata's GitHub integration: an optional secret of its own (cp-github, made by hand; see the
  # README), carried over. Multi-line values (the App's private key) travel with \n escapes.
  local github="" k v
  for k in CP_GITHUB_APP_ID CP_GITHUB_APP_SLUG CP_GITHUB_CLIENT_ID CP_GITHUB_CLIENT_SECRET \
           CP_GITHUB_APP_PRIVATE_KEY CP_GITHUB_WEBHOOK_SECRET; do
    v="$(secret_field cp-github "$k" 2>/dev/null || true)"
    [ -n "$v" ] && github+="$k=$(printf '%s' "$v" | awk 'BEGIN { ORS = "\\n" } 1' | sed 's/\\n$//')"$'\n'
  done
  # Strata's Vercel integration: likewise an optional secret of its own (cp-vercel), carried over.
  for k in CP_VERCEL_CLIENT_ID CP_VERCEL_INTEGRATION_SLUG CP_VERCEL_CLIENT_SECRET; do
    v="$(secret_field cp-vercel "$k" 2>/dev/null || true)"
    [ -n "$v" ] && github+="$k=$v"$'\n'
  done
  # The Postgres endpoint's auth_query user (pg_endpoint above): the control plane sets its password.
  local pooler_auth
  pooler_auth="$(secret_field engine-pooler-auth password 2>/dev/null || true)"
  local cache_admin=""
  strata_cache_on "$mode" && cache_admin="$(strata_cache_secret admin)"
  env_file() {  # env_file [cluster]: everything, or (cluster) only what is made in the cluster
    [ "${1:-}" = cluster ] || printf 'CP_ADMIN_TOKEN=%s\nCP_MASTER_KEY=%s\nCP_DATABASE_URL=%s\nCP_METRICS_TOKEN=%s\n' \
      "$admin" "$master" "$db" "$metrics"
    printf 'CP_MERCURY_ADMIN_URL=%s\nCP_DATAPLANE_TOKEN=%s\n' "$engine_url" "$dataplane"
    [ -n "$replica" ] && printf 'CP_REPLICA_URL=%s\n' "$replica"
    [ -n "$directory" ] && printf 'CP_DIRECTORY_URL=%s\n' "$directory"
    [ -n "$origin" ] && printf 'CP_ORIGIN_SECRET=%s\n' "$origin"
    [ -n "$anthropic" ] && printf 'ANTHROPIC_API_KEY=%s\n' "$anthropic"
    [ -n "$github" ] && printf '%s' "$github"
    [ -n "$pooler_auth" ] && printf 'CP_PG_POOLER_AUTH_PASSWORD=%s\n' "$pooler_auth"
    [ -n "$valkey" ] && printf 'CP_VALKEY_URL=%s\nCP_VALKEY_TOKEN=%s\n' "$valkey" "$valkey_token"
    # Strata Cache (strata_cache): the customers' cache and the control plane's own user on it.
    [ -n "$cache_admin" ] && printf 'CP_STRATA_CACHE_URL=redis://strata-cache.cp-cache.svc:6379/0\nCP_STRATA_CACHE_PASSWORD=%s\n' \
      "$cache_admin"
    true
  }
  if eso_on "$mode"; then
    kubectl create secret generic cp-secrets-cluster -n "$NS" --from-env-file=<(env_file cluster) --dry-run=client -o yaml \
      | kubectl apply -f -
    external_secrets_sync "$mode"
    return
  fi
  [ "$mode" = rehearsal ] || external_secrets_off
  kubectl create secret generic cp-secrets -n "$NS" --from-env-file=<(env_file) --dry-run=client -o yaml \
    | kubectl apply -f -
}

# ---- secrets from Secrets Manager: the External Secrets Operator (external_secrets.py) ----------------
# Terraform's enable_external_secrets (on by default) makes the operator's IAM role in each region
# (eso_role in the deploy config); with it, deploys install the operator and let it own cp-secrets.
# The kind rehearsal has no AWS: it keeps writing cp-secrets itself.

eso_role() { cfg "(c['regions']['$1'].get('eso_role') or '')" 2>/dev/null || true; }

eso_on() {  # eso_on <mode>: succeeds if the operator syncs cp-secrets here
  [ "$1" != rehearsal ] || return 1
  [ "$(cfg "str(bool((c.get('external_secrets') or {}).get('enabled'))).lower()" 2>/dev/null)" = true ] || return 1
  [ -n "$(eso_role "$1")" ]
}

external_secrets_operator() {  # external_secrets_operator <primary|recovery>
  local role chart
  role="$(eso_role "$1")"
  log "External Secrets Operator (chart $ESO_CHART_VERSION)"
  helm repo add external-secrets https://charts.external-secrets.io >/dev/null 2>&1 || true
  chart="$(fetch_chart external-secrets/external-secrets "$ESO_CHART_VERSION" "$ESO_CHART_SHA256")" \
    || die "couldn't download the External Secrets chart $ESO_CHART_VERSION (see the warnings above); if it doesn't exist, set ESO_CHART_VERSION (or terraform apply -var enable_external_secrets=false)"
  # Pinned by tag and digest (the same image for the controller, its webhook and cert controller).
  # It reconciles only the control plane's namespace, with RBAC scoped to it.
  helm upgrade --install external-secrets "$chart" \
    --namespace external-secrets --create-namespace \
    -f "$HERE/policies/external-secrets-values.yaml" \
    --set installCRDs=true --set-string scopedNamespace="$NS" --set scopedRBAC=true \
    --set-string image.repository="${ESO_IMAGE%%:*}" --set-string image.tag="${ESO_IMAGE#*:}" \
    --set-string webhook.image.repository="${ESO_IMAGE%%:*}" --set-string webhook.image.tag="${ESO_IMAGE#*:}" \
    --set-string certController.image.repository="${ESO_IMAGE%%:*}" --set-string certController.image.tag="${ESO_IMAGE#*:}" \
    --set serviceAccount.create=true --set-string serviceAccount.name=external-secrets \
    --set-string "serviceAccount.annotations.eks\.amazonaws\.com/role-arn=$role" \
    --wait --timeout 10m \
    || die "the External Secrets Operator didn't install; if chart $ESO_CHART_VERSION doesn't exist, set ESO_CHART_VERSION (or terraform apply -var enable_external_secrets=false)"
}

eso_status() { kubectl get externalsecret -n "$NS" cp-secrets -o json 2>/dev/null | python3 "$HERE/external_secrets.py" status 2>/dev/null || echo "Unknown -"; }

# Ask the operator to read Secrets Manager now, and wait until it has (a newer refreshTime, Ready).
external_secrets_refresh() {
  local before now
  before="$(eso_status)"
  kubectl annotate externalsecret -n "$NS" cp-secrets --overwrite "force-sync=$(date +%s)" >/dev/null
  for _ in $(seq 60); do
    now="$(eso_status)"
    case "$now" in True*) [ "${now#* }" != "${before#* }" ] && return 0 ;; esac
    sleep 5
  done
  die "cp-secrets wasn't synced from Secrets Manager in 5 minutes ($now): kubectl -n $NS describe externalsecret cp-secrets (deploy/aws/README.md, \"Secrets\")"
}

external_secrets_sync() {  # external_secrets_sync <primary|recovery>: in the current cluster
  local mode=$1 role=writer dir owner
  [ "$mode" = "$WRITER" ] || role=standby
  dir="$(mktemp -d)"
  python3 "$HERE/external_secrets.py" manifests "$CFG_FILE" "$mode" "$role" ${AS_WRITER:+--as-writer} >"$dir/es.json"
  # A cp-secrets that deploy.sh wrote (before the operator) is replaced by the operator's own: its
  # cluster-made half is in cp-secrets-cluster by now, and running pods keep their environment.
  owner="$(kubectl get secret -n "$NS" cp-secrets -o jsonpath='{.metadata.ownerReferences[?(@.kind=="ExternalSecret")].name}' 2>/dev/null || true)"
  if [ -z "$owner" ] && kubectl get secret -n "$NS" cp-secrets >/dev/null 2>&1; then
    log "cp-secrets: handing it to the External Secrets Operator"
    kubectl delete secret -n "$NS" cp-secrets >/dev/null
  fi
  kubectl apply -f "$dir/es.json" >/dev/null
  rm -rf "$dir"
  log "cp-secrets: synced from Secrets Manager by the External Secrets Operator ($role)"
  external_secrets_refresh
}

# enable_external_secrets = false after it was on: the operator lets go of cp-secrets (orphaned, so
# it stays until it is rewritten just after) and deploy.sh writes it again, as before.
external_secrets_off() {
  [ -n "$(kubectl get externalsecret -n "$NS" cp-secrets -o name 2>/dev/null || true)" ] || return 0
  log "cp-secrets: written by deploy.sh again (the External Secrets Operator stops syncing it)"
  kubectl delete externalsecret -n "$NS" cp-secrets --cascade=orphan >/dev/null
  kubectl delete secretstore -n "$NS" aws-secrets-manager --ignore-not-found >/dev/null
  kubectl delete secret -n "$NS" cp-secrets-cluster --ignore-not-found >/dev/null
}

# A hash of what the pods read from their secrets, as a pod annotation: a changed value (a rotation
# the operator synced, a new store password) restarts them on the next deploy. Reveals nothing.
secrets_checksum() {
  { kubectl get secret -n "$NS" cp-secrets -o json 2>/dev/null; printf '\0'
    kubectl get secret -n "$NS" cp-secrets-cluster -o json 2>/dev/null; } | python3 "$HERE/external_secrets.py" checksum 2>/dev/null || true
}

# deploy.sh rotate: after changing a value in Secrets Manager (or terraform apply -replace=...), get
# it into the pods without a full deploy. With the operator: sync now; without: rewrite cp-secrets.
# Then the metrics token Prometheus scrapes with, and a rolling restart of the control plane.
# CP_ORIGIN_SECRET (CloudFront's header) also lives on the load balancer and CloudFront: rotate that
# with a deploy of the writer instead.
rotate() {  # rotate [both|primary|recovery]
  local which=${1:-both} slot slots
  case "$which" in both) slots="primary recovery" ;; primary|recovery) slots=$which ;;
    *) die "usage: deploy/aws/deploy.sh rotate [both|primary|recovery]" ;; esac
  load_config
  load_topology lenient
  for slot in $slots; do
    use_cluster "$slot"
    log "$slot: secrets from Secrets Manager into the pods"
    if eso_on "$slot"; then external_secrets_refresh; else control_plane_secret "$slot"; fi
    metrics_token_secret
    kubectl rollout restart -n cp-monitoring deploy/prometheus >/dev/null 2>&1 || true
    kubectl rollout restart -n "$NS" deploy/cp-control-plane-api deploy/cp-control-plane-controller >/dev/null
    kubectl rollout status -n "$NS" deploy/cp-control-plane-api --timeout=10m >/dev/null
    kubectl rollout status -n "$NS" deploy/cp-control-plane-controller --timeout=10m >/dev/null
    log "$slot: the control plane restarted with the current secrets"
  done
  log "a new CP_ORIGIN_SECRET needs a deploy of the writer as well (the load balancer's rule, CloudFront's header)"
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
    --override-type=strategic --overrides="$(restricted_pod cp-dbinit)" \
    --command -- sh -c 'read -r URL; psql "$URL?sslmode=require" -tAc "SELECT datname FROM pg_database" | grep -qx cp_directory \
      || psql "$URL?sslmode=require" -c "CREATE DATABASE cp_directory"'
}

# The standby's store holds a copy of the writer's. A new one (the region moved, or its store was
# replaced) starts empty: before the writer writes to it, copy the writer's confirmed writes and
# re-register the directory's names and tombstones (--if-empty; nothing to do once it has data).
# After a switchover the old writer's store is a stale copy: --replace empties it and copies the new
# writer's over it (it refuses if that store holds the newer writer lease). Runs in the current cluster.
seed_standby() {  # seed_standby <image> <--if-empty|--replace>
  local image=$1 how=$2
  log "the standby's store ($STANDBY): seeded from the writer's ($WRITER) ${how#--}"
  kubectl delete pod -n "$NS" cp-seed --ignore-not-found >/dev/null
  secret_json "$PRIMARY_REGION" \
    | python3 -c "import json,sys; c=json.load(sys.stdin); u={'primary': c['PRIMARY_STORE_URL'], 'recovery': c['RECOVERY_STORE_URL']}; print(u[sys.argv[1]]); print(u[sys.argv[2]]); print(c['DIRECTORY_URL'])" "$WRITER" "$STANDBY" \
    | kubectl run cp-seed -n "$NS" --rm -i --restart=Never --image="$image" --env=CP_REQUIRE_DB_TLS=1 \
        --override-type=strategic --overrides="$(restricted_pod cp-seed)" \
        --command -- python -m control_plane seed-recovery "$how"
}

# The AWS Load Balancer Controller (staging only). It turns the control plane's Ingress into an
# Application Load Balancer: HTTPS when a certificate is configured, HTTP on the load balancer's own
# address otherwise. Its IAM role comes from Terraform (lb_role in the deploy config); before that
# role exists, the control plane stays reachable only through deploy.sh proxy / console-service.
lb_role() { cfg "c['regions']['$1'].get('lb_role', '')"; }

lb_controller() {  # lb_controller <primary|recovery>
  local mode=$1 role
  role="$(lb_role "$mode")"
  if [ -z "$role" ]; then
    log "load balancer: skipped (run terraform apply in deploy/aws/terraform/staging to create its IAM role)"
    return 0
  fi
  log "load balancer controller (chart $LBC_CHART_VERSION)"
  helm repo add eks https://aws.github.io/eks-charts >/dev/null 2>&1 || true
  local chart
  chart="$(fetch_chart eks/aws-load-balancer-controller "$LBC_CHART_VERSION" "$LBC_CHART_SHA256")" \
    || die "couldn't download the load balancer controller chart $LBC_CHART_VERSION (see the warnings above)"
  helm upgrade --install aws-load-balancer-controller "$chart" --namespace kube-system \
    --set-string clusterName="$(cfg "c['regions']['$mode']['cluster']")" \
    --set-string region="$(region_of "$mode")" \
    --set-string vpcId="$(cfg "c['regions']['$mode']['vpc_id']")" \
    --set serviceAccount.create=true --set-string serviceAccount.name=aws-load-balancer-controller \
    --set-string "serviceAccount.annotations.eks\.amazonaws\.com/role-arn=$role" \
    --set replicaCount=2 --wait --timeout 10m \
    || die "the load balancer controller didn't install; if chart $LBC_CHART_VERSION doesn't exist, set LBC_CHART_VERSION"
}

# The public edge (deploy/aws/edge.py): the Ingress's annotations, the public address, and
# CloudFront's origin. With CloudFront (the default) only CloudFront reaches the load balancer, with
# its secret origin header; the secret is read from cp-secrets and passed in the environment, never
# on a command line.
origin_secret() { secret_field cp-secrets CP_ORIGIN_SECRET 2>/dev/null || true; }

ingress_values() {  # ingress_values <primary|recovery> <file>: Helm values (annotation keys have dots)
  CP_ORIGIN_SECRET="$(origin_secret)" python3 "$HERE/edge.py" ingress-values "$CFG_FILE" "$1" "$2"
}

lb_address() {  # the load balancer's DNS name, once the controller has made it ("" before)
  kubectl get ingress -n "$NS" cp-control-plane -o jsonpath='{.status.loadBalancer.ingress[0].hostname}' 2>/dev/null || true
}

# The address people use: https://<public_hostname> once CloudFront (or, without CloudFront, the
# load balancer) has a certificate for it; else https://<dXXXX>.cloudfront.net; else the load
# balancer's own name (https with a certificate, http without).
public_url() {  # public_url [<slot>]: in the current cluster
  local slot=${1:-${WRITER:-primary}} host=""
  [ -n "$(cfg "(c.get('cloudfront') or {}).get('domain_name') or ''" 2>/dev/null)" ] || host="$(lb_address)"
  python3 "$HERE/edge.py" public-url "$CFG_FILE" "$slot" "$host"
}

# Point CloudFront at this region's load balancer (the writer's), with the secret header and the
# protocol the load balancer listens on. Terraform makes the distribution but can't know the load
# balancer's name (the controller makes it), so it leaves the origin to this. Idempotent: nothing is
# sent when it's already right. Runs in the current cluster.
cloudfront_origin() {  # cloudfront_origin <slot>
  local slot=$1 id host dir out etag
  id="$(cfg "(c.get('cloudfront') or {}).get('distribution_id') or ''")"
  [ -n "$id" ] || return 0
  host="$(lb_address)"
  if [ -z "$host" ]; then
    log "CloudFront: the load balancer has no address yet; once it has, run: deploy/aws/deploy.sh cloudfront"
    return 0
  fi
  dir="$(mktemp -d)"; chmod 700 "$dir"
  aws cloudfront get-distribution-config --id "$id" --output json >"$dir/current.json" \
    || { rm -rf "$dir"; die "can't read CloudFront distribution $id (run terraform apply in deploy/aws/terraform/staging: it gives the deploy role access)"; }
  out="$(CP_ORIGIN_SECRET="$(origin_secret)" python3 "$HERE/edge.py" origin "$CFG_FILE" "$slot" "$host" \
    "$dir/current.json" "$dir/new.json")" || { rm -rf "$dir"; die "CloudFront's origin couldn't be worked out"; }
  if [ "$out" = changed ]; then
    etag="$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['ETag'])" "$dir/current.json")"
    aws cloudfront update-distribution --id "$id" --if-match "$etag" \
      --distribution-config "file://$dir/new.json" >/dev/null \
      || { rm -rf "$dir"; die "CloudFront distribution $id wasn't updated"; }
    log "CloudFront now sends traffic to $host ($slot); every edge has it within a few minutes"
  else
    log "CloudFront already sends traffic to $host ($slot)"
  fi
  rm -rf "$dir"
}

control_plane() {
  local mode=$1 image=$2 repo tag
  repo="${image%:*}"; tag="${image##*:}"
  local values=(-f "$HERE/values-staging.yaml")
  local sets=(--set-string "image.repository=$repo" --set-string "image.tag=$tag")
  case "$mode" in
    rehearsal)
      values+=(-f "$HERE/values-rehearsal.yaml")
      sets=()
      # From the kind registry (CI: signed, for the admission policies), not loaded into the nodes.
      [ "$(rehearsal_pull "$image")" = Never ] \
        || sets=(--set-string "image.repository=$repo" --set-string "image.tag=$tag" --set-string image.pullPolicy=IfNotPresent) ;;
    primary|recovery)
      # Both serve the primary's home region (us-east-1's tenants), whichever region writes for it.
      [ "$mode" = "$WRITER" ] || values+=(-f "$HERE/values-staging-standby.yaml")
      sets+=(--set-string "region=$PRIMARY_REGION" --set-string "config.CP_WRITER_REGION=$(region_of "$WRITER")"
             --set-string "config.CP_RECOVERY_REGION=$(region_of "$STANDBY")") ;;
  esac
  if [ "$mode" != rehearsal ]; then
    # Strata's AWS integration: the API pods' own service account carries the IAM role customers'
    # StrataAccess-* roles trust (terraform/staging/aws_integration.tf), and the app is told its ARN.
    local aws_role
    aws_role="$(cfg "(c.get('aws_integration') or {}).get('role_arn') or ''")"
    [ -z "$aws_role" ] || sets+=(--set-string "config.CP_AWS_TRUST_PRINCIPAL_ARN=$aws_role"
                                 --set-string "api.serviceAccount.roleArn=$aws_role"
                                 --set controller.useApiIdentity=true)  # pipelines to S3 run in the controller
  fi
  if pg_endpoint_on "$mode"; then
    # The controller writes the projects' allow-lists into the poolers (a Role on those two only).
    local hosts="" tx_host se_host
    if [ "$mode" = rehearsal ]; then
      hosts="engine-pooler-tx.$NS.svc engine-pooler-session.$NS.svc"
    else
      log "waiting for the Postgres endpoint's load balancers"
      for _ in $(seq 60); do hosts="$(pg_endpoint_hosts)"; [ -n "$hosts" ] && break; sleep 5; done
    fi
    if [ -n "$hosts" ]; then
      tx_host="${hosts%% *}"; se_host="${hosts##* }"
      sets+=(--set pgEndpoint.enabled=true --set-string "config.CP_PG_ENDPOINT_MODE=pooler"
             --set-string "config.CP_PG_ENDPOINT_HOST=$tx_host" --set-string "config.CP_PG_ENDPOINT_SESSION_HOST=$se_host"
             --set-string "config.CP_PG_ENDPOINT_NAMESPACE=$NS")
      # The read pooler: patched like the others (the Role names it too); its string is offered once
      # its load balancer has a name.
      local read rd_host="" names
      read="$(pg_read_pooler "$mode")"
      names="$(python3 "$HERE/pg_endpoint.py" poolers "$read")"
      # Helm splits --set values at commas: the list as one string needs them escaped.
      sets+=(--set-string "config.CP_PG_ENDPOINT_POOLERS=${names//,/\\,}" --set "pgEndpoint.poolers={$names}")
      if [ "$read" = on ]; then
        if [ "$mode" = rehearsal ]; then rd_host="engine-pooler-read.$NS.svc"; else
          for _ in $(seq 60); do rd_host="$(pg_read_host)"; [ -n "$rd_host" ] && break; sleep 5; done; fi
        if [ -n "$rd_host" ]; then sets+=(--set-string "config.CP_PG_ENDPOINT_READ_HOST=$rd_host")
        else log "the read pooler's load balancer has no address yet: run the deploy again in a few minutes"; fi
      fi
    else
      log "the Postgres endpoint's load balancers have no address yet: run the deploy again in a few minutes"
    fi
  fi
  # Strata Cache: offered only where strata_cache deployed it (its CA, a public certificate, is shown
  # to customers for direct TLS connections).
  if [ "${STRATA_CACHE_STATE:-off}" = on ]; then
    sets+=(--set-string "config.CP_STRATA_CACHE=on" --set-string "config.CP_STRATA_CACHE_HOST=$STRATA_CACHE_HOST"
           --set-string "config.CP_STRATA_CACHE_PORT=6380" --set-string "config.CP_STRATA_CACHE_CA_B64=${STRATA_CACHE_CA_B64:-}")
  else
    sets+=(--set-string "config.CP_STRATA_CACHE=off")
  fi
  local ingress_file="" url=""
  if [ "$mode" != rehearsal ] && [ -n "$(lb_role "$mode")" ]; then
    ingress_file="$(mktemp --suffix=.yaml)"
    ingress_values "$mode" "$ingress_file"
    values+=(-f "$ingress_file")
    # Emailed links and the console's own links use the load balancer's address (CP_PUBLIC_URL),
    # never the request's Host header.
    url="$(public_url "$mode")"
    [ -z "$url" ] || sets+=(--set-string "config.CP_PUBLIC_URL=$url")
  fi
  # The mail settings come from the cp-mail-env ConfigMap (mail_component); a change restarts the pods.
  [ -z "${MAIL_CHECKSUM:-}" ] || sets+=(--set-string "mail.checksum=$MAIL_CHECKSUM")
  # Shared limits (Valkey): its address is in cp-secrets, which pods read only when they start, so a
  # new or changed address (enable_valkey, a replaced cache) restarts them. A hash only, nothing secret.
  local vk_sum
  vk_sum="$(secret_field cp-secrets CP_VALKEY_URL 2>/dev/null | sha256sum | cut -c1-12 || true)"
  [ -z "$vk_sum" ] || sets+=(--set-string "podAnnotations.shared-limits=$vk_sum")
  if [ "$mode" != rehearsal ]; then
    # The pods read their secrets at start: a changed value (synced by the External Secrets
    # Operator, or a rotation) restarts them. With the operator they also read cp-secrets-cluster.
    local sec_sum
    sec_sum="$(secrets_checksum)"
    [ -z "$sec_sum" ] || sets+=(--set-string "podAnnotations.secrets-checksum=$sec_sum")
    if eso_on "$mode"; then sets+=(--set-string "secrets.extraSecrets[0]=cp-secrets-cluster"); fi
    # EFS mounts (storage_classes): a volume that just got EFS_MOUNT_OPTIONS has a new stamp, and the
    # pods roll (no pod stops before its replacement is ready) and mount it again with them. The
    # same stamp on the next deploy changes nothing.
    local efs_stamp
    efs_stamp="$(efs_mounts_stamp)"
    [ -z "$efs_stamp" ] || sets+=(--set-string "podAnnotations.efs-mount-options=$efs_stamp")
  fi
  # Sandbox workers under gVisor: runsc installed on the nodes, and proven, before the chart uses it.
  [ "$(sandbox_runtime "${values[@]}" "${sets[@]}")" != gvisor ] || gvisor "$mode"
  # ---- sandbox: NetworkPolicy enforcement (TM-SANDBOX-19) -------------------------------------------
  # The workers' network confinement (no metadata service, no API, no Kubernetes API; the analytics
  # workers nothing at all) is NetworkPolicies, which EKS enforces only with the VPC CNI's policy
  # agent (Terraform: enable_network_policy = true). Not refused without it: customer code would
  # then run in the API's and controller's pods instead, beside every platform secret, which is
  # worse. Said loudly here, and `deploy.sh sandbox-check` fails until a worker can't reach them.
  # (kind, the rehearsal: kindnet enforces them; sandbox-check proves it there too.)
  if [ "$mode" != rehearsal ] && sandbox_enabled "${values[@]}" "${sets[@]}" && ! netpol_enforced; then
    printf '\n\033[1;31m%s\033[0m\n' \
      "WARNING: NetworkPolicies are NOT enforced in this cluster, and the sandbox workers (customer code) rely on them:" \
      "  they can reach the node's metadata service (169.254.169.254), the API, Valkey and the Kubernetes API." \
      "  Turn on the VPC CNI's policy agent (terraform/staging: enable_network_policy = true), and set the" \
      "  nodes' IMDS hop limit to 1 (deploy/aws/README.md, \"Turning on NetworkPolicy enforcement\")." \
      "  deploy.sh sandbox-check fails until a worker can't reach them; deploy.sh netpol-check checks every flow." >&2
  fi
  # ---- end of sandbox: NetworkPolicy enforcement --------------------------------------------------
  local role=writer; [ "$mode" != rehearsal ] && [ "$mode" != "$WRITER" ] && role=standby
  log "control plane ($mode, the $role) $image"
  helm upgrade --install cp "$CHART" -n "$NS" "${values[@]}" "${sets[@]}" --wait --timeout 15m
  if [ -n "$ingress_file" ] && [ "$mode" = "$WRITER" ]; then
    # CloudFront follows the writer's load balancer (its name exists once the Ingress does).
    if [ -n "$(cfg "(c.get('cloudfront') or {}).get('distribution_id') or ''")" ]; then
      for _ in $(seq 60); do [ -n "$(lb_address)" ] && break; sleep 5; done
      cloudfront_origin "$mode"
    fi
  fi
  if [ -n "$ingress_file" ] && [ -z "$url" ]; then
    # First deploy with a load balancer: AWS names it only after the Ingress exists.
    log "waiting for the load balancer's address"
    for _ in $(seq 60); do url="$(public_url "$mode")"; [ -n "$url" ] && break; sleep 5; done
    if [ -n "$url" ]; then
      helm upgrade --install cp "$CHART" -n "$NS" "${values[@]}" "${sets[@]}" \
        --set-string "config.CP_PUBLIC_URL=$url" --wait --timeout 15m
    else
      log "the load balancer has no address yet: kubectl describe ingress -n $NS cp-control-plane"
    fi
  fi
  [ -z "$url" ] || log "public address: $url (it can take a few minutes to answer after it's first created)"
  [ -z "$ingress_file" ] || rm -f "$ingress_file"  # it holds the origin secret
  [ "$mode" = rehearsal ] || efs_mounts_report
  kubectl get pods -n "$NS" -o wide
}

fixtures() {
  log "test fixtures: the test tenant's Vault, and the canary"
  kubectl apply -f "$HERE/k8s/test-vault.yaml"
  kubectl rollout status -n cp-testing deploy/vault --timeout=5m
  kubectl create configmap canary -n "$NS" --from-file=canary.py="$HERE/k8s/canary.py" --dry-run=client -o yaml \
    | kubectl apply -f -
  sed "s#__IMAGE__#$1#; s#__PULL__#$2#" "$HERE/k8s/canary-cronjob.yaml" | kubectl apply -n "$NS" -f -
  # The tenant isolation canary: its tenants made or repaired, then its CronJob. A failed setup
  # doesn't stop the deploy: the runs then report BROKEN (CPIsolationCanaryBroken).
  isolation_canary_setup || true
  # The rehearsal skips the storage and backups positive controls, as it did when its API pods
  # shared no volume; its shared volume (k8s/rehearsal-shared-volume.yaml) came with the sandbox
  # workers, and those two controls haven't been proved on it yet.
  local skip=""
  [ "${3:-}" = rehearsal ] && skip="storage,backups"
  sed "s#__IMAGE__#$1#; s#__PULL__#$2#; s#__SKIP_SURFACES__#$skip#" "$HERE/k8s/isolation-canary-cronjob.yaml" \
    | kubectl apply -n "$NS" -f -
}

# ---- the tenant isolation canary (control_plane/isolation_canary.py; docs/runbooks/isolation-breach.md) ----
# Two permanent canary tenants (zz-isolation-canary-a and -b, on a paid plan) try to reach each
# other's data every five minutes, in the region that writes. Setup runs inside an API pod (it holds
# the operator token and the store): the earlier credentials go in on stdin, the new ones come out on
# stdout and go straight into the cp-isolation-canary secret. Never in argv, never on the screen.

isolation_canary_setup() {  # in the current cluster (the writer's)
  local existing creds
  # The read-only string's probe (where the read pooler runs) needs the canary's own outbound public
  # addresses (the NAT gateways') on its projects' allow-lists: CP_ISOLATION_CANARY_PG_CIDRS, not a
  # secret. Unset, that probe isn't set up (setup says so); the others are unaffected.
  local pg_cidrs="${CP_ISOLATION_CANARY_PG_CIDRS:-}"
  log "isolation canary: the two canary tenants (zz-isolation-canary-a, -b)"
  existing="$(kubectl get secret -n "$NS" cp-isolation-canary -o jsonpath='{.data.credentials\.json}' 2>/dev/null \
    | base64 -d 2>/dev/null || true)"
  if ! creds="$(printf '%s' "$existing" | kubectl exec -i -n "$NS" deploy/cp-control-plane-api -c api -- \
      env "CP_ISOLATION_CANARY_PG_CIDRS=$pg_cidrs" python -m control_plane isolation-canary setup)" || [ -z "$creds" ]; then
    log "isolation canary: setup failed (above); runs report BROKEN until it succeeds: deploy/aws/deploy.sh isolation-canary setup"
    return 1
  fi
  printf '%s' "$creds" | kubectl create secret generic cp-isolation-canary -n "$NS" \
    --from-file=credentials.json=/dev/stdin --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  creds=""
  log "isolation canary: credentials in the cp-isolation-canary secret"
}

isolation_canary_cmd() {  # isolation_canary_cmd [primary|rehearsal] [run|setup], in either order
  local mode=primary sub=run a job status=""
  for a in "$@"; do
    case "$a" in
      primary|rehearsal) mode=$a ;;
      run|setup) sub=$a ;;
      *) die "usage: deploy/aws/deploy.sh isolation-canary [primary|rehearsal] [run|setup]" ;;
    esac
  done
  [ "$mode" != rehearsal ] && use_writer
  if [ "$sub" = setup ]; then isolation_canary_setup || die "isolation canary setup failed"; return 0; fi
  kubectl get cronjob -n "$NS" isolation-canary >/dev/null 2>&1 \
    || die "no isolation-canary CronJob here: deploy first (deploy/aws/deploy.sh $mode)"
  job="isolation-canary-$(date +%s)"
  log "isolation canary: $job (a minute or two)"
  kubectl create job -n "$NS" "$job" --from=cronjob/isolation-canary >/dev/null
  for _ in $(seq 72); do
    status="$(kubectl get job -n "$NS" "$job" -o jsonpath='{.status.conditions[?(@.status=="True")].type}' 2>/dev/null || true)"
    case "$status" in *Complete*|*Failed*) break ;; esac
    sleep 5
  done
  # Only its findings: probe names, outcomes and HTTP statuses (it never prints a credential).
  kubectl logs -n "$NS" "job/$job" --tail=-1 2>/dev/null | grep '^ISOLATION-CANARY' || true
  case "$status" in
    *Complete*) log "isolation canary: every probe refused, every positive control passed" ;;
    *) die "isolation canary failed (${status:-timed out}): BREACH lines page (docs/runbooks/isolation-breach.md); BROKEN means it couldn't tell" ;;
  esac
}

# ---- restore drills (k8s/restore_drill.py; docs/runbooks/restore-drills.md) ---------------------------
# Weekly, in the region that writes: the engine's newest backup restored from S3 into a throwaway
# cluster (engine-restore-drill), its canary checked, the cluster deleted, the result and RTO recorded
# (cp_restore_drill_* on /metrics, `deploy.sh report`). The standby region gets the same CronJob
# suspended: a run there, by hand, restores from the writer's archive. Off without the drill's IAM
# role (Terraform enable_restore_drills); the kind rehearsal has no object store to restore from.

drill_role() { cfg "(c['regions']['$1'].get('drill_role') or '')" 2>/dev/null || true; }

restore_drill_manifest() {  # restore_drill_manifest <slot> <image>: the CronJob, for this region and role
  local slot=$1 image=$2 suspend=false mode=writer report="http://cp-control-plane:8080" source=$WRITER size
  if [ "$slot" != "$WRITER" ]; then suspend=true; mode=standby; report=""; fi
  size="$(kubectl get cluster -n "$NS" engine -o jsonpath='{.spec.storage.size}' 2>/dev/null || true)"
  sed "s#__IMAGE__#$image#; s#__PULL__#IfNotPresent#; s#__SUSPEND__#$suspend#; s#__MODE__#$mode#; s#__REGION__#$(region_of "$slot")#; s#__SOURCE_PATH__#s3://$(cfg "c['regions']['$source']['engine_bucket']")/engine#; s#__ROLE_ARN__#$(drill_role "$slot")#; s#__ENGINE_IMAGE__#$ENGINE_IMAGE#; s#__STORAGE_CLASS__#cp-gp3#; s#__STORAGE_SIZE__#${size:-50Gi}#; s#__REPORT_URL__#$report#" \
    "$HERE/k8s/restore-drill-cronjob.yaml"
}

restore_drill_cronjob() {  # restore_drill_cronjob <slot> <image>: in the current cluster
  local slot=$1 image=$2
  if [ -z "$(drill_role "$slot")" ]; then
    kubectl delete cronjob -n "$NS" restore-drill --ignore-not-found >/dev/null
    log "restore drill: off (terraform apply with enable_restore_drills = true makes its role)"
    return 0
  fi
  log "restore drill: weekly CronJob ($([ "$slot" = "$WRITER" ] && echo "runs here" || echo "suspended: the writer runs it"))"
  kubectl create configmap restore-drill -n "$NS" --from-file=restore_drill.py="$HERE/k8s/restore_drill.py" \
    --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  restore_drill_manifest "$slot" "$image" | kubectl apply -n "$NS" -f - >/dev/null
}

restore_drill() {  # restore_drill [primary|recovery] [--store]
  load_config
  load_topology lenient
  local slot=${1:-$WRITER} job status="" result rc=0
  case "$slot" in primary|recovery) ;; *) die "usage: deploy/aws/deploy.sh restore-drill [primary|recovery] [--store]" ;; esac
  use_cluster "$slot"
  kubectl get cronjob -n "$NS" restore-drill >/dev/null 2>&1 \
    || die "no restore-drill CronJob in the $slot region: deploy it first (with enable_restore_drills = true in Terraform)"
  job="restore-drill-$(date +%s)"
  log "restore drill in the $slot region ($(region_of "$slot")), from the $WRITER region's archive: $job (up to an hour)"
  kubectl create job -n "$NS" "$job" --from=cronjob/restore-drill >/dev/null
  for _ in $(seq 860); do
    status="$(kubectl get job -n "$NS" "$job" -o jsonpath='{.status.conditions[?(@.status=="True")].type}' 2>/dev/null || true)"
    case "$status" in *Complete*|*Failed*) break ;; esac
    sleep 5
  done
  result="$(kubectl logs -n "$NS" "job/$job" --tail=-1 2>/dev/null | grep '^RESTORE-DRILL-' || true)"
  printf '%s\n' "$result" | grep -v '^RESTORE-DRILL-RESULT ' || true
  if [ "$slot" != "$WRITER" ] && [ -n "$result" ]; then
    # Recorded where writes go: the standby's control plane serves nothing until promoted.
    use_cluster "$WRITER"
    grep '^RESTORE-DRILL-RESULT ' <<<"$result" | sed 's/^RESTORE-DRILL-RESULT //' \
      | kubectl exec -i -n "$NS" deploy/cp-control-plane-api -c api -- python -c '
import json, os, sys, urllib.request
body = json.loads(sys.stdin.read())
body["details"]["recorded_by"] = "deploy.sh restore-drill"
req = urllib.request.Request("http://127.0.0.1:8080/v1/platform/restore-drills", method="POST", data=json.dumps(body).encode(),
                             headers={"Authorization": "Bearer " + os.environ["CP_ADMIN_TOKEN"], "Content-Type": "application/json"})
urllib.request.urlopen(req, timeout=30).read()' || log "the result couldn't be recorded in the $WRITER region (above: how it went)"
  fi
  case "$status" in *Complete*) log "restore drill passed ($slot)" ;; *) rc=1 ;; esac
  if [ -n "$STORE_DRILL" ]; then use_cluster "$slot"; restore_drill_store "$slot" || rc=1; fi
  [ "$rc" = 0 ] || die "restore drill failed (${status:-timed out}): docs/runbooks/restore-drills.md; kubectl -n $NS logs job/$job"
}

# --store: the control plane's own store (RDS, 7 days of automated backups) restored to its latest
# restorable time as a throwaway single-AZ instance in the same subnets and security group, checked
# from inside an API pod against the live store (the same migration, the same tables), then deleted.
# Runs with this machine's AWS credentials (rds:RestoreDBInstanceToPointInTime, DescribeDBInstances,
# DeleteDBInstance, AddTagsToResource), which the deploy role doesn't have. About $0.07 a run.
restore_drill_store() {  # restore_drill_store <slot>: in the current cluster
  local slot=$1 r src drill info subnets sgs pg addr t0 rc=0
  r="$(region_of "$slot")"
  src="$(cfg "c['regions']['$slot']['cluster']")-store"
  drill="$src-drill"
  log "store restore drill: $src to its latest restorable time, as $drill ($r; 10-20 minutes)"
  info="$(aws rds describe-db-instances --region "$r" --db-instance-identifier "$src" --output text \
    --query 'DBInstances[0].[DBSubnetGroup.DBSubnetGroupName, DBParameterGroups[0].DBParameterGroupName, join(`,`, VpcSecurityGroups[].VpcSecurityGroupId)]')" \
    || die "can't read $src (an operator's AWS credentials are needed for --store)"
  read -r subnets pg sgs <<<"$info"
  case "$subnets $sgs" in *None*|" "*|*" ") die "can't read $src's subnet group and security groups" ;; esac
  aws rds delete-db-instance --region "$r" --db-instance-identifier "$drill" --skip-final-snapshot \
    --delete-automated-backups >/dev/null 2>&1 && aws rds wait db-instance-deleted --region "$r" --db-instance-identifier "$drill" || true
  t0=$SECONDS
  aws rds restore-db-instance-to-point-in-time --region "$r" --source-db-instance-identifier "$src" \
    --target-db-instance-identifier "$drill" --use-latest-restorable-time --db-subnet-group-name "$subnets" \
    --db-parameter-group-name "$pg" --vpc-security-group-ids ${sgs//,/ } --no-multi-az --no-publicly-accessible \
    --no-deletion-protection --tags Key=cp:restore-drill,Value=true >/dev/null
  aws rds wait db-instance-available --region "$r" --db-instance-identifier "$drill" || rc=1
  addr="$(aws rds describe-db-instances --region "$r" --db-instance-identifier "$drill" \
    --query 'DBInstances[0].Endpoint.Address' --output text 2>/dev/null || true)"
  case "$addr" in ""|None) rc=1 ;; esac
  if [ "$rc" = 0 ]; then
    # The pod's own store URL, with the host swapped: the restored instance has the same users and
    # passwords. Only the host name crosses the command line.
    kubectl exec -i -n "$NS" deploy/cp-control-plane-api -c api -- env DRILL_HOST="$addr" python - <<'PY' || rc=1
import os, sys, urllib.parse as u
import psycopg
live = os.environ["CP_DATABASE_URL"].replace("+psycopg", "")
p = u.urlsplit(live)
drill = p._replace(netloc=p.netloc.rsplit("@", 1)[0] + "@" + os.environ["DRILL_HOST"] + (f":{p.port}" if p.port else "")).geturl()
q = ("SELECT (SELECT version_num FROM alembic_version LIMIT 1), "
     "(SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public'), (SELECT count(*) FROM tenants)")
got = {}
for name, url in (("live", live), ("restored", drill)):
    with psycopg.connect(url, sslmode="require", connect_timeout=20) as c:
        got[name] = c.execute(q).fetchone()
print(f"  live: migration {got['live'][0]}, {got['live'][1]} tables, {got['live'][2]} tenants")
print(f"  restored: migration {got['restored'][0]}, {got['restored'][1]} tables, {got['restored'][2]} tenants")
sys.exit(0 if got["live"][:2] == got["restored"][:2] and got["restored"][2] > 0 else 1)
PY
  fi
  log "store restore drill: $([ "$rc" = 0 ] && echo passed || echo FAILED), RTO $((SECONDS - t0)) s; deleting $drill"
  aws rds delete-db-instance --region "$r" --db-instance-identifier "$drill" --skip-final-snapshot \
    --delete-automated-backups >/dev/null || log "delete $drill by hand: aws rds delete-db-instance --region $r --db-instance-identifier $drill --skip-final-snapshot"
  return "$rc"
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
                       "target_matchers": ['alertname=~"CPControllerStalled|CPCanary.*|CPIsolationCanary.*"']}],
}, indent=2))  # JSON is YAML: Alertmanager reads it as is
PY
}

# ---- sandbox: the workers' own metrics token (TM-SANDBOX-15) ----------------------------------------
# Prometheus reads two tokens from cp-metrics-token: the API's (CP_METRICS_TOKEN, for its /metrics)
# and the sandbox workers' own (the chart's sandbox Secret, key metrics-token): a worker never holds
# the API's. Empty when the workers are off (the cp-sandbox job then finds no pods anyway).
metrics_token_secret() {
  kubectl create secret generic cp-metrics-token -n cp-monitoring \
    --from-file=metrics-token=<(secret_field cp-secrets CP_METRICS_TOKEN) \
    --from-file=sandbox-metrics-token=<(secret_field cp-control-plane-sandbox metrics-token 2>/dev/null || true) \
    --dry-run=client -o yaml | kubectl apply -f - >/dev/null
}
# ---- end of sandbox: the workers' own metrics token --------------------------------------------------

monitoring() {
  local mode=$1 region env_name=$ENV_NAME rules_sum am_sum prom_sum am
  region="${PRIMARY_REGION:-us-east-1}"
  [ "$mode" = recovery ] && region="$RECOVERY_REGION"
  [ "$mode" = rehearsal ] && env_name=rehearsal
  log "monitoring: Prometheus, Alertmanager, kube-state-metrics ($region)"
  kubectl create namespace cp-monitoring --dry-run=client -o yaml | kubectl apply -f -
  metrics_token_secret
  kubectl create configmap prometheus-rules -n cp-monitoring --from-file="$ROOT/deploy/monitoring/rules" \
    --dry-run=client -o yaml | kubectl apply -f -
  am="$(alertmanager_config)"
  kubectl create secret generic alertmanager-config -n cp-monitoring --from-file=alertmanager.yml=<(printf '%s' "$am") \
    --dry-run=client -o yaml | kubectl apply -f -
  rules_sum="$(cat "$ROOT"/deploy/monitoring/rules/*.yaml | python3 -c "import hashlib,sys;print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest()[:16])")"
  am_sum="$(printf '%s' "$am" | python3 -c "import hashlib,sys;print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest()[:16])")"
  # Prometheus reads prometheus.yml through a subPath mount, which never sees a ConfigMap update: a
  # change to it (a scrape job, its credentials file) restarts the pod through this checksum.
  prom_sum="$(python3 -c "import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest()[:16])" "$ROOT/deploy/monitoring/k8s/monitoring.yaml")"
  local engine_role=primary
  [ "$mode" != rehearsal ] && [ "$mode" != "$WRITER" ] && engine_role=replica
  sed "s#__REGION__#$region#; s#__ENVIRONMENT__#$env_name#; s#__CP_NAMESPACE__#$NS#; s#__ENGINE_ROLE__#$engine_role#; s#__RULES_CHECKSUM__#\"$rules_sum\"#; s#__ALERTMANAGER_CHECKSUM__#\"$am_sum\"#; s#__PROMETHEUS_CHECKSUM__#\"$prom_sum\"#" \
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
time.sleep(35)  # one more evaluation with every target up
# A rule is "unknown" until its group's first evaluation: right after Prometheus restarts (a rules or
# role change restarts it), some groups haven't run yet. Wait for them; only "err" is a broken rule.
deadline = time.time() + 120
while True:
    groups = get(P + "/api/v1/rules")["data"]["groups"]
    pending_eval = [r["name"] for g in groups for r in g["rules"] if r.get("health") == "unknown"]
    if not pending_eval or time.time() > deadline:
        break
    time.sleep(5)
alerting = [r for g in groups for r in g["rules"] if r["type"] == "alerting"]
broken = [f"{r['name']} ({r.get('health')}: {r.get('lastError') or 'never evaluated'})"
          for g in groups for r in g["rules"] if r.get("health") != "ok"]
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

# ---- outbound email (deploy/aws/mail.py; README, "Email") ------------------------------------------
# One mail component per cluster, in this namespace: Mailpit (capture), Postfix relaying to SES
# (relay) or Postfix delivering itself (direct), or nothing (off). Only the control plane's pods
# reach it (ClusterIP Service, NetworkPolicy); nothing is published outside the cluster. The mode
# is recorded in the cp-mail-env ConfigMap the control plane reads its SMTP settings from, and
# every deploy keeps it (staging starts in capture).

MAIL_MODES="capture relay direct off"

mail_mode_current() {  # the current cluster's mode, "" if never set
  kubectl get configmap -n "$NS" cp-mail-env -o jsonpath='{.data.CP_MAIL_MODE}' 2>/dev/null || true
}

mail_cfg() {  # mail_cfg <key path under mail, python>: "" when absent
  cfg "(lambda m: $1)((c.get('mail') or {})) or ''" 2>/dev/null || true
}

# The credentials a mode needs, from Secrets Manager (replicated to both regions) into a Kubernetes
# secret that only the Postfix pod mounts. Never on a command line: they travel on stdin and through
# process substitution, and aren't logged.
mail_secrets() {  # mail_secrets <mode> <slot>
  local mode=$1 slot=$2 name json
  case "$mode" in
    relay) name="$(mail_cfg "(m.get('ses') or {}).get('secret_name')")" ;;
    direct) name="$(mail_cfg "(m.get('direct') or {}).get('secret_name')")" ;;
    *) return 0 ;;
  esac
  [ -n "$name" ] || die "mail: the deploy config names no secret for $mode (terraform apply)"
  json="$(aws secretsmanager get-secret-value --region "$(region_of "$slot")" --secret-id "$name" \
    --query SecretString --output text)" || die "mail: can't read $name from Secrets Manager"
  if [ "$mode" = relay ]; then
    kubectl create secret generic cp-mail-relay -n "$NS" --from-env-file=<(printf '%s' "$json" | python3 -c '
import json, sys
d = json.load(sys.stdin)
print("username=" + d["username"]); print("password=" + d["password"])') \
      --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  else
    kubectl create secret generic cp-mail-dkim -n "$NS" --from-file=private.key=<(printf '%s' "$json" | python3 -c '
import json, sys
sys.stdout.write(json.load(sys.stdin)["private_key"])') \
      --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  fi
}

mail_apply() {  # mail_apply <mode> <slot>: in the current cluster; sets MAIL_CHECKSUM
  local mode=$1 slot=$2 dir src="${CFG_FILE:-}" obj
  [ "$slot" = rehearsal ] && src=-
  dir="$(mktemp -d)"; chmod 700 "$dir"
  MAIL_CHECKSUM="$(python3 "$HERE/mail.py" render "$src" "$slot" "$mode" "$dir")" \
    || { rm -rf "$dir"; die "mail: $mode can't run in $slot (see above)"; }
  mail_secrets "$mode" "$slot"
  kubectl apply -f "$dir/env.json" >/dev/null
  [ "$mode" = off ] || kubectl apply -f "$dir/manifests.json" >/dev/null
  while IFS= read -r obj; do
    [ -z "$obj" ] || kubectl delete -n "$NS" "$obj" --ignore-not-found >/dev/null
  done <"$dir/prune.txt"
  rm -rf "$dir"
}

mail_component() {  # mail_component <slot>: on every deploy, the mode this cluster already has
  local slot=$1 mode
  mode="$(mail_mode_current)"
  if [ -z "$mode" ]; then
    mode=capture
    [ "$slot" = rehearsal ] && mode=off
  fi
  log "mail: $mode (change it with deploy/aws/deploy.sh mail <capture|relay|direct|off>)"
  mail_apply "$mode" "$slot"
}

mail_slots() {  # mail_slots <both|primary|recovery|rehearsal|"">: the slots to act on (prints them)
  case "${1:-}" in
    ""|both) echo "primary recovery" ;;
    primary|recovery|rehearsal) echo "$1" ;;
    *) die "which region: both, primary, recovery or rehearsal (not $1)" ;;
  esac
}

mail_set() {  # mail_set <mode> [both|primary|recovery|rehearsal]
  local mode=$1 slot slots
  slots="$(mail_slots "${2:-}")"
  [ "$slots" = rehearsal ] || load_config
  for slot in $slots; do
    [ "$slot" = rehearsal ] || use_cluster "$slot"
    mail_apply "$mode" "$slot"
    # The control plane reads cp-mail-env at start (envFrom).
    kubectl rollout restart -n "$NS" deploy/cp-control-plane-api deploy/cp-control-plane-controller >/dev/null 2>&1 \
      || log "$slot: the control plane isn't deployed yet; it picks the mail settings up when it is"
    kubectl rollout status -n "$NS" deploy/cp-control-plane-api --timeout=5m >/dev/null 2>&1 || true
    log "$slot: mail is $mode"
  done
  case "$mode" in
    capture) log "every email now lands in Mailpit: see them with deploy/aws/deploy.sh mail ui" ;;
    relay|direct)
      [ "$slots" = rehearsal ] && return 0
      log "what real delivery still needs (deploy/aws/deploy.sh mail check $mode):"
      mail_check "$mode" "${slots%% *}" || true ;;
    off) log "Strata has no mail relay now: sign-up shows links on the page (CP_STRATA_SHOW_LINKS)" ;;
  esac
}

mail_where() {  # mail_where [primary|recovery]: the cluster to look at (default: the writer); sets MAIL_SLOT
  load_config
  load_topology lenient
  MAIL_SLOT="${1:-$WRITER}"
  case "$MAIL_SLOT" in primary|recovery) ;; *) die "which region: primary or recovery (not $MAIL_SLOT)" ;; esac
  use_cluster "$MAIL_SLOT"
}

netpol_enforced() {  # succeeds if the VPC CNI's network policy agent enforces NetworkPolicies
  local s
  # The agent's container is named aws-eks-nodeagent; aws-network-policy-agent is its image.
  s="$(kubectl get daemonset -n kube-system aws-node -o jsonpath='{.spec.template.spec.containers[*].name} {.spec.template.spec.containers[*].image} {.spec.template.spec.containers[*].args}' 2>/dev/null || true)"
  case "$s" in *aws-network-policy-agent*enable-network-policy=true*) return 0 ;; esac
  return 1
}

mail_status() {  # mail_status [primary|recovery]
  mail_where "${1:-}"
  local mode pod region
  mode="$(mail_mode_current)"
  log "mail in $MAIL_SLOT ($(region_of "$MAIL_SLOT")): ${mode:-not set (the next deploy makes it capture)}"
  kubectl get deploy,svc,networkpolicy -n "$NS" -l app.kubernetes.io/part-of=cp-mail 2>/dev/null || true
  case "$mode" in
    relay|direct)
      pod="$(kubectl get pod -n "$NS" -l app.kubernetes.io/component=postfix -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)"
      if [ -n "$pod" ]; then
        kubectl exec -n "$NS" "$pod" -c postfix -- postqueue -p 2>/dev/null | python3 "$HERE/mail.py" queue-summary
        kubectl logs -n "$NS" "$pod" -c postfix --since=24h 2>/dev/null | python3 "$HERE/mail.py" log-errors
      else
        log "no Postfix pod running (kubectl get pods -n $NS -l app.kubernetes.io/part-of=cp-mail)"
      fi
      if [ "$mode" = relay ]; then
        region="$(mail_cfg "(m.get('ses') or {}).get('region')")"
        aws sesv2 get-account --region "${region:-us-east-1}" --output json 2>/dev/null | python3 "$HERE/mail.py" ses-summary \
          || echo "SES quota: can't read it (needs ses:GetAccount; run with an operator's credentials)"
      fi ;;
    capture) echo "inbox: deploy/aws/deploy.sh mail ui (Mailpit keeps the last 1000 emails, until its pod restarts)" ;;
  esac
  netpol_enforced || echo "warning: NetworkPolicies aren't enforced in this cluster (Terraform: enable_network_policy = true)"
}

mail_ui() {  # mail_ui [primary|recovery]: Mailpit's inbox on this machine only
  mail_where "${1:-}"
  [ "$(mail_mode_current)" = capture ] || die "the inbox exists only in capture mode (deploy/aws/deploy.sh mail capture)"
  log "Mailpit's inbox at http://localhost:8025 (this machine only; nothing else can reach it) — Ctrl-C to stop"
  kubectl port-forward -n "$NS" --address 127.0.0.1 deploy/cp-mailpit 8025:8025
}

# Preflight for real delivery: prints each thing a mode needs as ok or MISSING (with what to do),
# and fails if anything is missing. Reads only (a throwaway pod tests outbound port 25).
mail_check() {  # mail_check [mode] [slot]
  local mode="" slot="" a missing=0 domain region got
  for a in "$@"; do
    case " $MAIL_MODES " in *" $a "*) mode=$a; continue ;; esac
    case "$a" in primary|recovery) slot=$a ;; "") ;; *) die "mail check [relay|direct] [primary|recovery]" ;; esac
  done
  if [ -n "${CFG_FILE:-}" ] && [ -n "$slot" ]; then
    use_cluster "$slot"
  else
    mail_where "$slot"; slot=$MAIL_SLOT
  fi
  [ -n "$mode" ] || mode="$(mail_mode_current)"
  [ -n "$mode" ] || mode=capture
  log "mail check: $mode, in $slot ($(region_of "$slot"))"
  say() { if [ "$1" = ok ]; then printf '  ok       %s\n' "$2"; else printf '  MISSING  %s\n' "$2"; missing=1; fi; }
  if [ "$mode" != off ]; then
    if netpol_enforced; then say ok "NetworkPolicies are enforced (only the control plane reaches the relay)"
    else say no "NetworkPolicy enforcement: apply Terraform with enable_network_policy = true"; fi
  fi
  domain="$(mail_cfg "m.get('domain')")"
  case "$mode" in
    capture)
      got="$(kubectl get deploy -n "$NS" cp-mailpit -o jsonpath='{.status.readyReplicas}' 2>/dev/null || true)"
      if [ "${got:-0}" -ge 1 ]; then say ok "Mailpit is running"; else say no "Mailpit isn't running: deploy/aws/deploy.sh mail capture"; fi ;;
    relay)
      region="$(mail_cfg "(m.get('ses') or {}).get('region')")"
      got="$(aws sesv2 get-email-identity --region "$region" --email-identity "$domain" --output text \
        --query '[VerifiedForSendingStatus, DkimAttributes.Status, MailFromAttributes.MailFromDomainStatus]' 2>/dev/null || true)"
      case "$got" in
        True*SUCCESS*SUCCESS*) say ok "SES identity $domain: verified, DKIM and MAIL FROM set up" ;;
        "") say no "SES identity $domain: can't read it (terraform apply with enable_ses = true; needs ses:GetEmailIdentity)" ;;
        *) say no "SES identity $domain: not verified yet (${got//$'\t'/ }): add the DNS records below, then wait (up to 72 hours)" ;;
      esac
      got="$(aws sesv2 get-account --region "$region" --query ProductionAccessEnabled --output text 2>/dev/null || true)"
      case "$got" in
        True) say ok "SES production access (any recipient)" ;;
        *) say no "SES production access: in the sandbox SES sends only to verified addresses. Request it: SES console → Account dashboard → Request production access (README, Email)" ;;
      esac
      if kubectl get secret -n "$NS" cp-mail-relay >/dev/null 2>&1; then say ok "SES SMTP credentials (secret cp-mail-relay)"
      else say no "SES SMTP credentials: deploy/aws/deploy.sh mail relay copies them from Secrets Manager"; fi ;;
    direct)
      # Port 25 from inside the cluster (through the NAT gateway), to a big provider's MX.
      kubectl delete pod -n "$NS" cp-mail-port25 --ignore-not-found >/dev/null 2>&1 || true
      got="$(kubectl run cp-mail-port25 -n "$NS" --rm -i --restart=Never --quiet --image="$POSTFIX_IMAGE" \
        --override-type=strategic --overrides="$(restricted_pod cp-mail-port25 65534)" \
        --pod-running-timeout=3m --command -- bash -c \
        'timeout 10 bash -c "exec 3<>/dev/tcp/gmail-smtp-in.l.google.com/25" 2>/dev/null && echo open || echo blocked' 2>/dev/null || true)"
      case "$got" in
        *open*) say ok "outbound port 25 is open" ;;
        *) say no "outbound port 25 is blocked: ask AWS to remove the limit (Support → \"Request to remove email sending limitations\", README, Email)" ;;
      esac ;;
  esac
  if [ "$mode" = relay ] || [ "$mode" = direct ]; then
    if [ "$(mail_mode_current)" = "$mode" ]; then
      got="$(kubectl get deploy -n "$NS" cp-postfix -o jsonpath='{.status.readyReplicas}' 2>/dev/null || true)"
      if [ "${got:-0}" -ge 1 ]; then say ok "Postfix is running"; else say no "Postfix isn't running: kubectl describe pod -n $NS -l app.kubernetes.io/component=postfix"; fi
    fi
    python3 "$HERE/mail.py" check "$CFG_FILE" "$slot" "$mode" || missing=1
  fi
  if [ "$missing" = 0 ]; then log "mail check: ready for $mode"; return 0; fi
  log "mail check: something is missing (above). The records: terraform output mail_dns_records"
  return 1
}

mail_cmd() {  # mail_cmd <sub> [args]
  local sub=${1:-}
  shift || true
  case "$sub" in
    capture|relay|direct|off) mail_set "$sub" "${1:-}" ;;
    status) mail_status "${1:-}" ;;
    ui) mail_ui "${1:-}" ;;
    check) mail_check "$@" ;;
    *) die "usage: deploy/aws/deploy.sh mail <capture|relay|direct|off|status|ui|check> (README, Email)" ;;
  esac
}

# ---- commands -----------------------------------------------------------------------------------

# ---- sandbox workers and gVisor (chart: sandbox.*; k8s/gvisor.yaml; docs/strata.md, "Sandbox workers") ----
# With sandbox.enabled the API and controller send customer code (analytics runners, dbt) to the
# sandbox worker pods; with sandbox.runtimeClassName gvisor those pods run under gVisor. Before the
# chart asks for that runtime, the installer puts runsc on the labelled nodes and a pod must start
# under it, or the deploy stops here with what to do.

sandbox_runtime() {  # sandbox_runtime <helm values and --set args>: the workers' runtimeClassName ("" = runc, or no workers)
  helm template cp "$CHART" -n "$NS" "$@" --show-only templates/sandbox.yaml 2>/dev/null \
    | awk '$1 == "runtimeClassName:" {print $2; exit}' || true
}

sandbox_enabled() {  # sandbox_enabled <helm values and --set args>: succeeds if the chart deploys sandbox workers
  helm template cp "$CHART" -n "$NS" "$@" --show-only templates/sandbox.yaml 2>/dev/null | grep '^kind: Deployment' >/dev/null
}

gvisor() {  # gvisor <primary|recovery|rehearsal>: runsc on the nodes, and one pod proven to run under it
  local mode=$1 nodes
  log "gVisor for the sandbox workers (k8s/gvisor.yaml)"
  # The nodes it goes on: kind's workers in the rehearsal; every node in staging (a node added later
  # gets the label, and so gVisor, on the next deploy; until then no worker is scheduled there).
  if [ "$mode" = rehearsal ]; then
    mapfile -t nodes < <(kubectl get nodes -l '!node-role.kubernetes.io/control-plane' -o name)
  else
    mapfile -t nodes < <(kubectl get nodes -o name)
  fi
  [ "${#nodes[@]}" -gt 0 ] || die "no nodes to install gVisor on"
  # ---- sandbox: one node at a time (TM-SANDBOX-9) -------------------------------------------------
  # The installer restarts containerd on its node. The DaemonSet's maxUnavailable paces updates only:
  # labelling every node at once would start every node's installer, and restart every containerd,
  # together. So: label one node, wait for its installer to be ready (installed, containerd back
  # with every container), then the next.
  local node applied=0
  for node in "${nodes[@]}"; do
    kubectl label --overwrite "$node" cp.sandbox/gvisor=true >/dev/null
    if [ "$applied" = 0 ]; then kubectl apply -f "$HERE/k8s/gvisor.yaml"; applied=1; fi
    gvisor_node_ready "${node#node/}" || {
      kubectl logs -n kube-system -l app.kubernetes.io/name=cp-gvisor-installer -c install --tail=30 --prefix 2>/dev/null || true
      die "gVisor's installer didn't finish on ${node#node/} (its log is above); the nodes after it weren't touched. To deploy without gVisor: sandbox.runtimeClassName \"\" in the values (the workers then run under runc)"
    }
  done
  # ---- end of sandbox: one node at a time ---------------------------------------------------------
  if ! kubectl rollout status -n kube-system ds/cp-gvisor-installer --timeout=8m; then
    kubectl logs -n kube-system -l app.kubernetes.io/name=cp-gvisor-installer -c install --tail=30 --prefix 2>/dev/null || true
    die "gVisor's installer didn't finish on every labelled node (its log is above). To deploy without gVisor: sandbox.runtimeClassName \"\" in the values (the workers then run under runc)"
  fi
  gvisor_check
}

gvisor_node_ready() {  # gvisor_node_ready <node>: its installer pod exists and is ready (8 minutes at most)
  local pod="" _
  for _ in $(seq 60); do
    pod="$(kubectl get pod -n kube-system -l app.kubernetes.io/name=cp-gvisor-installer \
      --field-selector "spec.nodeName=$1" -o name 2>/dev/null || true)"
    pod="${pod%%$'\n'*}"
    [ -n "$pod" ] && break
    sleep 2
  done
  [ -n "$pod" ] || return 1
  log "gVisor's installer on $1 ($pod)"
  kubectl wait -n kube-system --for=condition=Ready "$pod" --timeout=8m >/dev/null
}

gvisor_check() {  # a pod with runtimeClassName gvisor must start, and see gVisor's kernel
  local phase="" out
  kubectl delete pod -n "$NS" cp-gvisor-check --ignore-not-found --wait=true >/dev/null
  kubectl apply -n "$NS" -f "$HERE/k8s/gvisor-check.yaml" >/dev/null
  for _ in $(seq 90); do
    phase="$(kubectl get pod -n "$NS" cp-gvisor-check -o jsonpath='{.status.phase}' 2>/dev/null || true)"
    case "$phase" in Succeeded|Failed) break ;; esac
    sleep 2
  done
  out="$(kubectl logs -n "$NS" cp-gvisor-check 2>/dev/null || true)"
  if [ "$phase" != Succeeded ] || ! grep -q 'gvisor' <<<"$out"; then
    printf '%s\n' "$out"
    kubectl describe pod -n "$NS" cp-gvisor-check 2>/dev/null | sed -n '/^Events:/,$p' | tail -15 || true
    kubectl delete pod -n "$NS" cp-gvisor-check --ignore-not-found --wait=false >/dev/null
    die "a pod with runtimeClassName gvisor didn't run under gVisor (phase: ${phase:-none}; output and events above). The installer's log: kubectl logs -n kube-system -l app.kubernetes.io/name=cp-gvisor-installer -c install. To deploy without gVisor: sandbox.runtimeClassName \"\""
  fi
  kubectl delete pod -n "$NS" cp-gvisor-check --ignore-not-found --wait=false >/dev/null
  log "a pod runs under gVisor ($(head -1 <<<"$out"))"
}

# Rehearsal only: the data volume every pod shares (k8s/rehearsal-shared-volume.yaml), as EFS is on
# staging; the sandbox workers need the API's session files.
rehearsal_shared_volume() {
  log "shared data volume (stand-in for EFS)"
  kubectl apply -f "$HERE/k8s/rehearsal-shared-volume.yaml"
}

sandbox_check() {  # sandbox_check [primary|recovery|rehearsal]: the workers end to end (k8s/sandbox_check.py)
  local mode=${1:-primary} expect out rc=0
  [ "$mode" = rehearsal ] || { load_config; use_cluster "$mode"; }
  kubectl get deploy -n "$NS" cp-control-plane-sandbox >/dev/null 2>&1 \
    || die "no sandbox workers here (the chart's sandbox.enabled is off): nothing to check"
  expect="$(kubectl get deploy -n "$NS" cp-control-plane-sandbox -o jsonpath='{.spec.template.spec.runtimeClassName}')"
  [ "$expect" = gvisor ] || expect=runc
  log "sandbox workers ($mode): health, the token, a session's query, import and read on a worker (expect $expect)"
  kubectl rollout status -n "$NS" deploy/cp-control-plane-sandbox --timeout=5m
  # In an API pod: the script on stdin, its environment (the token) stays there.
  out="$(kubectl exec -i -n "$NS" deploy/cp-control-plane-api -c api -- python - "$expect" <"$HERE/k8s/sandbox_check.py" 2>&1)" || rc=$?
  grep '^SANDBOX-CHECK' <<<"$out" || printf '%s\n' "$out" | tail -20
  [ "$rc" -eq 0 ] || die "the sandbox workers' check failed (above); kubectl logs -n $NS -l app.kubernetes.io/component=sandbox"
  # ---- sandbox: network confinement, proved from inside the workers (TM-SANDBOX-19) ---------------
  # Each kind of worker tries the node's metadata service, the API's Service and the Kubernetes API
  # (by address: the analytics workers have no DNS) and must reach none of them; the analytics
  # workers not the engine either, while the dbt workers must reach it (the positive control that
  # tells "filtered" from "the probe is broken"). The addresses come from an API pod.
  [ "$mode" = rehearsal ] || netpol_enforced \
    || log "WARNING: the VPC CNI's network policy agent isn't on here: expect the probes below to fail"
  local targets kind dep probe_rc
  kubectl rollout status -n "$NS" deploy/cp-control-plane-sandbox-dbt --timeout=5m
  targets="$(kubectl exec -i -n "$NS" deploy/cp-control-plane-api -c api -- python - targets <"$HERE/k8s/sandbox_check.py")" \
    || die "couldn't work out the addresses to probe (in an API pod)"
  for kind in analytics dbt; do
    dep=cp-control-plane-sandbox; [ "$kind" = dbt ] && dep=cp-control-plane-sandbox-dbt
    probe_rc=0
    # shellcheck disable=SC2086  # the targets are words: name=address:port
    out="$(kubectl exec -i -n "$NS" "deploy/$dep" -c sandbox -- python - probe "$kind" "$expect" $targets \
      <"$HERE/k8s/sandbox_check.py" 2>&1)" || probe_rc=$?
    grep '^SANDBOX-PROBE' <<<"$out" || printf '%s\n' "$out" | tail -20
    [ "$probe_rc" -eq 0 ] || die "a $kind sandbox worker reaches what it must not, or not what it must (above): are NetworkPolicies enforced (Terraform: enable_network_policy = true)?"
  done
  # ---- end of sandbox: network confinement --------------------------------------------------------
  log "sandbox workers: passed"
}

# ---- NetworkPolicy enforcement: the staging flows, in the cluster (README, "Turning on NetworkPolicy enforcement") ----
# Every NetworkPolicy is proved in the kind rehearsal, but staging has flows kind doesn't: the ALB
# and the NLBs (health checks from their own addresses, clients' public addresses kept), RDS,
# ElastiCache and the peered region's store, S3 and STS, Secrets Manager, and the VPC CNI's own way
# of enforcing (Services' ClusterIPs matched by the policy's selector, the node's address allowed
# for kubelet probes). tests/test_netpol_staging_flows.py checks the policies against the flow
# table; this proves the same flows in a real cluster, after `terraform apply` with
# enable_network_policy = true. Run before it too: the flows must pass already (a baseline), and
# the isolation checks show OPEN until enforcement is on. The probes (k8s/netpol_probe.py) print
# names, addresses and outcomes, never a credential: URLs from a pod's environment stay there.
NP_NAMESPACES="cp,cp-monitoring,cp-cache,cp-capacity"

np_result() {  # np_result <pass|fail|skip|info> <check> <detail>
  local r=$1 what=$2 detail=${3:-}
  case "$r" in
    pass) printf '  \033[32mPASS\033[0m  %s: %s\n' "$what" "$detail" ;;
    fail) printf '  \033[1;31mFAIL\033[0m  %s: %s\n' "$what" "$detail"; NP_FAILED+=("$what") ;;
    skip) printf '  SKIP  %s: %s\n' "$what" "$detail" ;;
    info) printf '  INFO  %s: %s\n' "$what" "$detail" ;;
  esac
}

np_isolation() {  # np_isolation <check> <rc> <detail>: before enforcement, an open path is expected
  if [ "$2" = 0 ]; then np_result pass "$1" "$3"
  elif [ "${NP_ENFORCED:-0}" = 0 ]; then
    printf '  \033[33mOPEN\033[0m  %s: %s (expected until enforcement is on)\n' "$1" "$3"; NP_OPEN+=("$1")
  else np_result fail "$1" "$3"; fi
}

np_judge() {  # np_judge <check> <k8s/netpol_probe.py output>: allow results are flows, deny results isolation
  local what=$1 shown rc=0
  shown="$(python3 "$HERE/netpol_check.py" show <<<"$2")" || rc=$?
  shown="$(sed '2,$s/^/        /' <<<"$shown")"
  if [ $((rc & 4)) -ne 0 ]; then np_result fail "$what" "$shown"; return; fi
  if [ $((rc & 1)) -ne 0 ]; then np_result fail "$what" "$shown"
  elif [ $((rc & 2)) -ne 0 ]; then np_isolation "$what" 1 "$shown"
  else np_result pass "$what" "$shown"; fi
}

np_exec_probe() {  # np_exec_probe <namespace> <pod|deploy/name> <container> <probe specs...>
  local ns=$1 target=$2 ctr=$3
  shift 3
  kubectl exec -i -n "$ns" "$target" -c "$ctr" -- python - probe "$@" <"$HERE/k8s/netpol_probe.py" 2>&1 || true
}

np_load_balancers() {  # np_load_balancers <region>: every TargetGroupBinding's targets healthy
  local region=$1 lines kind name arn health out rc
  lines="$(kubectl get targetgroupbindings.elbv2.k8s.aws -A -o json 2>/dev/null | python3 "$HERE/netpol_check.py" tgbs || true)"
  if [ -z "$lines" ]; then
    np_result skip "load balancers' health checks" "no TargetGroupBindings (no load balancer controller role yet?)"
    return 0
  fi
  while read -r kind name arn; do
    [ -n "$arn" ] || continue
    health="$(aws elbv2 describe-target-health --region "$region" --target-group-arn "$arn" --output json 2>/dev/null || echo '{}')"
    rc=0
    out="$(printf '[{"name":"%s","arn":"%s","health":%s}]' "$name" "$arn" "$health" | python3 "$HERE/netpol_check.py" target-health)" || rc=$?
    case "$kind" in
      alb-api) kind="ALB -> API pods (8080, IP targets)" ;;
      nlb-pooler) kind="NLB -> pooler $name (5432, client IP kept)" ;;
      nlb-cache) kind="NLB -> cache proxy (6380, client IP kept)" ;;
      *) kind="load balancer -> $name" ;;
    esac
    if [ "$rc" = 0 ]; then np_result pass "$kind" "$out"; else np_result fail "$kind" "$out"; fi
  done <<<"$lines"
}

np_nlb_sources() {  # np_nlb_sources <namespace> <service> <port> <cidrs, comma-separated> <region>
  local dir groups out rc=0
  dir="$(mktemp -d)"
  kubectl get service -n "$1" "$2" -o json >"$dir/svc.json" 2>/dev/null || echo '{}' >"$dir/svc.json"
  aws elbv2 describe-load-balancers --region "$5" --output json >"$dir/lbs.json" 2>/dev/null || echo '{}' >"$dir/lbs.json"
  groups="$(printf '{"service":%s,"lbs":%s}' "$(cat "$dir/svc.json")" "$(cat "$dir/lbs.json")" | python3 "$HERE/netpol_check.py" nlb-groups)"
  if [ -n "$groups" ]; then
    # shellcheck disable=SC2086  # security group ids are words
    aws ec2 describe-security-groups --region "$5" --group-ids $groups --output json >"$dir/sgs.json" 2>/dev/null || echo '{}' >"$dir/sgs.json"
  else
    echo '{}' >"$dir/sgs.json"
  fi
  out="$(printf '{"service":%s,"lbs":%s,"sgs":%s}' "$(cat "$dir/svc.json")" "$(cat "$dir/lbs.json")" "$(cat "$dir/sgs.json")" \
    | python3 "$HERE/netpol_check.py" nlb-sources "$3" "${4:--}")" || rc=$?
  rm -rf "$dir"
  if [ "$rc" = 0 ]; then np_result pass "who may reach $1/$2 (allowed CIDRs only)" "$out"
  else np_result fail "who may reach $1/$2 (allowed CIDRs only)" "$out"; fi
}

np_cronjob_run() {  # np_cronjob_run <cronjob> <check>: one run now, from the CronJob (4 minutes at most)
  local job status=""
  kubectl get cronjob -n "$NS" "$1" >/dev/null 2>&1 || { np_result skip "$2" "no $1 CronJob here"; return 0; }
  job="netpol-check-$1-$(date +%s)"
  kubectl create job -n "$NS" "$job" --from="cronjob/$1" >/dev/null
  for _ in $(seq 48); do
    status="$(kubectl get job -n "$NS" "$job" -o jsonpath='{.status.conditions[?(@.status=="True")].type}' 2>/dev/null || true)"
    case "$status" in *Complete*|*Failed*) break ;; esac
    sleep 5
  done
  case "$status" in
    *Complete*) np_result pass "$2" "job $job completed" ;;
    *) np_result fail "$2" "job $job: ${status:-still running after 4 minutes} (kubectl logs -n $NS job/$job)"; return 0 ;;
  esac
  kubectl delete job -n "$NS" "$job" --ignore-not-found --wait=false >/dev/null 2>&1 || true
}

np_probe_pod() {  # np_probe_pod <image> <probe specs...>: a throwaway pod no policy admits anywhere
  local image=$1 pod phase="" out
  shift
  pod="netpol-check-probe-$(date +%s)"
  kubectl run "$pod" -n "$NS" --restart=Never --image="$image" --labels=cp-netpol-check=probe \
    --override-type=strategic --overrides="$(restricted_pod "$pod")" \
    --command -- python -c "$(cat "$HERE/k8s/netpol_probe.py")" probe "$@" >/dev/null 2>&1 || { echo "the probe pod wasn't admitted"; return 0; }
  for _ in $(seq 60); do
    phase="$(kubectl get pod -n "$NS" "$pod" -o jsonpath='{.status.phase}' 2>/dev/null || true)"
    case "$phase" in Succeeded|Failed) break ;; esac
    sleep 2
  done
  out="$(kubectl logs -n "$NS" "$pod" 2>&1 || true)"
  kubectl delete pod -n "$NS" "$pod" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  printf '%s\n' "$out"
}

netpol_check() {  # netpol_check [primary|recovery]
  local mode=${1:-primary} role region ours out rc instances primary n url code cidrs jobs addrs
  case "$mode" in primary|recovery) ;; *) die "usage: deploy/aws/deploy.sh netpol-check [primary|recovery]" ;; esac
  load_config
  load_topology lenient
  use_cluster "$mode"
  region="$(region_of "$mode")"
  role=standby; [ "$mode" = "$WRITER" ] && role=writer
  NP_FAILED=(); NP_OPEN=(); NP_ENFORCED=0
  log "netpol-check: the $mode region ($region, the $role), staging's flows and isolation"

  # -- the policy agent ---------------------------------------------------------------------------
  if netpol_enforced; then
    NP_ENFORCED=1
    np_result pass "enforcement" "the VPC CNI's network policy agent is on"
    if kubectl rollout status ds/aws-node -n kube-system --timeout=3m >/dev/null 2>&1; then
      np_result pass "policy agent" "aws-node ready on every node (vpc-cni add-on $(aws eks describe-addon --region "$region" \
        --cluster-name "$(cfg "c['regions']['$mode']['cluster']")" --addon-name vpc-cni --query addon.addonVersion --output text 2>/dev/null || echo '?'))"
    else
      np_result fail "policy agent" "aws-node isn't ready everywhere: kubectl -n kube-system get pods -l k8s-app=aws-node"
    fi
    rc=0
    out="$(printf '{"policies":%s,"endpoints":%s}' "$(kubectl get networkpolicy -A -o json)" \
      "$(kubectl get policyendpoints.networking.k8s.aws -A -o json 2>/dev/null || echo '{}')" \
      | python3 "$HERE/netpol_check.py" policy-endpoints "$NP_NAMESPACES")" || rc=$?
    if [ "$rc" = 0 ]; then np_result pass "policies with the agents" "$out"; else np_result fail "policies with the agents" "$out"; fi
  else
    np_result info "enforcement" "OFF (Terraform enable_network_policy = false): a baseline run; isolation checks show OPEN"
  fi

  # -- every pod ready: kubelet probes come from the node, which the agent always admits ---------------
  rc=0
  out="$(kubectl get pods -A -o json | python3 "$HERE/netpol_check.py" not-ready \
    "$NP_NAMESPACES,cp-testing,cnpg-system,external-secrets,kyverno,kube-system")" || rc=$?
  if [ "$rc" = 0 ]; then np_result pass "pods ready (kubelet probes)" "$out"; else np_result fail "pods ready (kubelet probes)" "$out"; fi

  # -- the load balancers: health checks from their own addresses, then who may reach them ----------
  np_load_balancers "$region"
  if [ "$role" = writer ]; then
    url="$(public_url "$mode" 2>/dev/null || true)"
    if [ -z "$url" ]; then
      np_result skip "public address -> CloudFront -> ALB -> API" "no public address yet"
    else
      code="$(curl -sS -o /dev/null -w '%{http_code}' -m 20 "$url/healthz" 2>/dev/null || true)"
      if [ "$code" = 200 ]; then np_result pass "public address -> CloudFront -> ALB -> API" "$url/healthz: 200"
      else np_result fail "public address -> CloudFront -> ALB -> API" "$url/healthz: ${code:-no answer}"; fi
    fi
  else
    np_result skip "public address -> CloudFront -> ALB -> API" "the standby: CloudFront follows the writer (its ALB's targets are above)"
  fi
  if pg_endpoint_on "$mode"; then
    cidrs="$(cfg "','.join((c.get('pg_endpoint') or {}).get('source_cidrs') or [])" 2>/dev/null || true)"
    for n in $(python3 "$HERE/pg_endpoint.py" poolers "$(pg_read_pooler "$mode")" | tr ',' ' '); do
      np_nlb_sources "$NS" "$n" 5432 "$cidrs" "$region"
    done
  fi
  if strata_cache_on "$mode"; then
    cidrs="$(cfg "','.join((c.get('strata_cache') or {}).get('source_cidrs') or [])" 2>/dev/null || true)"
    np_nlb_sources cp-cache cache-proxy 6380 "$cidrs" "$region"
  fi

  # -- the engine: replication inside the region, the archive across regions, the operator ----------
  instances="$(kubectl get cluster -n "$NS" engine -o jsonpath='{.spec.instances}' 2>/dev/null || echo 0)"
  rc=0
  out="$(kubectl get cluster -n "$NS" engine -o json 2>/dev/null | python3 "$HERE/netpol_check.py" engine "$role")" || rc=$?
  if [ "$rc" = 0 ]; then np_result pass "engine (operator -> instances 8000; S3 archive)" "$out"
  else np_result fail "engine (operator -> instances 8000; S3 archive)" "$out"; fi
  primary="$(kubectl get cluster -n "$NS" engine -o jsonpath='{.status.currentPrimary}' 2>/dev/null || true)"
  if [ -n "$primary" ]; then
    n="$(kubectl exec -n "$NS" "$primary" -c postgres -- psql -U postgres -tAc \
      "SELECT (SELECT count(*) FROM pg_stat_replication WHERE state = 'streaming') || CASE WHEN pg_is_in_recovery() THEN ' t' ELSE ' f' END" 2>/dev/null || true)"
    read -r out code <<<"$n"
    if [ -n "$out" ] && [ "$out" -ge $((instances - 1)) ] 2>/dev/null; then
      if [ "$role" = writer ]; then np_result pass "engine replication (instance <-> instance 5432)" "$out replicas streaming from $primary"
      elif [ "$code" = t ]; then np_result pass "engine replication (instance <-> instance 5432)" "$out replicas streaming from $primary, which follows the writer's archive (S3)"
      else np_result fail "engine replication (instance <-> instance 5432)" "$primary isn't in recovery in the standby region"; fi
    else
      np_result fail "engine replication (instance <-> instance 5432)" "${out:-?} of $((instances - 1)) replicas streaming from $primary"
    fi
  else
    np_result fail "engine replication (instance <-> instance 5432)" "no current primary"
  fi

  # -- admission webhooks (CloudNativePG's, Kyverno's): the API server reaches them ----------------
  ours="$(kubectl get deploy -n "$NS" cp-control-plane-api -o jsonpath='{.spec.template.spec.containers[0].image}' 2>/dev/null || true)"
  if kubectl annotate --dry-run=server --overwrite -n "$NS" cluster/engine "cp/netpol-check=$(date +%s)" >/dev/null 2>&1 \
      && kubectl run netpol-check-dryrun -n "$NS" --dry-run=server --restart=Never --image="$ours" \
        --override-type=strategic --overrides="$(restricted_pod netpol-check-dryrun)" --command -- true >/dev/null 2>&1; then
    np_result pass "admission webhooks" "a server-side dry run of the engine and of a pod went through"
  else
    np_result fail "admission webhooks" "a server-side dry run failed: kubectl get validatingwebhookconfigurations,mutatingwebhookconfigurations"
  fi

  # -- monitoring: Prometheus scrapes everything it should --------------------------------------------
  jobs="cp-api:1 engine:$instances kube-state-metrics:1 prometheus:1"
  kubectl get deploy -n "$NS" cp-control-plane-sandbox >/dev/null 2>&1 && jobs="$jobs cp-sandbox:1"
  kubectl get statefulset -n cp-cache strata-cache >/dev/null 2>&1 && jobs="$jobs strata-cache:1"
  rc=0
  # shellcheck disable=SC2086  # job:min words
  out="$(kubectl exec -i -n "$NS" deploy/cp-control-plane-api -c api -- python - prometheus \
    http://prometheus.cp-monitoring.svc:9090 $jobs <"$HERE/k8s/netpol_probe.py" 2>&1)" || rc=$?
  out="$(grep '^NETPOL-PROM' <<<"$out" || tail -3 <<<"$out")"
  if [ "$rc" = 0 ]; then np_result pass "Prometheus -> its targets" "${out#NETPOL-PROM }"; else np_result fail "Prometheus -> its targets" "${out#NETPOL-PROM }"; fi

  # -- External Secrets Operator -> Secrets Manager (IRSA: STS) ----------------------------------------
  if eso_on "$mode"; then
    if ( external_secrets_refresh ) >/dev/null 2>&1; then np_result pass "External Secrets Operator -> Secrets Manager" "cp-secrets synced just now ($(eso_status))"
    else np_result fail "External Secrets Operator -> Secrets Manager" "no sync in 5 minutes ($(eso_status))"; fi
  else
    np_result skip "External Secrets Operator -> Secrets Manager" "not used here (enable_external_secrets)"
  fi

  # -- the control plane's pods: what they reach (RDS, the peered store, Valkey, S3/STS, the cluster) --
  local api_specs=("dns=dns:engine-rw.$NS.svc:allow" "engine=engine-rw.$NS.svc:5432:allow"
    "store=env:CP_DATABASE_URL:allow" "peer-region-store=env:CP_REPLICA_URL:allow" "directory=env:CP_DIRECTORY_URL:allow"
    "valkey=env:CP_VALKEY_URL:allow" "sts=sts.$region.amazonaws.com:443:allow" "s3=s3.$region.amazonaws.com:443:allow"
    "kubernetes-api=kubernetes.default.svc:443:allow" "prometheus=prometheus.cp-monitoring.svc:9090:allow"
    "imds=169.254.169.254:80:deny")
  kubectl get svc -n "$NS" cp-control-plane-sandbox >/dev/null 2>&1 && api_specs+=("sandbox=cp-control-plane-sandbox.$NS.svc:8090:allow")
  kubectl get svc -n "$NS" cp-mail >/dev/null 2>&1 && api_specs+=("mail=cp-mail.$NS.svc:587:allow")
  kubectl get svc -n "$NS" engine-pooler-tx >/dev/null 2>&1 && api_specs+=("pooler=engine-pooler-tx.$NS.svc:5432:allow")
  kubectl get svc -n cp-cache strata-cache >/dev/null 2>&1 && api_specs+=("cache=strata-cache.cp-cache.svc:6379:allow")
  kubectl get svc -n cp-cache cache-proxy >/dev/null 2>&1 && api_specs+=("cache-proxy=cache-proxy.cp-cache.svc:6380:allow")
  np_judge "API pod -> its dependencies (and not the metadata service)" \
    "$(np_exec_probe "$NS" deploy/cp-control-plane-api api "${api_specs[@]}")"
  np_judge "controller pod -> its dependencies (and not the metadata service)" \
    "$(np_exec_probe "$NS" deploy/cp-control-plane-controller controller "dns=dns:engine-rw.$NS.svc:allow" \
       "engine=engine-rw.$NS.svc:5432:allow" "store=env:CP_DATABASE_URL:allow" "kubernetes-api=kubernetes.default.svc:443:allow" \
       "sts=sts.$region.amazonaws.com:443:allow" "imds=169.254.169.254:80:deny")"

  # -- Strata Cache's TLS proxy: the cache and DNS, nothing else -------------------------------------
  if kubectl get deploy -n cp-cache cache-proxy >/dev/null 2>&1; then
    np_judge "cache proxy -> the cache only" "$(np_exec_probe cp-cache deploy/cache-proxy proxy \
      "dns=dns:strata-cache.cp-cache.svc:allow" "cache=strata-cache.cp-cache.svc:6379:allow" \
      "api=cp-control-plane.$NS.svc:8080:deny" "engine=engine-rw.$NS.svc:5432:deny" "imds=169.254.169.254:80:deny")"
  fi

  # -- a pod no policy admits: the engine, the workers, the relay and the cache refuse it ---------------
  if [ -n "$ours" ]; then
    local probe_specs=("api=cp-control-plane.$NS.svc:8080:allow" "dns=dns:engine-rw.$NS.svc:allow"
      "engine=engine-rw.$NS.svc:5432:deny" "engine-replicas=engine-ro.$NS.svc:5432:deny")
    kubectl get svc -n "$NS" cp-control-plane-sandbox >/dev/null 2>&1 && probe_specs+=("sandbox=cp-control-plane-sandbox.$NS.svc:8090:deny" "sandbox-dbt=cp-control-plane-sandbox-dbt.$NS.svc:8090:deny")
    kubectl get svc -n "$NS" cp-mail >/dev/null 2>&1 && probe_specs+=("mail=cp-mail.$NS.svc:587:deny")
    kubectl get svc -n cp-cache strata-cache >/dev/null 2>&1 && probe_specs+=("cache=strata-cache.cp-cache.svc:6379:deny")
    np_judge "an unknown pod in $NS (tenant isolation)" "$(np_probe_pod "$ours" "${probe_specs[@]}")"
  fi

  # -- the sandbox workers: nothing (analytics), DNS and the engine only (dbt) --------------------------
  if kubectl get deploy -n "$NS" cp-control-plane-sandbox >/dev/null 2>&1; then
    rc=0
    out="$( (sandbox_check "$mode") 2>&1)" || rc=$?
    np_isolation "sandbox workers (deploy.sh sandbox-check)" "$rc" \
      "$(grep -E '^SANDBOX-(CHECK|PROBE)|error:' <<<"$out" | cut -c1-400 | sed '2,$s/^/        /')"
    # And what sandbox-check doesn't try: the platform's other services, by address (no DNS there).
    # shellcheck disable=SC2207  # name=address:port words
    addrs=($(kubectl exec -i -n "$NS" deploy/cp-control-plane-api -c api -- python - resolve \
      "prometheus=prometheus.cp-monitoring.svc:9090" "mail=cp-mail.$NS.svc:587" "cache=strata-cache.cp-cache.svc:6379" \
      "valkey=env:CP_VALKEY_URL" "store=env:CP_DATABASE_URL" "sts=sts.$region.amazonaws.com:443" \
      "kubernetes-api=kubernetes.default.svc:443" "pooler=engine-pooler-tx.$NS.svc:5432" <"$HERE/k8s/netpol_probe.py" 2>/dev/null || true))
    local a deny=()
    for a in "${addrs[@]}"; do deny+=("$a:deny"); done
    np_judge "analytics worker -> nothing" "$(np_exec_probe "$NS" deploy/cp-control-plane-sandbox sandbox \
      "dns=dns:engine-rw.$NS.svc:deny" "imds=169.254.169.254:80:deny" "${deny[@]}")"
    deny=()
    for a in "${addrs[@]}"; do case "$a" in pooler=*) ;; *) deny+=("$a:deny") ;; esac; done
    np_judge "dbt worker -> DNS and the engine only" "$(np_exec_probe "$NS" deploy/cp-control-plane-sandbox-dbt sandbox \
      "dns=dns:engine-rw.$NS.svc:allow" "engine=engine-rw.$NS.svc:5432:allow" "imds=169.254.169.254:80:deny" "${deny[@]}")"
  else
    np_result skip "sandbox workers" "none here (the chart's sandbox.enabled)"
  fi

  # -- the canaries (the writer): the API through its Service, as every five minutes ----------------
  if [ "$role" = writer ]; then
    np_cronjob_run canary "uptime canary -> API Service"
    np_cronjob_run isolation-canary "tenant isolation canary -> API Service"
  fi

  # -- what our policies leave alone -----------------------------------------------------------------
  out="$(kubectl get networkpolicy -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{"\n"}{end}' 2>/dev/null \
    | grep -E '^(kube-system|kyverno|external-secrets|cnpg-system)/' || true)"
  if [ -z "$out" ]; then
    np_result pass "kube-system, kyverno, external-secrets, cnpg-system" "no NetworkPolicy there (CoreDNS, the LB controller, metrics-server, gVisor's installer, Kyverno -> Sigstore/ECR, the operators are untouched)"
  else
    np_result info "kube-system, kyverno, external-secrets, cnpg-system" "NetworkPolicies there aren't deploy.sh's: $(tr '\n' ' ' <<<"$out")"
  fi
  if kubectl top nodes >/dev/null 2>&1; then np_result pass "metrics-server (the HPA's metrics)" "kubectl top nodes answers"
  else np_result skip "metrics-server (the HPA's metrics)" "kubectl top nodes doesn't answer (is metrics-server installed?)"; fi
  np_result info "restore drill (S3)" "its pods have no NetworkPolicy; to prove the path end to end: deploy/aws/deploy.sh restore-drill $mode (about 15 minutes)"

  echo
  if [ "${#NP_FAILED[@]}" -gt 0 ]; then
    printf '\033[1;31m%s\033[0m\n' "netpol-check ($mode): ${#NP_FAILED[@]} failed: ${NP_FAILED[*]}" \
      "  If staging is broken, turn enforcement off again: deploy/aws/README.md, \"Turning on NetworkPolicy enforcement\", rollback." >&2
    exit 1
  fi
  if [ "$NP_ENFORCED" = 1 ]; then
    log "netpol-check ($mode): every check passed with NetworkPolicies enforced"
  else
    log "netpol-check ($mode): baseline passed; ${#NP_OPEN[@]} isolation checks are OPEN until enforcement is on (Terraform enable_network_policy = true)"
  fi
}
# ---- end of NetworkPolicy enforcement ---------------------------------------------------------------

# ---- EFS and the metadata service: the check between the phases (README, "EFS and the metadata service") ----
# Phase 1 (a deploy): every EFS mount has tls and iam, and no pod off the host network needs the
# metadata service (each AWS caller has a role of its own, the load balancer controller its region
# and VPC). Phase 2 (terraform apply): the file system's policy and the nodes' hop limit of 1.
# efs-imds-check says which phase a region is in, and fails on anything that phase 2 would break.
# Staging only: the kind rehearsal has neither EFS nor a metadata service. Prints names, options,
# role names and states, never a credential (the probe pod drops the token it may get).

imds_probe_pod() {  # imds_probe_pod <image>: a throwaway pod off the host network asks the metadata service for a token
  local image=$1 pod phase="" out
  pod="efs-imds-check-probe-$(date +%s)"
  kubectl run "$pod" -n "$NS" --restart=Never --image="$image" --labels=cp-efs-imds-check=probe \
    --override-type=strategic --overrides="$(restricted_pod "$pod")" \
    --command -- python -c "$(cat "$HERE/k8s/netpol_probe.py")" imds >/dev/null 2>&1 || { echo "the probe pod wasn't admitted"; return 0; }
  for _ in $(seq 60); do
    phase="$(kubectl get pod -n "$NS" "$pod" -o jsonpath='{.status.phase}' 2>/dev/null || true)"
    case "$phase" in Succeeded|Failed) break ;; esac
    sleep 2
  done
  out="$(kubectl logs -n "$NS" "$pod" 2>&1 || true)"
  kubectl delete pod -n "$NS" "$pod" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  printf '%s\n' "$out"
}

efs_imds_check() {  # efs_imds_check [primary|recovery]
  local mode=${1:-primary} region cluster efs out rc pods krole lbrole aws_role ours nodes_state imds_state fs_state=none
  case "$mode" in primary|recovery) ;; *) die "usage: deploy/aws/deploy.sh efs-imds-check [primary|recovery] (staging only: kind has no EFS and no metadata service)" ;; esac
  load_config
  use_cluster "$mode"
  region="$(region_of "$mode")"
  cluster="$(cfg "c['regions']['$mode']['cluster']")"
  efs="$(cfg "c['regions']['$mode']['efs_id']")"
  NP_FAILED=()
  log "efs-imds-check: the $mode region ($region)"
  pods="$(kubectl get pods -A -o json)"

  # -- EFS: every mount with tls and iam -------------------------------------------------------------
  rc=0; out="$(kubectl get storageclass cp-efs -o json 2>/dev/null | python3 "$HERE/efs_imds.py" storageclass "$EFS_MOUNT_OPTIONS")" || rc=$?
  if [ "$rc" = 0 ]; then np_result pass "EFS StorageClass" "$out"; else np_result fail "EFS StorageClass" "$out"; fi
  rc=0; out="$(printf '{"pvs":%s,"pods":%s}' "$(kubectl get pv -o json)" "$pods" \
    | python3 "$HERE/efs_imds.py" mounts "$EFS_MOUNT_OPTIONS")" || rc=$?
  out="$(sed '2,$s/^/        /' <<<"$out")"
  if [ "$rc" = 0 ]; then np_result pass "EFS volumes and the pods that mount them ($EFS_MOUNT_OPTIONS)" "$out"
  else np_result fail "EFS volumes and the pods that mount them ($EFS_MOUNT_OPTIONS)" "$out"; fi
  # Who mounts: efs-utils in the driver's node pods (host network), with the driver's role when its
  # node service account has one (IRSA), else the node's. Phase 2's file system policy allows both.
  out="$(python3 "$HERE/efs_imds.py" identities "EFS CSI node pods (they mount)|kube-system|app=efs-csi-node|report" <<<"$pods" || true)"
  np_result info "who mounts EFS" "$out (expected: $(cfg "(c['regions']['$mode'].get('efs_csi_role') or '?').rsplit('/', 1)[-1]") or the node group's role; phase 2 allows both)"
  rc=0
  out="$(aws efs describe-file-system-policy --region "$region" --file-system-id "$efs" --output json 2>&1)" || rc=$?
  if [ "$rc" != 0 ] && grep -q PolicyNotFound <<<"$out"; then out='{}'; rc=0; fi
  if [ "$rc" != 0 ]; then
    np_result skip "EFS file system policy" "couldn't read it ($(head -c 200 <<<"$out"))"
  else
    rc=0; out="$(python3 "$HERE/efs_imds.py" fs-policy <<<"$out")" || rc=$?
    case "$out" in none:*) np_result info "EFS file system policy" "$out" ;;
      *) fs_state=set; if [ "$rc" = 0 ]; then np_result pass "EFS file system policy" "$out"; else np_result fail "EFS file system policy" "$out"; fi ;;
    esac
  fi

  # -- the metadata service: every AWS caller off the host network has a role of its own ------------------
  krole="$(kyverno_role "$mode")"
  lbrole="$(lb_role "$mode")"
  aws_role="$(cfg "(c.get('aws_integration') or {}).get('role_arn') or ''")"
  local specs=(
    "Kyverno admission controller (ECR signatures)|kyverno|app.kubernetes.io/instance=kyverno,app.kubernetes.io/component=admission-controller|irsa=$krole"
    "Kyverno reports controller|kyverno|app.kubernetes.io/instance=kyverno,app.kubernetes.io/component=reports-controller|irsa=$krole"
    "Kyverno background controller|kyverno|app.kubernetes.io/instance=kyverno,app.kubernetes.io/component=background-controller|irsa=$krole"
    "EBS CSI controller (engine volumes)|kube-system|app=ebs-csi-controller|irsa"
    "EFS CSI controller (access points)|kube-system|app=efs-csi-controller|irsa"
    "engine (WAL archive and backups in S3)|$NS|cnpg.io/cluster=engine|irsa=$(cfg "c['regions']['$mode']['engine_role']")")
  [ -z "$lbrole" ] || specs+=("load balancer controller|kube-system|app.kubernetes.io/name=aws-load-balancer-controller|irsa=$lbrole")
  ! eso_on "$mode" || specs+=("External Secrets Operator (Secrets Manager)|external-secrets|app.kubernetes.io/name=external-secrets|irsa=$(eso_role "$mode")")
  [ -z "$aws_role" ] || specs+=("API pods (Strata's AWS integration)|$NS|app.kubernetes.io/component=api|irsa=$aws_role"
                                "controller pods (pipelines to S3)|$NS|app.kubernetes.io/component=controller|irsa=$aws_role")
  [ -n "$krole" ] || np_result fail "Kyverno's role" "none in the deploy config: terraform apply in deploy/aws/terraform/staging (phase 1), then deploy this region"
  rc=0; out="$(python3 "$HERE/efs_imds.py" identities "${specs[@]}" <<<"$pods")" || rc=$?
  out="$(sed '2,$s/^/        /' <<<"$out")"
  if [ "$rc" = 0 ]; then np_result pass "AWS callers off the host network have their own role (IRSA)" "$out"
  else np_result fail "AWS callers off the host network have their own role (IRSA)" "$out"; fi
  if [ -n "$lbrole" ]; then
    rc=0; out="$(kubectl get deploy -n kube-system aws-load-balancer-controller -o json 2>/dev/null \
      | python3 "$HERE/efs_imds.py" lb-controller "$region" "$(cfg "c['regions']['$mode']['vpc_id']")")" || rc=$?
    if [ "$rc" = 0 ]; then np_result pass "load balancer controller: region and VPC" "$out"; else np_result fail "load balancer controller: region and VPC" "$out"; fi
  fi
  rc=0; out="$(python3 "$HERE/netpol_check.py" not-ready "$READY_NAMESPACES" <<<"$pods")" || rc=$?
  if [ "$rc" = 0 ]; then np_result pass "pods ready" "$out"; else np_result fail "pods ready" "$out"; fi

  # -- the metadata service: the nodes' setting, and what a pod off the host network sees ------------------
  nodes_state=0
  out="$(aws ec2 describe-instances --region "$region" --output json \
      --filters "Name=tag:eks:cluster-name,Values=$cluster" "Name=instance-state-name,Values=running" \
      --query 'Reservations[].Instances[].{id:InstanceId,hop:MetadataOptions.HttpPutResponseHopLimit,tokens:MetadataOptions.HttpTokens,endpoint:MetadataOptions.HttpEndpoint}' \
      2>/dev/null | python3 "$HERE/efs_imds.py" nodes)" || nodes_state=$?
  np_result info "nodes' metadata options" "$out"
  ours="$(kubectl get deploy -n "$NS" cp-control-plane-api -o jsonpath='{.spec.template.spec.containers[0].image}' 2>/dev/null || true)"
  imds_state=1
  if [ -z "$ours" ]; then
    out="no API Deployment here, so no image for the probe pod"
  else
    out="$(python3 "$HERE/efs_imds.py" imds <<<"$(imds_probe_pod "$ours")")" && imds_state=0 || imds_state=$?
  fi
  case "$imds_state" in
    0) np_result pass "metadata service from a pod (not on the host network)" "$out" ;;
    2) if [ "$nodes_state" = 0 ]; then np_result fail "metadata service from a pod (not on the host network)" "$out, though every node says hop limit 1"
       else np_result info "metadata service from a pod (not on the host network)" "$out (expected until phase 2's terraform apply)"; fi ;;
    *) np_result fail "metadata service from a pod (not on the host network)" "$out" ;;
  esac

  echo
  if [ "${#NP_FAILED[@]}" -gt 0 ]; then
    printf '\033[1;31m%s\033[0m\n' "efs-imds-check ($mode): ${#NP_FAILED[@]} failed: ${NP_FAILED[*]}" \
      "  Don't apply phase 2 (the file system policy, the hop limit) until this passes in both regions." >&2
    exit 1
  fi
  if [ "$nodes_state" = 0 ] && [ "$imds_state" = 0 ] && [ "$fs_state" = set ]; then
    log "efs-imds-check ($mode): phase 2 is in effect (TLS and IAM required by EFS; pods can't reach the metadata service)"
  elif [ "$nodes_state" = 0 ] || [ "$fs_state" = set ]; then
    log "efs-imds-check ($mode): phase 2 is partly in effect (file system policy: $fs_state; every node at hop limit 1: $([ "$nodes_state" = 0 ] && echo yes || echo no)): finish the apply"
  else
    log "efs-imds-check ($mode): phase 1 is complete here; phase 2 may be applied (deploy/aws/README.md, \"EFS and the metadata service\")"
  fi
}
# ---- end of EFS and the metadata service ----------------------------------------------------------------

# ---- node-swap: every pod onto the hardened node group (phase 2's hop limit 1) ------------------------
# Changing the old group's metadata options in place would make EKS replace its nodes with its surge (up
# to two new nodes per AZ at once), more vCPUs than the account's quota allows. So Terraform adds a
# second group (`hardened`, hop limit 1) beside the old one (`default`), this moves the pods, and
# legacy_node_group = false then removes the old nodes. One node at a time, each drain respecting every
# PodDisruptionBudget, and everything healthy again before the next. Safe to run again: done nodes are
# skipped. To stop and undo: kubectl uncordon <each old node> (their pods were never forced).
node_swap_state() {  # node_swap_state [<draining node>]: the JSON node_swap.py reads
  local primary
  primary="$(kubectl get cluster -n "$NS" engine -o jsonpath='{.status.currentPrimary}' 2>/dev/null || true)"
  printf '{"nodes":%s,"pods":%s,"primary":"%s","draining":"%s"}' \
    "$(kubectl get nodes -o json)" "$(kubectl get pods -A -o json)" "$primary" "${1:-}"
}

node_swap_settle() {  # node_swap_settle <what>: no pod Pending, every pod efs-imds-check judges ready, the engine whole
  local what=$1 i pending ready want unready=""
  for i in $(seq 1 90); do
    pending="$(kubectl get pods -A --field-selector=status.phase=Pending -o name 2>/dev/null | wc -l)"
    ready="$(kubectl get cluster -n "$NS" engine -o jsonpath='{.status.readyInstances}' 2>/dev/null || echo 0)"
    want="$(kubectl get cluster -n "$NS" engine -o jsonpath='{.spec.instances}' 2>/dev/null || echo 0)"
    # Running isn't enough: a pod just moved may still be starting (its readiness probe), and the
    # checks after node-swap judge exactly these namespaces (READY_NAMESPACES).
    unready="$(kubectl get pods -A -o json 2>/dev/null | python3 "$HERE/netpol_check.py" not-ready "$READY_NAMESPACES" 2>&1)" && unready=""
    if [ "$pending" = 0 ] && [ "${ready:-0}" = "${want:-0}" ] && [ -z "$unready" ]; then
      log "settled after $what: no pod pending, every pod ready, engine $ready/$want ready"
      return 0
    fi
    sleep 10
  done
  kubectl get pods -A --field-selector=status.phase=Pending 2>/dev/null || true
  [ -z "$unready" ] || printf '%s\n' "$unready" >&2
  die "not settled 15 minutes after $what (pending pods: $pending; engine ready: $ready/$want; not ready: ${unready:-none}). Nothing further was drained; the old nodes stay cordoned. Look at the pods above; to undo, kubectl uncordon each old node"
}

# ---- phase2: all of phase 2 in one command (README, "EFS and the metadata service") ------------------
# Terraform apply 1 (the file system policy, the hardened node groups), node-swap in both regions, the
# checks, Terraform apply 2 (the old node groups go). Each apply only when phase2_plan.py finds its plan
# exactly as expected; every step stops the whole run on a surprise, with nothing forced. Run again
# after a stop: an apply already made and a node already drained are skipped. Run it from this
# checkout on the operator machine (Terraform's own credentials and terraform.tfvars).
phase2_apply() {  # phase2_apply <add-group|remove-group> <deployer role ARN> [terraform plan args...]
  local step=$1 role=$2 tf="$HERE/terraform/staging" plan rc
  shift 2
  plan="phase2-$step.plan"
  ( cd "$tf" && terraform init -input=false >/dev/null && \
    terraform plan -input=false -no-color -var deployer_role_arn="$role" "$@" -out "$plan" | grep -E '^(Plan:|No changes)' ) \
    || die "phase2: terraform plan failed in $tf (run it by hand to see why); nothing was applied"
  rc=0; ( cd "$tf" && terraform show -json "$plan" ) | python3 "$HERE/phase2_plan.py" "$step" || rc=$?
  case "$rc" in
    0) ( cd "$tf" && terraform apply -input=false "$plan" ) || die "phase2: terraform apply ($step) failed; run deploy.sh phase2 again once the cause is fixed" ;;
    3) log "phase2: $step is already applied" ;;
    *) rm -f "$tf/$plan"; die "phase2: the $step plan is not what phase 2 should change (above); nothing was applied. Send it to whoever reviews staging changes" ;;
  esac
  rm -f "$tf/$plan"
}

phase2_wait_nodes() {  # phase2_wait_nodes <primary|recovery>: the hardened group has 3 ready nodes in every zone
  local slot=$1 i
  use_cluster "$slot"
  for i in $(seq 1 120); do
    if node_swap_state | python3 "$HERE/node_swap.py" plan >/dev/null; then log "the $slot region's hardened nodes are ready"; return 0; fi
    sleep 10
  done
  node_swap_state | python3 "$HERE/node_swap.py" plan | python3 -c 'import json,sys; [print("  - " + p) for p in json.load(sys.stdin)["problems"]]' >&2 || true
  die "phase2: the $slot region's hardened nodes weren't ready after 20 minutes (above; a vCPU quota too small shows as nodes that never join). Nothing was moved; the old nodes run everything"
}

phase2() {
  local role tfvars="$HERE/terraform/staging/terraform.tfvars"
  command -v terraform >/dev/null || die "phase2 runs Terraform: run it on the machine you apply staging's Terraform from"
  load_config
  role="$(aws iam get-role --role-name "cp-$ENV_NAME-deployer" --query Role.Arn --output text)" || die "phase2: can't read the deploy role cp-$ENV_NAME-deployer"
  log "phase 2 of the EFS and metadata-service hardening: about an hour. Don't run the staging workflow meanwhile"
  log "step 1 of 4: Terraform adds the file system policy and the hardened node group in both regions"
  phase2_apply add-group "$role"
  phase2_wait_nodes recovery
  phase2_wait_nodes primary
  log "step 2 of 4: every pod onto the hardened nodes, the standby region first"
  node_swap recovery
  node_swap primary
  log "step 3 of 4: checks in both regions"
  efs_imds_check recovery
  efs_imds_check primary
  netpol_check recovery
  netpol_check primary
  log "step 4 of 4: Terraform removes the old node groups"
  phase2_apply remove-group "$role" -var legacy_node_group=false
  if [ -f "$tfvars" ] && ! grep -Eq '^[[:space:]]*legacy_node_group[[:space:]]*=' "$tfvars"; then
    printf '\n# deploy.sh phase2: the old node groups are gone (deploy/aws/README.md, "EFS and the metadata service")\nlegacy_node_group = false\n' >>"$tfvars"
    log "terraform.tfvars: legacy_node_group = false added, so a later apply doesn't bring the old group back"
  elif [ ! -f "$tfvars" ] || ! grep -Eq '^[[:space:]]*legacy_node_group[[:space:]]*=[[:space:]]*false' "$tfvars"; then
    log "set legacy_node_group = false in $tfvars, or a later apply brings the old node group back"
  fi
  efs_imds_check recovery
  efs_imds_check primary
  log "phase 2 is done in both regions"
}

node_swap() {  # node_swap <primary|recovery>
  local mode=${1:-} plan rc old order node primary on tgt i
  case "$mode" in primary|recovery) ;; *) die "usage: deploy/aws/deploy.sh node-swap <primary|recovery> (staging only)" ;; esac
  load_config
  use_cluster "$mode"
  log "node-swap: the $mode region ($(region_of "$mode")): every pod from the old node group ('default') to 'hardened' (metadata hop limit 1)"
  rc=0; plan="$(node_swap_state | python3 "$HERE/node_swap.py" plan)" || rc=$?
  if [ "$rc" != 0 ]; then
    python3 -c 'import json,sys; [print("  - " + p) for p in json.load(sys.stdin)["problems"]]' <<<"$plan" >&2 || true
    die "node-swap ($mode): nothing was changed"
  fi
  mapfile -t old < <(python3 -c 'import json,sys; print("\n".join(json.load(sys.stdin)["old"]))' <<<"$plan" | sed '/^$/d')
  mapfile -t order < <(python3 -c 'import json,sys; print("\n".join(json.load(sys.stdin)["order"]))' <<<"$plan" | sed '/^$/d')
  if [ "${#old[@]}" = 0 ]; then
    log "node-swap ($mode): no node of the old group is left; next: terraform apply with legacy_node_group = false"
    return 0
  fi
  log "new nodes: $(python3 -c 'import json,sys; print(", ".join(json.load(sys.stdin)["new"]))' <<<"$plan"); old nodes, in drain order: ${order[*]}"
  # Sandbox workers run only on nodes with gVisor: install it on the new nodes before any pod moves
  # (the same one-node-at-a-time step as a deploy; nodes that have it already pass at once).
  if kubectl get runtimeclass gvisor >/dev/null 2>&1; then gvisor "$mode"; fi
  for node in "${old[@]}"; do kubectl cordon "$node" >/dev/null; done
  log "old nodes cordoned: no new pod goes on them"
  for node in "${order[@]}"; do
    # The engine's primary isn't evicted (its PodDisruptionBudget): switch it to a ready instance on a
    # new node first, a planned switchover (no committed write lost), then drain.
    primary="$(kubectl get cluster -n "$NS" engine -o jsonpath='{.status.currentPrimary}' 2>/dev/null || true)"
    on="$( [ -n "$primary" ] && kubectl get pod -n "$NS" "$primary" -o jsonpath='{.spec.nodeName}' 2>/dev/null || true)"
    if [ -n "$primary" ] && [ "$on" = "$node" ]; then
      tgt="$(node_swap_state "$node" | python3 "$HERE/node_swap.py" target)" \
        || die "node-swap ($mode): no ready engine instance on a hardened node to switch the primary ($primary) to; $node was not drained. The old nodes stay cordoned (kubectl uncordon <node> to undo)"
      log "engine: switchover $primary -> $tgt (on a hardened node), before draining $node"
      kubectl patch cluster -n "$NS" engine --subresource=status --type merge -p "{\"status\":{\"targetPrimary\":\"$tgt\"}}" >/dev/null
      for i in $(seq 1 60); do
        [ "$(kubectl get cluster -n "$NS" engine -o jsonpath='{.status.currentPrimary}' 2>/dev/null)" = "$tgt" ] && break
        sleep 10
      done
      [ "$(kubectl get cluster -n "$NS" engine -o jsonpath='{.status.currentPrimary}' 2>/dev/null)" = "$tgt" ] \
        || die "node-swap ($mode): the engine's primary is not $tgt after 10 minutes; $node was not drained (kubectl get cluster -n $NS engine)"
      node_swap_settle "the switchover to $tgt"
    fi
    log "draining $node"
    kubectl drain "$node" --ignore-daemonsets --delete-emptydir-data --timeout=20m \
      || die "node-swap ($mode): $node did not drain in 20 minutes (a PodDisruptionBudget, or a pod without a controller: the output above names it). Nothing was forced; run node-swap again once it is resolved, or kubectl uncordon the old nodes to undo"
    node_swap_settle "draining $node"
  done
  log "node-swap ($mode): every old node is drained and every pod runs on the hardened nodes"
  log "next: in both regions, then terraform apply -var legacy_node_group=false removes the old nodes (deploy/aws/README.md, \"EFS and the metadata service\")"
}

deploy() {
  local mode=$1 image=$2
  if [ "$mode" != rehearsal ]; then
    load_config
    if [ -n "${AS_WRITER:-}" ]; then
      # An emergency failover (docs/runbooks/region-failover.md): the primary region may be gone.
      [ "$mode" = recovery ] || die "--as-writer is for the recovery region"
      load_topology lenient
      [ "$WRITER" = recovery ] || { WRITER=recovery; STANDBY=primary; TOPO_EPOCH=$((TOPO_EPOCH + 1)); }
    else
      load_topology strict
      if [ -z "${SWITCHING:-}" ]; then
        local slot
        for slot in primary recovery; do
          ! switch_locked "$slot" || die "a switchover is in progress (or stopped part-way): see docs/runbooks/region-failover.md, \"If a step fails\""
        done
      fi
    fi
    use_cluster "$mode"
    [ -n "$image" ] || die "--image <repo:tag> is required"
    image="$(resolve_image "$mode" "$image")"
    log "$mode region ($(region_of "$mode")): the $([ "$mode" = "$WRITER" ] && echo writer || echo standby)"
  else
    image="$REHEARSAL_REF"
    WRITER=rehearsal
  fi
  kubectl create namespace "$NS" --dry-run=client -o yaml | kubectl apply -f -
  [ "$mode" != rehearsal ] && set_topology "$mode"
  [ "$mode" = rehearsal ] || writer_operator_check "$mode"
  # Admission policies first: everything after is admitted (or reported) by them. Then the
  # operator and its CRDs, before any Cluster or Pooler spec is applied.
  policies "$mode"
  operator
  # Poolers an earlier deploy made name the PgBouncer image the policies pinned then; strata-poolers-pod-template
  # now names this one's, so (in Enforce) the controller's pg_hba patches are refused until the
  # Poolers are re-applied. Re-applied here, at once, rather than after the engine's rolling update
  # (pg_endpoint below applies them again, unchanged).
  if kubectl get pooler -n "$NS" engine-pooler-tx >/dev/null 2>&1; then pg_endpoint "$mode"; fi
  if [ "$mode" = rehearsal ]; then
    store_standin
    valkey_standin
    rehearsal_shared_volume
  else
    storage_classes "$mode"
    if eso_on "$mode"; then external_secrets_operator "$mode"; fi
  fi
  engine "$mode"
  [ "$mode" = rehearsal ] && wait_cluster store
  wait_cluster engine
  if [ "$mode" != rehearsal ] && [ "$mode" = "$WRITER" ]; then
    engine_own_superuser
  fi
  pg_endpoint "$mode"
  strata_cache "$mode" "$image" "$([ "$mode" = rehearsal ] && rehearsal_pull "$image" || echo IfNotPresent)"
  control_plane_secret "$mode"
  if [ "$mode" != rehearsal ] && [ "$mode" = "$WRITER" ]; then
    ensure_directory_db "$image"
    [ -n "${AS_WRITER:-}" ] || seed_standby "$image" --if-empty
  fi
  [ "$mode" = rehearsal ] || lb_controller "$mode"
  mail_component "$mode"
  control_plane "$mode" "$image"
  monitoring "$mode"
  if [ "$mode" != rehearsal ] && [ "$mode" = "$WRITER" ]; then
    # The standby's engine follows this archive (and a new one bootstraps from it): it needs one
    # finished backup.
    log "waiting for the engine's first base backup"
    for _ in $(seq 180); do
      kubectl get backup -n "$NS" -o jsonpath='{.items[*].status.phase}' 2>/dev/null | grep -q completed && break
      sleep 10
    done
    kubectl get backup -n "$NS" -o jsonpath='{.items[*].status.phase}' | grep -q completed \
      || die "the engine's first backup didn't complete; see kubectl describe backup -n $NS"
  fi
  if [ "$mode" = "$WRITER" ]; then
    local pull=IfNotPresent
    [ "$mode" = rehearsal ] && pull="$(rehearsal_pull "$image")"
    fixtures "$image" "$pull" "$mode"
  else
    kubectl delete cronjob -n "$NS" canary isolation-canary --ignore-not-found >/dev/null  # they probe the writer
  fi
  [ "$mode" = rehearsal ] || restore_drill_cronjob "$mode" "$image"
  log "deployed ($mode)"
}

verify() {
  # In CI the tour's output goes to the workflow log, so it shows no credentials there. Elsewhere it
  # shows the test tenants' console tokens, but never the platform operator token (operator-token).
  local hide=operator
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
  [ "$mode" != rehearsal ] && use_writer
  image="$(kubectl get deploy -n "$NS" cp-control-plane-api -o jsonpath='{.spec.template.spec.containers[0].image}')"
  [ "$mode" = rehearsal ] && pull="$(rehearsal_pull "$image")"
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
  [ "$mode" != rehearsal ] && use_writer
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
# Strata's AI assistant (control_plane/strata/assistant.py) calls the Anthropic API with this key.
# It's read from the terminal (input hidden) or stdin, never from the command line, and kept in
# its own secret in each region (deploys carry it into cp-secrets). The API pods restart to load it.
assistant_key() {  # assistant_key [both|primary|recovery|remove]
  local which=${1:-both} key="" mode
  [ -z "${GITHUB_ACTIONS:-}" ] || die "not in GitHub Actions: its log would keep the key"
  load_config
  if [ "$which" != remove ]; then
    if [ -t 0 ]; then
      printf 'Anthropic API key (input hidden): ' >&2; IFS= read -rs key; echo >&2
    else
      IFS= read -r key
    fi
    key="$(printf '%s' "$key" | tr -d '[:space:]')"  # a pasted key can carry spaces or a carriage return
    case "$key" in sk-ant-*) ;; *) die "that doesn't look like an Anthropic API key (sk-ant-...)" ;; esac
  fi
  case "$which" in both|remove) set -- primary recovery ;; primary|recovery) set -- "$which" ;;
    *) die "usage: deploy/aws/deploy.sh assistant-key [both|primary|recovery|remove]" ;; esac
  local target
  for mode in "$@"; do
    use_cluster "$mode"
    # With the External Secrets Operator, cp-secrets is the operator's: the key joins the half made
    # in the cluster, cp-secrets-cluster (the next deploy writes it there too).
    target=cp-secrets
    if eso_on "$mode"; then target=cp-secrets-cluster; fi
    if [ "$which" = remove ]; then
      kubectl delete secret -n "$NS" cp-assistant --ignore-not-found >/dev/null
      kubectl patch secret -n "$NS" "$target" --type json \
        -p '[{"op":"remove","path":"/data/ANTHROPIC_API_KEY"}]' >/dev/null 2>&1 || true
    else
      kubectl create secret generic cp-assistant -n "$NS" --from-file=ANTHROPIC_API_KEY=<(printf '%s' "$key") \
        --dry-run=client -o yaml | kubectl apply -f - >/dev/null
      kubectl patch secret -n "$NS" "$target" --type merge --patch-file <(python3 -c '
import base64, json, sys
print(json.dumps({"data": {"ANTHROPIC_API_KEY": base64.b64encode(sys.stdin.read().strip().encode()).decode()}}))' \
        < <(printf '%s' "$key")) >/dev/null
    fi
    kubectl rollout restart -n "$NS" deploy/cp-control-plane-api >/dev/null
    kubectl rollout status -n "$NS" deploy/cp-control-plane-api --timeout=5m >/dev/null
    if [ "$which" = remove ]; then log "$mode: assistant key removed"; else log "$mode: assistant key set"; fi
  done
}

operator_token() {
  local mode=${1:-primary}
  [ -z "${GITHUB_ACTIONS:-}" ] || die "not in GitHub Actions: its log would keep the platform operator token"
  [ "$mode" != rehearsal ] && use_writer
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
  local t ip="" lb
  lb="$(public_url 2>/dev/null || true)"
  if [ -n "$lb" ]; then echo "$lb"; return; fi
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
      use_writer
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
ExecStart=$kubectl_bin --context cp-$ENV_NAME-$WRITER port-forward --address 0.0.0.0 -n $NS svc/cp-control-plane 8080:8080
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
      log "console running: $(console_url)/console, from the $WRITER region (kept running, also after a reboot;
    after a switchover, run  deploy.sh console-service install  again)"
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
  [ "$mode" != rehearsal ] && use_writer
  image="$(kubectl get deploy -n "$NS" cp-control-plane-api -o jsonpath='{.spec.template.spec.containers[0].image}')"
  [ "$mode" = rehearsal ] && pull="$(rehearsal_pull "$image")"
  log "verification tour against $(kubectl config current-context)"
  kubectl create configmap tour -n "$NS" --from-file=tour.py="$ROOT/demo/tour.py" --dry-run=client -o yaml | kubectl apply -f -
  kubectl delete job -n "$NS" tour --ignore-not-found
  sed "s#__IMAGE__#$image#; s#__PULL__#$pull#; s#__HIDE_SECRETS__#$hide#; s#__PUBLIC_URL__#$(console_url)#" "$HERE/k8s/tour-job.yaml" \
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
  [ "$mode" != rehearsal ] && use_writer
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
rd = rec.get("restore_drill") or {}
print("\n## Restore drill (the engine's backups restored)\n")
if rd.get("last_pass"):
    print(f"- last passed {rd['last_pass'][:10]}, RTO {rd['rto_s']:.0f} s{'' if rd['current'] else ' (over 8 days ago)'}")
else:
    print("- no restore drill has passed yet (deploy/aws/deploy.sh restore-drill)")
if rd.get("last_run") and not rd.get("last_run_passed"):
    print(f"- the newest run, {rd['last_run'][:10]}, FAILED: docs/runbooks/restore-drills.md")
PY
}

# Retry a failed operation under the same ID, from the step that failed (POST /operations/{id}:retry),
# as the platform operator, from inside an API pod of the region that writes: the operator token
# isn't printed or passed on a command line. For example, an offboarding that failed while the
# engine was unreachable, once it is back.
retry_operation() {  # retry_operation <operation id> [primary|rehearsal]
  local op=${1:-} mode=${2:-primary}
  case "$op" in op_*) ;; *) die "usage: deploy/aws/deploy.sh retry-operation <op_…> (an operation ID)" ;; esac
  [ "$mode" != rehearsal ] && use_writer
  log "retrying $op from the step that failed"
  kubectl exec -i -n "$NS" deploy/cp-control-plane-api -c api -- env OP="$op" python - <<'PY'
import json, os, sys, time, urllib.error, urllib.request

H = {"Authorization": "Bearer " + os.environ["CP_ADMIN_TOKEN"], "Content-Type": "application/json"}
base = "http://127.0.0.1:8080/v1/operations/" + os.environ["OP"]
try:
    req = urllib.request.Request(base + ":retry", method="POST", headers=H, data=b"{}")
    op = json.load(urllib.request.urlopen(req, timeout=30))
except urllib.error.HTTPError as e:
    print("  " + json.load(e).get("error", {}).get("message", e.reason))
    sys.exit(1)
print(f"  {op['id']} {op['type']}: {op['state']}, resuming at {op.get('pending_step')}")
for _ in range(120):
    time.sleep(5)
    op = json.load(urllib.request.urlopen(urllib.request.Request(base, headers=H), timeout=30))
    if op["state"] in ("succeeded", "failed", "cancelled"):
        break
print(f"  {op['state']}" + (f": {op['failure']['reason']}" if op.get("failure") else ""))
sys.exit(0 if op["state"] == "succeeded" else 1)
PY
}

# Delete every project (staging's test data), from inside an API pod of the region that writes:
# python -m control_plane wipe-projects (control_plane/wipe.py) submits the normal project.delete
# for each, waits for the controller to run them, deletes their backups and checks the engine.
# First a dry run shows everything that would go; then you type "wipe <env>". It refuses in
# production (here and in the pod) and in GitHub Actions: a person runs it, at a terminal.
wipe_exec() {  # wipe_exec <environment name> <wipe-projects flags...>
  local env=$1; shift
  # The pod's own CP_ENVIRONMENT wins; a pod deployed before it was set gets this deployment's name
  # (the clusters reached here are this environment's: their config is /cp-$ENV_NAME/deploy-config).
  # No -i: nothing on this terminal's stdin goes to the pod.
  kubectl exec -n "$NS" deploy/cp-control-plane-api -c api -- \
    sh -c 'CP_ENVIRONMENT="${CP_ENVIRONMENT:-$1}"; export CP_ENVIRONMENT; shift; exec python -m control_plane wipe-projects "$@"' \
    sh "$env" "$@"
}

wipe_projects() {  # wipe_projects [primary|rehearsal]
  local mode=${1:-primary} env=$ENV_NAME answer retention days until
  [ -z "${GITHUB_ACTIONS:-}" ] || die "wipe-projects doesn't run in GitHub Actions: a person runs it, at a terminal"
  [ "$mode" = rehearsal ] && env=rehearsal
  case "$(printf %s "$env" | tr '[:upper:]' '[:lower:]')" in
    *prod*|live) die "refusing: this is $env; wipe-projects never runs in production" ;;
  esac
  [ -z "$PURGE_ENGINE" ] || [ "$mode" != rehearsal ] \
    || die "--purge-engine-backups: a rehearsal has no engine archive in S3; nothing was changed"
  [ "$mode" != rehearsal ] && use_writer
  log "every project in $env ($(kubectl config current-context)): a dry run, nothing is changed yet"
  wipe_exec "$env" --dry-run $WIPE_FLAGS || die "the dry run failed; nothing was changed"
  if [ "${WIPE_YES:-}" != 1 ]; then
    printf '\nThis permanently deletes EVERY project listed above, in every organization: their databases,\n'
    printf 'branches, endpoints, files and backups. Accounts and organizations stay. It cannot be undone.\n'
    printf 'Type "wipe %s" to go ahead (anything else stops): ' "$env"
    read -r answer || answer=""
    [ "$answer" = "wipe $env" ] || die "not confirmed; nothing was changed"
  fi
  log "deleting (this waits for each deletion; it can take a while with many projects)"
  local rc=0
  wipe_exec "$env" --yes $WIPE_FLAGS || rc=$?
  if [ -n "$PURGE_ENGINE" ]; then
    [ "$rc" = 0 ] || die "wipe-projects did not finish (above: what failed), so the engine archives were not touched; running it again is safe"
    purge_engine_backups "$env"
    return
  fi
  if [ "$mode" != rehearsal ]; then
    retention="$(kubectl get cluster -n "$NS" engine -o jsonpath='{.spec.backup.retentionPolicy}' 2>/dev/null || true)"
    retention=${retention:-14d}
    days=${retention%d}
    case "$days" in *[!0-9]*|"") until="" ;; *) until=" (by $(date -u -d "+$days days" +%F 2>/dev/null || echo "$days days from now"))" ;; esac
    log "note: the engine's own archives (CloudNativePG base backups and WAL in each region's engine-backups S3 bucket) still hold the old data until they age out under the cluster's retention policy, $retention$until, then 30 more days as old S3 versions; to remove them now: deploy/aws/deploy.sh wipe-projects --purge-engine-backups (deploy/aws/README.md, \"Wipe every project\")"
  fi
  [ "$rc" = 0 ] || die "wipe-projects did not finish (above: what failed); running it again is safe"
  log "every project is deleted"
}

# --purge-engine-backups: after the wipe, also remove the deleted data from the engine's own
# archives (CloudNativePG base backups and WAL in each region's engine bucket). Only after every
# project is gone and the engine check is clean (wipe-projects exited 0), and after a second typed
# confirmation that --yes does not skip. In each region, the writer's first, engine_purge.py takes
# a fresh base backup and waits for it before deleting anything older; see that file. The
# version cleanup uses this machine's AWS credentials (s3:ListBucketVersions,
# s3:DeleteObjectVersion), not the engine pod's role, which stays as it is.
purge_engine_backups() {  # purge_engine_backups <env>
  local env=$1 answer slot rc=0
  [ -z "${GITHUB_ACTIONS:-}" ] || die "--purge-engine-backups doesn't run in GitHub Actions"
  case "$(printf %s "$env" | tr '[:upper:]' '[:lower:]')" in
    *prod*|live) die "refusing: this is $env; the engine archives are never purged in production" ;;
  esac
  printf '\nEvery project is deleted. --purge-engine-backups now also deletes the engine archives in both\n'
  printf 'regions: every base backup and WAL file older than a fresh base backup taken first, and their\n'
  printf 'old S3 versions. The engine can then be restored only to points after now.\n'
  printf 'Type "purge backups %s" to go ahead (anything else stops): ' "$env"
  read -r answer || answer=""
  [ "$answer" = "purge backups $env" ] || die "not confirmed; the engine archives were not touched (the projects are deleted)"
  for slot in "$WRITER" "$STANDBY"; do
    log "engine archive, $slot region ($(region_of "$slot"))"
    use_cluster "$slot"
    python3 "$HERE/engine_purge.py" --context "cp-$ENV_NAME-$slot" --namespace "$NS" \
      --bucket "$(cfg "c['regions']['$slot']['engine_bucket']")" --region "$(region_of "$slot")" || rc=1
  done
  [ "$rc" = 0 ] || die "the engine archive purge did not finish in every region (above: why); running it again is safe"
  log "every project is deleted, and the engine archives hold nothing older than the new base backups"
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
  log "failed backups in the last 24 hours (CPBackupsFailing counts those of branches that still exist)"
  store_sql "$mode" "select o.failure_class, coalesce(r.state, 'gone') as branch, (r.deleted_at is not null) as deleted, count(*), left(max(o.failure_reason), 160) as example from backups b left join operations o on o.id = b.operation_id left join resources r on r.id = b.resource_id where b.state = 'failed' and b.created_at > now() - interval '1 day' group by 1, 2, 3 order by 4 desc" || true
  log "recent warning events"
  kubectl get events -n "$NS" --field-selector type=Warning --sort-by=.lastTimestamp 2>/dev/null | tail -n 20 || true
}

# A planned switchover (docs/runbooks/region-failover.md, "Planned round trip"): the other region
# becomes the writer and nothing confirmed is lost. Both regions must already run --image.
#   1. the old writer stops: canary off, controller stopped, the last Tier 1 and 2 changes shipped,
#      API stopped (management is unavailable from here to step 7, about 5 minutes in staging);
#   2. its engine is demoted, and hands over a token that names the last WAL it wrote;
#   3. the other engine is promoted once it has replayed up to that WAL;
#   4. the other control plane is promoted: it takes the writer lease, so the old one is fenced;
#   5. both clusters record the new writer (cp-topology);
#   6. the old writer's store, now a stale copy, is rebuilt from the new writer's;
#   7. the new writer is deployed as the writer (replication to the old region's store, the
#      canary, the test fixtures, the engine's daily backup);
#   8. the old writer is deployed as the standby; then the tour and both regions' monitoring checks.
switchover() {  # switchover <primary|recovery>: the region that will write
  local to=$1 from tag
  case "$to" in primary|recovery) ;; *) die "usage: deploy/aws/deploy.sh switchover <primary|recovery> --image <tag>" ;; esac
  [ -n "$image" ] || die "--image <tag> is required: the image both regions run now"
  tag="${image##*:}"
  load_config
  load_topology strict
  from=$WRITER
  [ "$from" != "$to" ] || die "the $to region ($(region_of "$to")) already writes"
  local fk=(kubectl --context "cp-$ENV_NAME-$from" -n "$NS") tk=(kubectl --context "cp-$ENV_NAME-$to" -n "$NS")

  log "pre-checks: $from ($(region_of "$from")) writes now; $to ($(region_of "$to")) will"
  local slot img prim want
  local -a k
  for slot in "$from" "$to"; do
    if [ "$slot" = "$from" ]; then k=("${fk[@]}"); want=writer; else k=("${tk[@]}"); want=standby; fi
    img="$("${k[@]}" get deploy cp-control-plane-api -o jsonpath='{.spec.template.spec.containers[0].image}')"
    [ "${img##*:}" = "$tag" ] || die "the $slot region runs ${img##*:}, not $tag: deploy both regions with it first (deploy.sh $slot --image $tag)"
    prim="$("${k[@]}" get cluster engine -o jsonpath='{.spec.replica.primary}')"
    [ "$prim" = "$from-engine" ] || die "the $slot region's engine isn't in the two-region topology yet (replica.primary is '${prim:-unset}'): deploy it with this deploy.sh first"
    "${k[@]}" wait --for=condition=Ready cluster/engine --timeout=2m >/dev/null || die "the $slot region's engine isn't ready"
    "${k[@]}" exec -i deploy/cp-control-plane-api -c api -- env WANT="$want" python - <<'PY' \
      || die "the $slot region's control plane isn't a healthy $want"
import json, os, sys, urllib.request
h = json.load(urllib.request.urlopen("http://127.0.0.1:8080/healthz", timeout=10))
print(f"  {h['region']} tenants, served here as the {h['role']}")
sys.exit(0 if h["role"] == os.environ["WANT"] else 1)
PY
  done
  if [ -t 0 ] && [ -z "${CP_YES:-}" ]; then
    printf '\n  Management is unavailable for about 5 minutes (then about 10 minutes of checks). Type %s to switch over: ' "$(region_of "$to")"
    local ans; read -r ans
    [ "$ans" = "$(region_of "$to")" ] || die "not confirmed; nothing changed"
  fi
  local t0=$SECONDS
  for slot in "$from" "$to"; do
    ! switch_locked "$slot" || die "a switchover is already in progress (or stopped part-way): see the runbook"
  done
  switch_lock on "$to"
  SWITCHING=1

  log "1/8 $from stops writing: canaries off, controller stopped, last changes shipped, API stopped"
  "${fk[@]}" delete cronjob canary isolation-canary --ignore-not-found >/dev/null
  "${fk[@]}" scale deploy/cp-control-plane-controller --replicas=0 >/dev/null
  "${fk[@]}" wait --for=delete pod -l app.kubernetes.io/component=controller --timeout=3m >/dev/null 2>&1 || true
  "${fk[@]}" exec deploy/cp-control-plane-api -c api -- python -m control_plane ship
  "${fk[@]}" scale deploy/cp-control-plane-api --replicas=0 >/dev/null
  "${fk[@]}" wait --for=delete pod -l app.kubernetes.io/component=api --timeout=3m >/dev/null 2>&1 || true

  log "2/8 engine: demote $from's"
  # A promotion token left from this engine's own promotion (the previous switchover) must go: the
  # operator only allows one on a primary.
  "${fk[@]}" patch cluster engine --type merge \
    -p "{\"spec\":{\"replica\":{\"primary\":\"$to-engine\",\"promotionToken\":null}}}" >/dev/null
  local token=""
  for _ in $(seq 120); do
    token="$("${fk[@]}" get cluster engine -o jsonpath='{.status.demotionToken}' 2>/dev/null || true)"
    [ -n "$token" ] && break
    sleep 5
  done
  [ -n "$token" ] || die "$from's engine reported no demotion token in 10 minutes (kubectl describe cluster engine): see the runbook, \"If a step fails\""

  log "3/8 engine: promote $to's once it has replayed everything $from's wrote"
  "${tk[@]}" patch cluster engine --type merge \
    -p "{\"spec\":{\"replica\":{\"primary\":\"$to-engine\",\"promotionToken\":\"$token\"}}}" >/dev/null
  local promoted="" pod
  for _ in $(seq 240); do
    pod="$("${tk[@]}" get cluster engine -o jsonpath='{.status.currentPrimary}' 2>/dev/null || true)"
    if [ -n "$pod" ]; then
      promoted="$("${tk[@]}" exec "$pod" -c postgres -- psql -tAc 'select not pg_is_in_recovery()' 2>/dev/null || true)"
      [ "$promoted" = t ] && break
    fi
    sleep 5
  done
  [ "$promoted" = t ] || die "$to's engine wasn't promoted in 20 minutes (kubectl describe cluster engine): see the runbook, \"If a step fails\""
  engine_own_superuser "${tk[@]}"

  log "4/8 control plane: promote $to's (it takes the writer lease; $from's is fenced)"
  "${tk[@]}" exec -i deploy/cp-control-plane-api -c api -- env SERVED_BY="$(region_of "$to")" python - <<'PY' \
    || die "promoting $to's control plane failed after the engines switched: see the runbook, \"If a step fails\""
import json, os, urllib.request
req = urllib.request.Request("http://127.0.0.1:8080/v1/platform/failover:promote", method="POST",
                             data=json.dumps({"served_by": os.environ["SERVED_BY"]}).encode(),
                             headers={"Authorization": "Bearer " + os.environ["CP_ADMIN_TOKEN"],
                                      "Content-Type": "application/json"})
r = json.load(urllib.request.urlopen(req, timeout=120))
print(f"  {r['home_region']} is written by {r['writer_region']} at epoch {r['epoch']} "
      f"(was {r['previous_writer']}); {len(r['in_flight_operations'])} operations resume there")
PY

  log "5/8 both clusters record that $to writes"
  WRITER=$to; STANDBY=$from; TOPO_EPOCH=$((TOPO_EPOCH + 1))
  set_topology "$to"
  set_topology "$from"

  log "6/8 $from's store: rebuilt from $to's (both control planes quiet meanwhile)"
  "${tk[@]}" scale deploy/cp-control-plane-controller deploy/cp-control-plane-api --replicas=0 >/dev/null
  "${tk[@]}" wait --for=delete pod -l 'app.kubernetes.io/component in (api,controller)' --timeout=3m >/dev/null 2>&1 || true
  use_cluster "$to"
  seed_standby "$(resolve_image "$to" "$tag")" --replace

  log "7/8 $to: deployed as the writer"
  deploy "$to" "$tag"
  log "8/8 $from: deployed as the standby"
  deploy "$from" "$tag"
  switch_lock off
  log "switched over in $(( (SECONDS - t0) / 60 )) min; checking"
  run_tour primary operator ""
  alerts_check "$to"
  alerts_check "$from"
  log "the $to region ($(region_of "$to")) writes. Next: deploy/aws/deploy.sh console-service install (the console follows the writer)"
}

# After an emergency failover, once the old writer's region is back: rebuild its store from the
# writer's (it is stale, and may hold writes the failover gave up). Then deploy both regions.
reseed_standby() {
  [ -n "$image" ] || die "--image <tag> is required"
  load_config
  load_topology strict
  use_cluster "$WRITER"
  seed_standby "$(resolve_image "$WRITER" "$image")" --replace
}

# ---- Strata's shared sample datasets (docs/strata.md, "Sample datasets and getting started") -------

datasets_job() {  # datasets_job <build|sync> <image> <service account> <role arn> <warehouse> <bucket region>
  local kind=$1 status=""
  kubectl create serviceaccount "$3" -n "$NS" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  kubectl annotate serviceaccount "$3" -n "$NS" --overwrite "eks.amazonaws.com/role-arn=$4" >/dev/null
  kubectl delete job -n "$NS" "datasets-$kind" --ignore-not-found >/dev/null
  sed "s#__IMAGE__#$2#; s#__WAREHOUSE__#$5#; s#__REGION__#$6#" "$HERE/k8s/datasets-$kind-job.yaml" | kubectl apply -n "$NS" -f -
  # A full build (TPC-H and TPC-DS at scale 1, a year of taxi trips) takes about half an hour.
  for _ in $(seq 1440); do
    status="$(kubectl get job -n "$NS" "datasets-$kind" -o jsonpath='{.status.conditions[?(@.status=="True")].type}' 2>/dev/null || true)"
    case "$status" in *Complete*|*Failed*) break ;; esac
    sleep 5
  done
  kubectl logs -n "$NS" "job/datasets-$kind" --tail=-1 || true
  case "$status" in
    *Complete*) log "datasets $kind: done" ;;
    *) die "datasets $kind failed (${status:-timed out}); see kubectl describe job -n $NS datasets-$kind" ;;
  esac
}

datasets() {
  load_config
  load_topology lenient
  local warehouse bucket_region read_role write_role slot img
  warehouse="$(cfg "c.get('datasets', {}).get('warehouse', '')")"
  [ -n "$warehouse" ] || die "the deploy config has no datasets bucket: run terraform apply in deploy/aws/terraform/staging"
  bucket_region="$(cfg "c['datasets']['region']")"
  read_role="$(cfg "c['datasets']['read_role']")"
  write_role="$(cfg "c['datasets']['write_role']")"
  # 1. Build once, where the control plane writes. The write role is assumable only by this Job's
  #    service account, which exists only while the Job runs.
  use_cluster "$WRITER"
  if [ -n "$image" ]; then img="$(resolve_image "$WRITER" "$image")"
  else img="$(kubectl get deploy -n "$NS" cp-control-plane-api -o jsonpath='{.spec.template.spec.containers[0].image}')"; fi
  log "datasets: building $warehouse in the $WRITER region ($(region_of "$WRITER")) with $img"
  datasets_job build "$img" datasets-builder "$write_role" "$warehouse" "$bucket_region"
  kubectl delete serviceaccount -n "$NS" datasets-builder --ignore-not-found >/dev/null
  # 2. Mirror the current snapshot onto each region's shared volume, read-only (the API pods read it).
  for slot in "$WRITER" "$STANDBY"; do
    use_cluster "$slot"
    if [ -n "$image" ]; then img="$(resolve_image "$slot" "$image")"
    else img="$(kubectl get deploy -n "$NS" cp-control-plane-api -o jsonpath='{.spec.template.spec.containers[0].image}')"; fi
    log "datasets: mirroring into the $slot region ($(region_of "$slot"))"
    datasets_job sync "$img" datasets-sync "$read_role" "$warehouse" "$bucket_region"
  done
  log "datasets: ready. Analytics sessions in both regions see the new snapshot on their next query."
}

# ---- the capacity test (loadtest/capacity.py; loadtest/README.md, "Capacity test") -------------------
# A separate control plane in its own namespace (cp-capacity) on the writer's cluster, with its own
# database (cp_capacity) on the writer's store, so it measures this hardware without touching
# staging's data. It finds the largest fleet, and the most activity, that meet every budget.
CAP_NS=cp-capacity

store_query() {  # store_query <sql>: run one statement on the control plane's store (from its API pod)
  kubectl exec -n "$NS" deploy/cp-control-plane-api -c api -- \
    sh -c 'exec psql "$(printf %s "$CP_DATABASE_URL" | sed "s/+psycopg//")" -tAc "$1"' psql "$1"
}

store_script() {  # store_script < sql: statements on stdin, for SQL that carries a secret (never in argv)
  kubectl exec -i -n "$NS" deploy/cp-control-plane-api -c api -- \
    sh -c 'exec psql "$(printf %s "$CP_DATABASE_URL" | sed "s/+psycopg//")" -v ON_ERROR_STOP=1 -tAq'
}

capacity_job() {  # capacity_job <name> <command, as a JSON list's items> <deadline s> <cpu>
  local image
  # Staging's image, the one the test's API and controller run: the migration job runs before they
  # exist, so it is read from staging's deployment, not from the test's.
  image="$(kubectl get deploy -n "$NS" cp-control-plane-api -o jsonpath='{.spec.template.spec.containers[0].image}')"
  kubectl delete job -n "$CAP_NS" "$1" --ignore-not-found >/dev/null
  sed "s#__NAME__#$1#g; s#__CMD__#$2#g; s#__DEADLINE__#$3#; s#__CPU__#$4#; s#__IMAGE__#$image#" \
    "$HERE/k8s/capacity-job.yaml" | kubectl apply -n "$CAP_NS" -f - >/dev/null
}

capacity_wait() {  # capacity_wait <job> <timeout s>
  local status="" i
  for i in $(seq $(( $2 / 5 ))); do
    status="$(kubectl get job -n "$CAP_NS" "$1" -o jsonpath='{.status.conditions[?(@.status=="True")].type}' 2>/dev/null || true)"
    case "$status" in *Complete*|*Failed*) break ;; esac
    sleep 5
  done
  case "$status" in
    *Complete*) return 0 ;;
    *) kubectl logs -n "$CAP_NS" "job/$1" --tail=40 || true; die "capacity: job $1 didn't finish (${status:-timed out})" ;;
  esac
}

capacity_start() {
  kubectl get namespace "$CAP_NS" >/dev/null 2>&1 \
    && die "a capacity test is already set up: deploy/aws/deploy.sh capacity status (or capacity stop first)"
  local x opts="" image url master admin
  for x in "$@"; do  # options go into a manifest: plain words, numbers and lists only
    case "$x" in *[!A-Za-z0-9_.,=-]*|"") die "capacity: unexpected characters in option '$x'" ;; esac
    opts+=", \"$x\""
  done
  image="$(kubectl get deploy -n "$NS" cp-control-plane-api -o jsonpath='{.spec.template.spec.containers[0].image}')"
  log "capacity test: its own login and database, cp_capacity, on the control plane's store"
  # Its own login, owning only cp_capacity: never the store's master user, which could read every
  # tenant's records in the control plane's database. A database left by an interrupted run is
  # test data; it is made again, owned by the new login. The password travels on stdin.
  CAP_DB_PASSWORD="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
  export CAP_DB_PASSWORD
  python3 -c '
import os
pw = os.environ["CAP_DB_PASSWORD"]
print("DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = %s) THEN "
      "CREATE ROLE cp_capacity LOGIN; END IF; END $$;" % "'"'"'cp_capacity'"'"'")
print("ALTER ROLE cp_capacity LOGIN PASSWORD %s;" % ("'"'"'" + pw + "'"'"'"))
print("GRANT cp_capacity TO CURRENT_USER;")  # so the store user may make it a database owner
print("DROP DATABASE IF EXISTS cp_capacity WITH (FORCE);")
print("CREATE DATABASE cp_capacity OWNER cp_capacity;")' | store_script >/dev/null
  # The URL (cp_capacity's login, same host) goes from secret to secret: never on a command line.
  url="$(secret_field cp-secrets CP_DATABASE_URL | python3 -c '
import os, sys, urllib.parse as u
p = u.urlsplit(sys.stdin.read().strip())
q = dict(u.parse_qsl(p.query))
q.setdefault("sslmode", "require")
host = p.hostname if ":" not in (p.hostname or "") else f"[{p.hostname}]"
netloc = "cp_capacity:%s@%s%s" % (u.quote(os.environ["CAP_DB_PASSWORD"], safe=""), host, f":{p.port}" if p.port else "")
print(u.urlunsplit(p._replace(netloc=netloc, path="/cp_capacity", query=u.urlencode(q))))')"
  unset CAP_DB_PASSWORD
  master="$(python3 -c 'import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())')"
  admin="$(python3 -c 'import secrets; print("cap-" + secrets.token_urlsafe(24))')"
  kubectl create namespace "$CAP_NS" >/dev/null
  kubectl create secret generic cp-cap -n "$CAP_NS" \
    --from-env-file=<(printf 'CP_DATABASE_URL=%s\nCP_MASTER_KEY=%s\nCP_ADMIN_TOKEN=%s\n' "$url" "$master" "$admin") >/dev/null
  unset url master admin
  kubectl create configmap cp-cap-loadtest -n "$CAP_NS" \
    $(for f in "$ROOT"/loadtest/*.py; do printf -- '--from-file=%s ' "$f"; done) >/dev/null
  log "capacity test: migrating cp_capacity"
  capacity_job cap-migrate '"python", "-m", "control_plane", "migrate"' 1800 250m
  capacity_wait cap-migrate 1800
  # Only now: started before the migration, they failed on missing tables and restarted.
  sed "s#__IMAGE__#$image#g; s#__API_REPLICAS__#${CAP_API_REPLICAS:-2}#; s#__WORKERS__#${CAP_WORKERS:-2}#g" \
    "$HERE/k8s/capacity.yaml" | kubectl apply -n "$CAP_NS" -f - >/dev/null
  kubectl rollout status -n "$CAP_NS" deploy/cp-cap-api deploy/cp-cap-controller --timeout=10m
  capacity_job cp-capacity "\"python\", \"-m\", \"loadtest.capacity\", \"--url\", \"http://cp-cap-api:8080\", \"--store-limit-gb\", \"${CAP_STORE_GB:-50}\"$opts" \
    172800 "${CAP_CPU:-500m}"
  log "capacity test started. It runs for hours; the report grows after each stage:"
  log "  deploy/aws/deploy.sh capacity status   (progress)"
  log "  deploy/aws/deploy.sh capacity report   (writes capacity-report.md here)"
  log "  deploy/aws/deploy.sh capacity stop     (deletes the namespace, the cp_capacity database and its login)"
}

capacity_report() {
  local pod out="capacity-report.md"
  pod="$(kubectl get pods -n "$CAP_NS" -l app=cp-capacity -o name 2>/dev/null | head -1)"
  [ -n "$pod" ] || die "no capacity test here (deploy/aws/deploy.sh capacity start)"
  if kubectl logs -n "$CAP_NS" "$pod" --tail=-1 | sed -n '/^=====CAPACITY REPORT=====$/,/^=====END CAPACITY REPORT=====$/p' \
      | sed '1d;$d' > "$out" && [ -s "$out" ]; then
    log "the final report: $out"
  elif kubectl exec -n "$CAP_NS" "$pod" -- cat /tmp/capacity-report.md > "$out" 2>/dev/null && [ -s "$out" ]; then
    log "the report so far (the test is still running): $out"
  else
    rm -f "$out"; die "no report yet: the first stage hasn't finished (deploy/aws/deploy.sh capacity status)"
  fi
}

capacity_stop() {
  log "capacity test: deleting namespace $CAP_NS, database cp_capacity and its login"
  kubectl delete namespace "$CAP_NS" --ignore-not-found --wait=true >/dev/null
  store_query "drop database if exists cp_capacity with (force)" >/dev/null
  store_query "drop role if exists cp_capacity" >/dev/null
  log "capacity test removed"
}

capacity_cmd() {  # capacity <start|status|report|stop> [loadtest.capacity options]
  local sub=${1:-status}
  shift || true
  use_writer
  case "$sub" in
    start) capacity_start "$@" ;;
    status)
      kubectl get namespace "$CAP_NS" >/dev/null 2>&1 || die "no capacity test here (deploy/aws/deploy.sh capacity start)"
      kubectl get pods -n "$CAP_NS"
      kubectl logs -n "$CAP_NS" job/cp-capacity --tail="${CAP_TAIL:-40}" 2>/dev/null || true ;;
    report) capacity_report ;;
    stop) capacity_stop ;;
    *) die "usage: deploy/aws/deploy.sh capacity <start|status|report|stop> [options]" ;;
  esac
}

# ---- admission policies (Kyverno; deploy/aws/policies/, docs/security-scanning.md) ---------------
# Kyverno admits a pod in cp, cp-*, cnpg-system or external-secrets only if the images we build are
# signed by our workflow (with SLSA provenance), every other image comes from a repository deploy/
# pins and is pinned by digest, and it runs unprivileged with CPU and memory requests; and a PgBouncer
# Pooler only with the pod template pg_endpoint.py writes (policies/strata-policies.yaml says exactly
# what, and how a pod takes an exception). Staging runs them in Audit (reported, never refused)
# unless CP_POLICY_MODE=Enforce; the CI rehearsal in Enforce. README, "Admission policies":
# switching, reports, rolling back.

rehearsal_pull() {  # rehearsal_pull <image>: Never for an image `kind load` put on the nodes, else IfNotPresent
  case "$1" in */*) echo IfNotPresent ;; *) echo Never ;; esac
}

restricted_pod() {  # restricted_pod <container> [uid] [annotations JSON]: kubectl run --overrides (strategic) the policies admit
  local uid=${2:-10001} notes=${3:-} nonroot=true
  [ -n "$notes" ] || notes='{}'
  [ "$uid" = 0 ] && nonroot=false
  printf '{"apiVersion":"v1","metadata":{"annotations":%s},"spec":{"securityContext":{"runAsNonRoot":%s,"runAsUser":%s,"runAsGroup":%s,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"%s","securityContext":{"allowPrivilegeEscalation":false,"readOnlyRootFilesystem":true,"capabilities":{"drop":["ALL"]}},"resources":{"requests":{"cpu":"50m","memory":"128Mi"}},"volumeMounts":[{"name":"tmp","mountPath":"/tmp"}]}],"volumes":[{"name":"tmp","emptyDir":{"sizeLimit":"256Mi"}}]}}' \
    "$notes" "$nonroot" "$uid" "$uid" "$1"
}

policy_mode() {  # policy_mode <slot>: Audit, Enforce or off (CP_POLICY_MODE; else Enforce in a signed rehearsal, Audit elsewhere)
  local m="${CP_POLICY_MODE:-}"
  if [ -z "$m" ]; then
    m=Audit
    if [ "$1" = rehearsal ] && [ -n "${CP_REHEARSAL_COSIGN_PUB:-}" ]; then m=Enforce; fi
  fi
  case "$m" in
    Audit|Enforce|off) echo "$m" ;;
    *) die "CP_POLICY_MODE must be Audit, Enforce or off, not '$m'" ;;
  esac
}

kyverno_role() { cfg "(c['regions']['$1'].get('kyverno_role') or '')" 2>/dev/null || true; }

policies() {  # policies <slot>: Kyverno and the admission policies, in the current cluster
  local slot=$1 mode env=staging chart rendered keep p extra=()
  mode="$(policy_mode "$slot")"
  if [ "$mode" = off ]; then
    log "admission policies: left as they are (CP_POLICY_MODE=off)"
    return 0
  fi
  [ "$slot" = rehearsal ] && env=rehearsal
  log "admission policies: Kyverno (chart $KYVERNO_CHART_VERSION), $mode ($env)"
  helm repo add kyverno https://kyverno.github.io/kyverno >/dev/null 2>&1 || true
  chart="$(fetch_chart kyverno/kyverno "$KYVERNO_CHART_VERSION" "$KYVERNO_CHART_SHA256")" \
    || die "couldn't download the Kyverno chart $KYVERNO_CHART_VERSION (see the warnings above)"
  # ---- Kyverno's own AWS identity (README, "EFS and the metadata service") -------------------------
  # In staging Kyverno reads our images' signatures from ECR. With a role of its own (IRSA,
  # terraform/modules/region/kyverno.tf) it never needs the node's role through the metadata service,
  # which the hop limit of 1 closes to pods. The role is also a pod annotation: EKS adds a role's
  # credentials to a pod only when it starts, so a new or changed role restarts the controllers.
  local kyverno_sets=() krole c
  if [ "$slot" != rehearsal ]; then
    krole="$(kyverno_role "$slot")"
    if [ -n "$krole" ]; then
      for c in admissionController reportsController backgroundController; do
        kyverno_sets+=(--set-string "$c.rbac.serviceAccount.annotations.eks\.amazonaws\.com/role-arn=$krole"
                       --set-string "$c.podAnnotations.cp/aws-role=$krole")
      done
    else
      log "Kyverno: no role of its own yet (terraform apply in deploy/aws/terraform/staging); it reads ECR with the node's role"
    fi
  fi
  # ---- end of Kyverno's own AWS identity ------------------------------------------------------------
  # The kind rehearsal's registry is plain HTTP (kind-registry:5000). The signature policy's
  # credentials.allowInsecureRegistry doesn't reach the policies.kyverno.io verifier: whether a
  # registry may be plain HTTP is Kyverno's own --allowInsecureRegistry, so the rehearsal turns it on.
  # Never in staging: ECR is HTTPS, and nothing there may be read over plain HTTP.
  if [ "$slot" = rehearsal ]; then
    kyverno_sets+=(--set features.registryClient.allowInsecure=true)
  fi
  helm upgrade --install kyverno "$chart" --namespace kyverno --create-namespace \
    -f "$HERE/policies/kyverno-values.yaml" "${kyverno_sets[@]}" --wait --timeout 10m
  if [ "$env" = rehearsal ]; then
    if [ -n "${CP_REHEARSAL_COSIGN_PUB:-}" ]; then
      extra=(--key "$CP_REHEARSAL_COSIGN_PUB")
    else
      extra=(--no-signatures)
      log "the rehearsal's image isn't signed (no CP_REHEARSAL_COSIGN_PUB): the signature policy is left out"
    fi
  fi
  # kubectl reads the YAML (no PyYAML needed); policies.py sets the mode and the environment. The
  # policies are Kyverno's policies.kyverno.io/v1 kinds (ValidatingPolicy, ImageValidatingPolicy),
  # whose CRDs the chart installs; the kyverno.io ClusterPolicies they replaced are removed below.
  rendered="$(kubectl create --dry-run=client -o json -f "$HERE/policies/strata-policies.yaml" \
    | python3 "$HERE/policies.py" render "$mode" "$env" "${extra[@]}")" || die "couldn't render the admission policies"
  printf '%s\n' "$rendered" | kubectl apply -f -
  # A policy deploy.sh no longer renders goes: the signature policy in a rehearsal without a key, and
  # the kyverno.io ClusterPolicies the policies.kyverno.io ones replaced (README, "Admission policies").
  keep="$(printf '%s\n' "$rendered" | python3 -c 'import json,sys; print(" ".join(i["kind"] + "/" + i["metadata"]["name"] for i in json.load(sys.stdin)["items"]))')"
  local kind res
  for kind in ClusterPolicy:clusterpolicies.kyverno.io ValidatingPolicy:validatingpolicies.policies.kyverno.io \
      ImageValidatingPolicy:imagevalidatingpolicies.policies.kyverno.io; do
    res=${kind#*:}; kind=${kind%%:*}
    for p in $(kubectl get "$res" -l app.kubernetes.io/managed-by=deploy.sh -o jsonpath='{.items[*].metadata.name}' 2>/dev/null); do
      case " $keep " in *" $kind/$p "*) ;; *) kubectl delete "$res" "$p" ;; esac
    done
  done
  # Ready: Kyverno has registered the policies' webhooks, and may read what they scan. In Enforce
  # nothing slips in before, so a policy not ready stops the deploy; in Audit, which refuses nothing,
  # it's a warning. Kyverno checks a policy's readiness (its reports controller's permissions among
  # it) only when the policy changes, so each carries the chart version and its values' hash: a new
  # chart or new RBAC in the values has every one re-checked.
  local kyverno_stamp
  kyverno_stamp="$KYVERNO_CHART_VERSION-$(sha256sum "$HERE/policies/kyverno-values.yaml" | cut -c1-12)"
  for res in validatingpolicies.policies.kyverno.io imagevalidatingpolicies.policies.kyverno.io; do
    [ -n "$(kubectl get "$res" -l app.kubernetes.io/managed-by=deploy.sh -o name 2>/dev/null)" ] || continue
    kubectl annotate "$res" -l app.kubernetes.io/managed-by=deploy.sh --overwrite \
      "policies.strata/kyverno=$kyverno_stamp" >/dev/null || log "WARNING: couldn't stamp the $res"
    if ! kubectl wait --for=jsonpath='{.status.conditionStatus.ready}'=true "$res" \
        -l app.kubernetes.io/managed-by=deploy.sh --timeout=3m >/dev/null; then
      [ "$mode" = Enforce ] && die "not every $res is ready (kubectl get $res; kubectl get $res <name> -o jsonpath='{.status}')"
      log "WARNING: not every $res is ready (kubectl get $res): in Audit they refuse nothing, so the deploy goes on"
    fi
  done
}

policies_report() {  # in the current cluster: the failures the PolicyReports hold (POLICY_STRICT: exit 1 if any)
  local json mode
  mode="$(kubectl get validatingpolicies.policies.kyverno.io strata-pod-security-run-as-non-root -o jsonpath='{.metadata.annotations.policies\.strata/mode}' 2>/dev/null || true)"
  log "admission policies in $(kubectl config current-context): ${mode:-not installed (deploy.sh policies install)}"
  json="$(kubectl get policyreports.wgpolicyk8s.io -A -o json 2>/dev/null)" \
    || json="$(kubectl get reports.openreports.io -A -o json 2>/dev/null)" \
    || die "no policy reports here (is Kyverno installed? deploy.sh policies install)"
  printf '%s\n' "$json" | python3 "$HERE/policies.py" report ${POLICY_STRICT:+--strict}
}

policy_try() {  # policy_try <admit|the policy that must refuse it> <what> <image> <overrides>
  local want=$1 what=$2 out got
  out="$(kubectl run policy-selftest -n "$NS" --dry-run=server --restart=Never --image="$3" \
    --override-type=strategic --overrides="$4" --command -- true 2>&1)" && got=admitted || got=refused
  if { [ "$want" = admit ] && [ "$got" = admitted ]; } || { [ "$want" != admit ] && [ "$got" = refused ] && grep -q "$want" <<<"$out"; }; then
    echo "  ok: $what: $got"
    return 0
  fi
  echo "  FAILED: $what: $got, wanted ${want/#admit/admitted}: $(printf '%s' "$out" | tr '\n' ' ' | cut -c1-500)"
  return 1
}

policies_selftest() {  # in the current cluster, in Enforce: the policies admit and refuse what they should (server-side dry runs)
  local mode ours bad=0
  local why='{"policies.strata/exception":"run-as-non-root","policies.strata/exception-reason":"the self-test: an exception with its reason"}'
  mode="$(kubectl get validatingpolicies.policies.kyverno.io strata-pod-security-run-as-non-root -o jsonpath='{.metadata.annotations.policies\.strata/mode}' 2>/dev/null || true)"
  if [ "$mode" != Enforce ]; then
    log "admission self-test: skipped, the policies are in ${mode:-no mode} (it checks Enforce)"
    return 0
  fi
  ours="$(kubectl get deploy -n "$NS" cp-control-plane-api -o jsonpath='{.spec.template.spec.containers[0].image}')"
  log "admission self-test (dry runs; nothing is created)"
  policy_try admit "our signed image, unprivileged" "$ours" "$(restricted_pod policy-selftest)" || bad=1
  policy_try strata-image-references "a third-party image by tag only" "${ENGINE_IMAGE%@*}" "$(restricted_pod policy-selftest)" || bad=1
  policy_try strata-pod-security "our image as root" "$ours" "$(restricted_pod policy-selftest 0)" || bad=1
  policy_try strata-pod-security "as root, an exception without a reason" "$ours" \
    "$(restricted_pod policy-selftest 0 '{"policies.strata/exception":"run-as-non-root"}')" || bad=1
  policy_try admit "as root, an exception with its reason" "$ours" "$(restricted_pod policy-selftest 0 "$why")" || bad=1
  # What no exception allows: an image from anywhere else (even by digest), SYS_ADMIN, no seccomp.
  policy_try strata-image-references "an image from a registry deploy/ doesn't pin, by digest" \
    "registry.invalid/selftest/not-allowed:1@sha256:$(printf '0%.0s' $(seq 64))" "$(restricted_pod policy-selftest)" || bad=1
  policy_try strata-pod-security "SYS_ADMIN, with an exception and its reason" "$ours" \
    "$(restricted_pod policy-selftest 10001 '{"policies.strata/exception":"added-capabilities","policies.strata/exception-reason":"the self-test: no exception adds SYS_ADMIN"}' \
       | sed 's/"drop":\["ALL"\]/"drop":["ALL"],"add":["SYS_ADMIN"]/')" || bad=1
  policy_try strata-pod-security "seccomp Unconfined" "$ours" \
    "$(restricted_pod policy-selftest | sed 's/"RuntimeDefault"/"Unconfined"/')" || bad=1
  if [ -n "${CP_POLICY_UNSIGNED_IMAGE:-}" ]; then
    policy_try strata-verify-images "an unsigned image from our registry" "$CP_POLICY_UNSIGNED_IMAGE" \
      "$(restricted_pod policy-selftest)" || bad=1
  fi
  [ "$bad" = 0 ] || die "admission self-test failed (above)"
  log "admission self-test passed"
}

policies_cmd() {  # policies [install|report|selftest|remove] [primary|recovery|rehearsal]
  local sub=${1:-report} slot=${2:-primary} p res
  case "$sub" in primary|recovery|rehearsal) slot=$sub; sub=${2:-report} ;; esac
  case "$slot" in
    primary|recovery) load_config; use_cluster "$slot" ;;
    rehearsal) ;;
    *) die "policies: no such region '$slot'" ;;
  esac
  case "$sub" in
    install) policies "$slot" ;;
    report) policies_report ;;
    selftest) policies_selftest ;;
    remove)
      # The emergency stop: nothing is checked any more. Kyverno stays; the next deploy puts the
      # policies back unless it runs with CP_POLICY_MODE=off (README, "Admission policies").
      for res in clusterpolicies.kyverno.io validatingpolicies.policies.kyverno.io imagevalidatingpolicies.policies.kyverno.io; do
        for p in $(kubectl get "$res" -l app.kubernetes.io/managed-by=deploy.sh -o jsonpath='{.items[*].metadata.name}' 2>/dev/null); do
          kubectl delete "$res" "$p"
        done
      done
      log "admission policies removed from $(kubectl config current-context)" ;;
    *) die "policies [install|report|selftest|remove] [primary|recovery|rehearsal]" ;;
  esac
}

# The staging workflow signs the image it pushed in each region's ECR: ECR replicates the image to
# the recovery region, and it is signed there too, so Kyverno finds a signature next to it in either.
# It names the digest it pushed: a tag alone says nothing about who pushed what it names, so a
# region whose tag names another image (pushed there first, by someone else) is refused, not signed.
sign_images() {  # sign_images <tag>@<digest>: keyless (GitHub OIDC), with provenance, and the SBOM SIGN_SBOM names
  local ref=$1 tag want slot region repo digest registry
  [[ "$ref" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*@sha256:[0-9a-f]{64}$ ]] \
    || die "sign --image <tag>@sha256:<digest>: the digest the workflow pushed, not a tag alone ('$ref')"
  tag="${ref%@*}"; want="${ref#*@}"
  load_config
  repo="$(cfg "c['image_repo']")"
  for slot in primary recovery; do
    region="$(region_of "$slot")"
    registry="$(aws sts get-caller-identity --query Account --output text).dkr.ecr.$region.amazonaws.com"
    digest=""
    for _ in $(seq 45); do  # replication takes seconds, at most a few minutes
      digest="$(aws ecr describe-images --region "$region" --repository-name "$repo" --image-ids imageTag="$tag" \
        --query 'imageDetails[0].imageDigest' --output text 2>/dev/null || true)"
      case "$digest" in sha256:*) break ;; esac
      sleep 20
    done
    case "$digest" in sha256:*) ;; *) die "$repo:$tag is not in $region's ECR (yet?)" ;; esac
    if [ "$digest" != "$want" ]; then
      die "$repo:$tag in $region's ECR is $digest, not the image the workflow pushed ($want): not signed. Check who pushed it, delete the tag, run again"
    fi
    aws ecr get-login-password --region "$region" | docker login --username AWS --password-stdin "$registry" >/dev/null
    log "signing $registry/$repo:$tag ($digest)"
    bash "$ROOT/deploy/ci/sign_image.sh" "$registry/$repo@$digest" ${SIGN_SBOM:+--sbom "$SIGN_SBOM"}
  done
}
# ---- end of admission policies ---------------------------------------------------------------------

proxy() {
  if [ -n "${1:-}" ]; then
    load_config
    use_cluster "$1"
  else
    use_writer
  fi
  log "API at http://localhost:8080 (console: /console) — Ctrl-C to stop"
  kubectl port-forward -n "$NS" svc/cp-control-plane 8080:8080
}

cmd="${1:-}"; shift || true
image=""; pos=(); inject=""; query=""; WIPE_YES=""; WIPE_FLAGS=""; PURGE_ENGINE=""; STORE_DRILL=""
while [ $# -gt 0 ]; do
  case "$1" in
    --image) image="$2"; shift 2 ;;
    --yes) WIPE_YES=1; shift ;;
    --include-legal-hold) WIPE_FLAGS=--include-legal-hold; shift ;;
    --purge-engine-backups) PURGE_ENGINE=1; shift ;;
    --inject) inject=--inject; shift ;;
    -c) query="$2"; shift 2 ;;
    --as-writer) AS_WRITER=1; shift ;;
    --store) STORE_DRILL=1; shift ;;
    --strict) POLICY_STRICT=1; shift ;;      # policies report: exit 1 on any violation
    --sbom) SIGN_SBOM="$2"; shift 2 ;;       # sign: the image's CycloneDX SBOM, attested too
    *) arg="$1"; pos+=("$1"); shift ;;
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
  proxy) proxy "${arg:-}" ;;
  topology) topology ;;
  reseed-standby) reseed_standby ;;
  switchover-unlock) load_config; topology_of primary >/dev/null; topology_of recovery >/dev/null; switch_lock off; log "switchover lock removed" ;;
  switchover) switchover "${arg:-}" ;;
  failover) switchover recovery ;;
  failback) switchover primary ;;
  report) report "${arg:-primary}" ;;
  alerts-check) alerts_check "${arg:-primary}" "${inject:-}" ;;
  sql) store_sql "${arg:-primary}" "${query:-}" ;;
  retry-operation) retry_operation "${arg:-}" ;;
  wipe-projects) wipe_projects "${arg:-primary}" ;;
  assistant-key) assistant_key "${arg:-both}" ;;
  url) load_config; load_topology lenient; use_cluster "${arg:-$WRITER}"; u="$(public_url "${arg:-$WRITER}")"
       [ -n "$u" ] && echo "$u" || die "no load balancer address yet (deploy, after terraform apply)" ;;
  datasets) datasets ;;
  capacity) capacity_cmd "${pos[@]}" ;;
  mail) mail_cmd "${pos[@]}" ;;
  cloudfront) load_config; load_topology lenient; use_cluster "$WRITER"; cloudfront_origin "$WRITER" ;;
  rotate) rotate "${arg:-both}" ;;
  restore-drill) restore_drill "${arg:-}" ;;
  isolation-canary) isolation_canary_cmd "${pos[@]}" ;;
  policies) policies_cmd "${pos[@]}" ;;
  sign) sign_images "$image" ;;
  pg-read-check) pg_read_check_cmd "${arg:-primary}" ;;
  sandbox-check) sandbox_check "${arg:-primary}" ;;
  netpol-check) netpol_check "${arg:-primary}" ;;
  efs-imds-check) efs_imds_check "${arg:-primary}" ;;
  node-swap) node_swap "${arg:-}" ;;
  phase2) phase2 ;;
  *) sed -n '2,89p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
