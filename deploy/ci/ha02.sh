#!/usr/bin/env bash
# HA-02 on a three-zone kind cluster: install, then under continuous client load (1) roll every
# control-plane pod to a new revision and (2) lose a zone: cordon its node and kill every
# control-plane pod on it at once. The probe's result must show no failures and no lost operations.
set -euo pipefail
CHART=deploy/helm/control-plane
MK=$(python3 -c "import base64,os;print(base64.urlsafe_b64encode(os.urandom(32)).decode())")
SET=(--set-string "secrets.values.CP_MASTER_KEY=$MK")

kubectl apply -f deploy/ci/postgres.yaml -f deploy/ci/valkey.yaml
kubectl rollout status deploy/postgres --timeout=180s
kubectl rollout status deploy/valkey --timeout=180s
helm upgrade --install cp "$CHART" -f "$CHART/values-kind.yaml" "${SET[@]}" --wait --timeout 10m
kubectl get pods -o wide

kubectl create configmap probe --from-file=probe.py=deploy/ci/probe.py --dry-run=client -o yaml | kubectl apply -f -
kubectl delete job probe --ignore-not-found
kubectl apply -f deploy/ci/probe-job.yaml
# The Job controller makes the pod a moment after the Job: wait for it to exist before waiting for it
# to be ready (kubectl wait on a selector that matches nothing yet fails at once).
for _ in $(seq 60); do
  [ -n "$(kubectl get pod -l job-name=probe -o name 2>/dev/null)" ] && break
  sleep 2
done
kubectl wait --for=condition=ready pod -l job-name=probe --timeout=120s
sleep 20

echo "::group::rolling upgrade under load"
helm upgrade cp "$CHART" -f "$CHART/values-kind.yaml" "${SET[@]}" \
  --set-string "podAnnotations.rollout=$(date +%s)" --wait --timeout 10m
kubectl get pods -o wide
echo "::endgroup::"
sleep 10

echo "::group::zone loss under load (zone-a)"
for node in $(kubectl get nodes -l topology.kubernetes.io/zone=zone-a -o jsonpath='{.items[*].metadata.name}'); do
  kubectl cordon "$node"
  kubectl delete pod -l app.kubernetes.io/name=control-plane --field-selector "spec.nodeName=$node" \
    --grace-period=0 --force --wait=false
done
sleep 30
kubectl get pods -o wide
echo "::endgroup::"

kubectl wait --for=condition=complete job/probe --timeout=12m || true
kubectl logs job/probe > probe.log
tail -n 3 probe.log
python3 deploy/ci/check_probe.py probe.log

echo "::group::shared limits (Valkey) across the API replicas"
# Every API pod uses Valkey (none fell back to its own limits), each is connected to it, and the
# limiters' scripts ran there (the probe's management-API buckets, whichever replica served it).
pods=$(kubectl get pods -l app.kubernetes.io/component=api --field-selector=status.phase=Running \
  -o jsonpath='{.items[*].metadata.name}')
for pod in $pods; do
  mode="$(kubectl exec "$pod" -- python -c "import json,urllib.request; print(json.load(urllib.request.urlopen('http://127.0.0.1:8080/healthz'))['shared_limits'])")"
  echo "$pod: $mode"
  [ "$mode" = valkey ]
done
# Each pod reaches Valkey with its own settings (network policy, address, token): a replica that
# hasn't served a limited request yet has no connection open, so the check makes one.
for pod in $pods; do
  kubectl exec "$pod" -- python -c "from control_plane import shared; from control_plane.config import Settings; shared.configure(Settings.from_env()); b = shared.remote(); assert b is not None and b.ping(), 'no Valkey'; print('$pod reaches Valkey')"
done
kubectl exec deploy/valkey -- valkey-cli info commandstats > /tmp/commandstats.txt
grep -E '^cmdstat_(evalsha|eval):' /tmp/commandstats.txt | tee /tmp/scripts.txt || true
grep -qE 'calls=[1-9]' /tmp/scripts.txt || { echo "no limiter scripts ran; Valkey's command stats:"; cat /tmp/commandstats.txt; exit 1; }
echo "::endgroup::"
