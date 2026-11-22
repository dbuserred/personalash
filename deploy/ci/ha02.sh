#!/usr/bin/env bash
# HA-02 on a three-zone kind cluster: install, then under continuous client load (1) roll every
# control-plane pod to a new revision and (2) lose a zone: cordon its node and kill every
# control-plane pod on it at once. The probe's result must show no failures and no lost operations.
set -euo pipefail
CHART=deploy/helm/control-plane
MK=$(python3 -c "import base64,os;print(base64.urlsafe_b64encode(os.urandom(32)).decode())")
SET=(--set-string "secrets.values.CP_MASTER_KEY=$MK")

kubectl apply -f deploy/ci/postgres.yaml
kubectl rollout status deploy/postgres --timeout=180s
helm upgrade --install cp "$CHART" -f "$CHART/values-kind.yaml" "${SET[@]}" --wait --timeout 10m
kubectl get pods -o wide

kubectl create configmap probe --from-file=probe.py=deploy/ci/probe.py --dry-run=client -o yaml | kubectl apply -f -
kubectl delete job probe --ignore-not-found
kubectl apply -f deploy/ci/probe-job.yaml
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
