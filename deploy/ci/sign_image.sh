#!/usr/bin/env bash
# Sign an image we built, and attest its SLSA provenance (and, given one, its SBOM), with cosign
# (docs/security-scanning.md, "Signing and admission"). What the admission policy
# strata-verify-images checks before such an image runs (deploy/aws/policies/strata-policies.yaml).
#
#   deploy/ci/sign_image.sh <registry/repository@sha256:<digest>> [--key <cosign.key>] [--sbom <cyclonedx.json>]
#
# Keyless (the default; staging): cosign exchanges this GitHub Actions job's OIDC token (the job
#   needs `id-token: write`) for a short-lived Fulcio certificate naming the workflow that runs
#   (https://github.com/<owner>/<name>/.github/workflows/<file>@<ref>); the signature and the
#   attestations are logged in Rekor, the public transparency log, and stored next to the image as
#   Sigstore bundles (OCI 1.1 referrers: no tag is written, so ECR's immutable tags are no obstacle).
# --key (the kind rehearsal): a cosign key pair made for that one CI run (COSIGN_PASSWORD may be
#   empty); nothing is sent to Fulcio or Rekor, and the registry may be plain HTTP.
#
# Always by digest, never a tag (a tag can move between signing and checking). An image this
# identity already signed, with its provenance, is left alone: a re-run adds no referrers (Kyverno
# reads at most 50 per image).
set -euo pipefail

die() { printf 'sign_image: %s\n' "$*" >&2; exit 1; }

ref="${1:-}"; shift || true
key=""; sbom=""
while [ $# -gt 0 ]; do
  case "$1" in
    --key) key="$2"; shift 2 ;;
    --sbom) sbom="$2"; shift 2 ;;
    *) die "unknown option $1" ;;
  esac
done
[[ "$ref" =~ ^[a-z0-9.:-]+/[a-z0-9._/-]+@sha256:[0-9a-f]{64}$ ]] || die "sign an image by digest: <registry>/<repository>@sha256:<digest>, not '$ref'"
command -v cosign >/dev/null || die "cosign is not installed (CI: sigstore/cosign-installer, pinned in the workflow)"
here="$(cd "$(dirname "$0")" && pwd)"

common=()
case "${ref%%/*}" in
  # The kind rehearsal's registry: plain HTTP on the runner (CI only).
  kind-registry.localhost:*|localhost:*|127.0.0.1:*) common+=(--allow-insecure-registry --allow-http-registry) ;;
esac

if [ -n "$key" ]; then
  [ -f "$key" ] && [ -f "${key%.key}.pub" ] || die "--key needs the key pair: $key and ${key%.key}.pub"
  export COSIGN_PASSWORD="${COSIGN_PASSWORD:-}"
  signing=(--key "$key" --use-signing-config=false --tlog-upload=false)
  checking=(--key "${key%.key}.pub" --insecure-ignore-tlog=true)
else
  [ -n "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" ] || die "keyless signing needs a GitHub Actions job with permissions id-token: write"
  identity="${GITHUB_SERVER_URL:-https://github.com}/${GITHUB_WORKFLOW_REF:?}"
  signing=()
  checking=(--certificate-oidc-issuer https://token.actions.githubusercontent.com --certificate-identity "$identity")
fi

if cosign verify "${common[@]}" "${checking[@]}" "$ref" >/dev/null 2>&1 \
   && cosign verify-attestation "${common[@]}" "${checking[@]}" --type slsaprovenance1 "$ref" >/dev/null 2>&1; then
  echo "already signed, with provenance: $ref"
  exit 0
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
python3 "$here/provenance.py" >"$work/provenance.json"

echo "signing $ref"
cosign sign --yes "${common[@]}" "${signing[@]}" "$ref"
echo "attesting its provenance (SLSA v1)"
cosign attest --yes "${common[@]}" "${signing[@]}" --type slsaprovenance1 --predicate "$work/provenance.json" "$ref"
if [ -n "$sbom" ]; then
  # Kyverno reads every bundle next to the image, up to 10 MB each: a larger SBOM would make
  # verification fail. It stays a workflow artifact either way.
  if [ "$(wc -c <"$sbom")" -le 5000000 ]; then
    echo "attesting its SBOM (CycloneDX)"
    cosign attest --yes "${common[@]}" "${signing[@]}" --type cyclonedx --predicate "$sbom" "$ref"
  else
    echo "warning: the SBOM is over 5 MB; not attached (Kyverno's 10 MB bundle limit), kept as an artifact only" >&2
  fi
fi

echo "checking what was signed"
cosign verify "${common[@]}" "${checking[@]}" "$ref" >/dev/null
cosign verify-attestation "${common[@]}" "${checking[@]}" --type slsaprovenance1 "$ref" >/dev/null
echo "signed, with provenance: $ref"
