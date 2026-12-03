#!/usr/bin/env bash
# Push an image to the staging rehearsal's local registry (kind-registry:5000, helm/kind-action's
# `registry`) and sign it there with a key pair made for this CI run; prints its digest reference.
#
#   deploy/ci/kind_publish.sh <local image> <name> [--unsigned]
#
# The rehearsal's admission policy (deploy.sh policies, Enforce) trusts only that key's public half
# ($RUNNER_TEMP/cosign.pub), so it exercises the same signature and SLSA provenance checks staging
# does, without publishing every pull request's build to the public Rekor log, and without a token
# a fork's pull request does not get (staging signs keyless; see deploy/ci/sign_image.sh).
# --unsigned pushes a copy nothing signs: the policy self-test checks that Enforce refuses it.
set -euo pipefail

die() { printf 'kind_publish: %s\n' "$*" >&2; exit 1; }

src="${1:-}"; name="${2:-}"; unsigned="${3:-}"
[ -n "$src" ] && [[ "$name" =~ ^[a-z0-9][a-z0-9._/-]*$ ]] || die "usage: kind_publish.sh <local image> <name> [--unsigned]"
case "$unsigned" in ""|--unsigned) ;; *) die "unknown option $unsigned" ;; esac
registry="${KIND_REGISTRY:-kind-registry:5000}"
keys="${RUNNER_TEMP:?RUNNER_TEMP (a GitHub Actions runner) holds the run key}"

tag="$registry/$name:ci"
docker tag "$src" "$tag"
# Docker trusts a registry on 127.0.0.0/8 over plain HTTP; kind-action maps kind-registry there.
out="$(docker push "$tag")" || die "could not push $tag: $out"
digest="$(printf '%s\n' "$out" | sed -n 's/.*digest: \(sha256:[0-9a-f]\{64\}\).*/\1/p' | tail -1)"
[ -n "$digest" ] || die "no digest in docker push's output for $tag"
ref="$registry/$name@$digest"

if [ -z "$unsigned" ]; then
  if [ ! -f "$keys/cosign.key" ]; then
    # One key pair per run, never stored: the cluster it is trusted by lives as long as the run.
    (cd "$keys" && COSIGN_PASSWORD="" cosign generate-key-pair >/dev/null)
  fi
  COSIGN_PASSWORD="" bash "$(dirname "$0")/sign_image.sh" "$ref" --key "$keys/cosign.key" >&2
fi
echo "$ref"
