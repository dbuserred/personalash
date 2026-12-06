"""Signed images and admission policies (deploy/aws/policies/, deploy/aws/policies.py, deploy/ci/sign_image.sh;
docs/security-scanning.md, "Signing and admission"), checked offline: the policies parse and render for
every mode and environment, every image deploy/ runs is ours or pinned by digest, every exception says
why, the workflows sign with pinned tools, and Kyverno's chart is pinned with its checksum. What only a
cluster can show (Kyverno admitting and refusing pods) runs in CI's staging rehearsal, in Enforce
(deploy.sh policies selftest rehearsal, then policies report --strict)."""
from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
DEPLOY = (ROOT / "deploy/aws/deploy.sh").read_text()
POLICY_FILE = ROOT / "deploy/aws/policies/cluster-policies.yaml"
VALUES = ROOT / "deploy/aws/policies/kyverno-values.yaml"
STAGING = (ROOT / ".github/workflows/staging.yml").read_text()
TEST_WF = (ROOT / ".github/workflows/test.yml").read_text()
KEY = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtest\n-----END PUBLIC KEY-----\n"
COSIGN_INSTALLER = "sigstore/cosign-installer@756fe2d284c7292c4e9b62c8a28f1e5629c59532 # v4.1.3"


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pol = _load("cp_policies", "deploy/aws/policies.py")
prov = _load("cp_provenance", "deploy/ci/provenance.py")


def _policies() -> list[dict]:
    return [d for d in yaml.safe_load_all(POLICY_FILE.read_text()) if d]


def _by_name(items: list[dict]) -> dict[str, dict]:
    return {p["metadata"]["name"]: p for p in items}


def _rules(p: dict) -> dict[str, dict]:
    return {r["name"]: r for r in p["spec"]["rules"]}


def _function(name: str) -> str:
    m = re.search(rf"^{name}\(\) {{.*?^}}\n", DEPLOY, re.S | re.M)
    assert m, name
    return m.group(0)


# ---- the policies ------------------------------------------------------------------------------------

def test_the_policies_parse_and_cover_what_they_must():
    ps = _policies()
    assert all(p["apiVersion"] == "kyverno.io/v1" and p["kind"] == "ClusterPolicy" for p in ps)
    by = _by_name(ps)
    assert set(by) == {"strata-verify-images", "strata-image-references", "strata-resource-requests", "strata-pod-security",
                       "strata-poolers"}
    assert set(_rules(by["strata-image-references"])) == {"allowed-registries", "require-digest", "disallow-latest"}
    assert set(_rules(by["strata-resource-requests"])) == {"require-requests"}
    assert set(_rules(by["strata-pod-security"])) == {*pol.EXCEPTABLE, *pol.NON_EXCEPTABLE, "exception-has-reason"}
    assert set(_rules(by["strata-poolers"])) == {"pooler-pod-template", "controller-changes-pg-hba-only"}
    for p in ps:
        wc = p["spec"]["webhookConfiguration"]
        # The source is Audit, failing open; the webhooks see our namespaces only.
        assert wc["failurePolicy"] == "Ignore"
        cel = wc["matchConditions"][0]["expression"]
        assert "request.namespace == 'cp'" in cel
        if p["metadata"]["name"] == "strata-poolers":  # the Poolers live in cp
            assert cel == "request.namespace == 'cp'" and p["spec"]["background"] is False
            for r in p["spec"]["rules"]:
                assert r["match"]["any"][0]["resources"]["namespaces"] == ["cp"]
                assert r["validate"]["failureAction"] == "Audit"
            continue
        assert "startsWith('cp-')" in cel and "'cnpg-system'" in cel and "'external-secrets'" in cel
        for r in p["spec"]["rules"]:
            ns = r["match"]["any"][0]["resources"]["namespaces"]
            assert {"cp", "cp-*", "cnpg-system", "external-secrets"} <= set(ns)
            assert set(ns) <= {"cp", "cp-*", "cnpg-system", "external-secrets", "kube-system"}
            if "kube-system" in ns:  # the background scan must be able to reach it (matchConditions apply there)
                assert "'kube-system'" in cel
            assert "selector" not in r["match"]["any"][0]["resources"]  # it would turn off autogen
            if "validate" in r:
                assert r["validate"]["failureAction"] == "Audit"
            if "kube-system" in ns:  # there, only the pods of our own installers
                assert "policies.strata/managed" in json.dumps(r["preconditions"]["all"])
    # The signature check runs on pods only, so a Deployment's template keeps the tag deploy.sh compares.
    assert by["strata-verify-images"]["metadata"]["annotations"]["pod-policies.kyverno.io/autogen-controllers"] == "none"


def test_the_signature_policy_trusts_the_staging_workflow_on_main_with_provenance():
    rule = _rules(_by_name(_policies())["strata-verify-images"])["verify-control-plane-image"]
    iv = rule["verifyImages"][0]
    assert iv["type"] == "SigstoreBundle" and iv["required"] is True
    assert iv["imageReferences"] == [*pol.STAGING_IMAGES, pol.REHEARSAL_IMAGES] == pol.OURS
    keyless = iv["attestors"][0]["entries"][0]["keyless"]
    assert keyless["issuer"] == "https://token.actions.githubusercontent.com"
    assert keyless["subjectRegExp"] == pol.signer_subject(pol.FILE_REPOSITORY)
    rx = re.compile(keyless["subjectRegExp"])
    assert rx.match(f"https://github.com/{pol.FILE_REPOSITORY}/.github/workflows/staging.yml@refs/heads/main")
    for other in (".github/workflows/test.yml@refs/heads/main", ".github/workflows/staging.yml@refs/heads/feature",
                  ".github/workflows/staging.yml@refs/pull/1/merge"):
        assert not rx.match(f"https://github.com/{pol.FILE_REPOSITORY}/{other}"), other
    assert not rx.match("https://github.com/someone/fork/.github/workflows/staging.yml@refs/heads/main")
    att = iv["attestations"][0]
    assert att["type"] == "https://slsa.dev/provenance/v1" and att["attestors"] == iv["attestors"]
    conds = {c["key"]: c["value"] for c in att["conditions"][0]["all"]}
    assert conds["{{ buildDefinition.buildType }}"] == prov.BUILD_TYPE
    assert conds["{{ buildDefinition.externalParameters.workflow.repository }}"] == f"https://github.com/{pol.FILE_REPOSITORY}"


def test_render_every_mode_and_environment():
    src = _policies()
    for mode in pol.MODES:
        for env in pol.ENVIRONMENTS:
            out = _by_name(pol.render(src, mode, env, KEY if env == "rehearsal" else None))
            assert len(out) == 5
            ours = list(pol.STAGING_IMAGES) if env == "staging" else [pol.REHEARSAL_IMAGES]
            for p in out.values():
                assert p["metadata"]["labels"]["app.kubernetes.io/managed-by"] == "deploy.sh"
                assert p["metadata"]["annotations"]["policies.strata/mode"] == mode
                assert p["spec"]["webhookConfiguration"]["failurePolicy"] == ("Fail" if mode == "Enforce" else "Ignore")
                for r in p["spec"]["rules"]:
                    if "validate" in r:
                        assert r["validate"]["failureAction"] == mode
            iv = _rules(out["strata-verify-images"])["verify-control-plane-image"]["verifyImages"][0]
            assert iv["failureAction"] == mode and iv["imageReferences"] == ours
            assert iv["mutateDigest"] is iv["verifyDigest"] is (mode == "Enforce")
            digest_rule = _rules(out["strata-image-references"])["require-digest"]
            assert digest_rule["validate"]["foreach"][0]["preconditions"]["all"][0]["value"] == ours
            allowed = _rules(out["strata-image-references"])["allowed-registries"]["validate"]["foreach"][0]
            allowed = allowed["deny"]["conditions"]["any"][0]["value"]
            assert allowed[:len(ours)] == ours and not set(pol.OURS) - set(ours) & set(allowed)
            entry = iv["attestors"][0]["entries"][0]
            if env == "rehearsal":
                assert entry["keys"]["publicKeys"] == KEY and entry["keys"]["rekor"]["ignoreTlog"] is True
                assert iv["imageRegistryCredentials"] == {"allowInsecureRegistry": True}
                assert iv["attestations"][0]["attestors"][0]["entries"][0]["keys"]["publicKeys"] == KEY
            else:
                assert "keyless" in entry and "imageRegistryCredentials" not in iv
    # The source is not changed by rendering.
    assert src == _policies()


def test_render_refuses_what_would_trust_too_much():
    src = _policies()
    for bad in (lambda: pol.render(src, "Enforce", "rehearsal"),             # no key: nothing to check against
                lambda: pol.render(src, "Warn", "staging"),
                lambda: pol.render(src, "Audit", "production"),
                lambda: pol.render(src, "Audit", "staging", repository="a/b/c")):
        try:
            bad()
        except SystemExit:
            continue
        raise AssertionError("rendered")
    # Without a signature to check (an image loaded into kind on a laptop) the signature policy goes,
    # and no registry is exempt from the digest rule.
    out = _by_name(pol.render(src, "Audit", "rehearsal", signatures=False))
    assert "strata-verify-images" not in out and len(out) == 4
    assert _rules(out["strata-image-references"])["require-digest"]["validate"]["foreach"][0]["preconditions"]["all"][0]["value"] == []
    allowed = _rules(out["strata-image-references"])["allowed-registries"]["validate"]["foreach"][0]
    assert not set(pol.OURS) & set(allowed["deny"]["conditions"]["any"][0]["value"])  # nor allowed at all


def test_render_for_another_repository_names_it_everywhere():
    out = _by_name(pol.render(_policies(), "Audit", "staging", repository="acme/plat.form"))
    text = json.dumps(out["strata-verify-images"])
    assert pol.FILE_REPOSITORY not in text
    assert "https://github.com/acme/plat.form" in text
    assert re.match(pol.signer_subject("acme/plat.form"),
                    "https://github.com/acme/plat.form/.github/workflows/staging.yml@refs/heads/main")
    assert not re.match(pol.signer_subject("acme/plat.form"),
                        "https://github.com/acme/platXform/.github/workflows/staging.yml@refs/heads/main")


def test_the_cli_reads_kubectl_json_and_prints_one_list(tmp_path):
    (tmp_path / "pub").write_text(KEY)
    stream = "".join(json.dumps(p, indent=1) + "\n" for p in _policies())  # kubectl -o json, several objects
    r = subprocess.run(["python3", str(ROOT / "deploy/aws/policies.py"), "render", "Enforce", "rehearsal",
                        "--key", str(tmp_path / "pub")], input=stream, capture_output=True, text=True,
                       env={"PATH": "/usr/bin:/bin", "CP_SIGNER_REPOSITORY": "acme/app"})
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["kind"] == "List" and len(out["items"]) == 5
    assert "acme/app" in json.dumps(out)
    r = subprocess.run(["python3", str(ROOT / "deploy/aws/policies.py"), "render", "Enforce", "rehearsal"],
                       input=stream, capture_output=True, text=True)
    assert r.returncode != 0 and "--key" in r.stderr


def test_exceptions_only_for_pod_security_and_only_with_a_reason():
    ps = _by_name(_policies())
    deny = _rules(ps["strata-pod-security"])["exception-has-reason"]["validate"]["deny"]["conditions"]["any"]
    assert deny[0]["value"] == 20 and deny[1]["value"] == list(pol.EXCEPTABLE)
    for name, rule in _rules(ps["strata-pod-security"]).items():
        if name == "exception-has-reason":
            continue
        if name in pol.NON_EXCEPTABLE:  # no exception skips these
            assert "policies.strata/exception" not in json.dumps(rule["preconditions"]), name
            continue
        anyc = rule["preconditions"]["any"]
        assert anyc[0]["key"] == name and anyc[0]["operator"] == "AnyNotIn"  # this check, when not excepted ...
        assert anyc[1]["operator"] == "LessThan" and anyc[1]["value"] == 20    # ... or excepted without a reason
        if name in ("privileged", "host-namespaces", "host-path"):  # never outside kube-system
            assert {"key": "{{ request.namespace }}", "operator": "NotEquals", "value": "kube-system"} in anyc
    for p in ("strata-verify-images", "strata-image-references", "strata-resource-requests"):
        assert "policies.strata/exception" not in json.dumps(ps[p])  # no exception from the supply chain
    assert not set(pol.EXCEPTABLE) & set(pol.NON_EXCEPTABLE)


def _exceptions_in_deploy() -> list[tuple[str, dict]]:
    """Every policies.strata/exception in deploy/: YAML manifests, and the pods the Python modules write."""
    found = []
    for p in sorted((ROOT / "deploy").rglob("*.yaml")):
        if "templates" in p.parts or "policies" in p.parts:
            continue

        def walk(o, where=p.name):
            if isinstance(o, dict):
                if "policies.strata/exception" in o:
                    found.append((where, o))
                for v in o.values():
                    walk(v)
            elif isinstance(o, list):
                for v in o:
                    walk(v)
        for doc in yaml.safe_load_all(p.read_text().replace("__", "x")):
            walk(doc)
    mail = _load("cp_mail_for_policies", "deploy/aws/mail.py")
    found.append(("mail.py", mail.POSTFIX_POLICY_EXCEPTION))
    return found


def test_every_exception_in_deploy_names_real_checks_and_says_why():
    found = _exceptions_in_deploy()
    assert found  # Postfix's, at least
    for where, notes in found:
        checks = [c.strip() for c in notes["policies.strata/exception"].split(",")]
        assert checks and set(checks) <= set(pol.EXCEPTABLE), (where, checks)
        if {"privileged", "host-namespaces", "host-path"} & set(checks):  # kube-system only
            assert where == "gvisor.yaml", where
            ds = next(d for d in yaml.safe_load_all((ROOT / "deploy/aws/k8s/gvisor.yaml").read_text())
                      if d and d.get("kind") == "DaemonSet")
            assert ds["metadata"]["namespace"] == "kube-system"
        assert len(notes.get("policies.strata/exception-reason", "")) >= 40, where


def test_postfix_runs_with_its_exception_on_the_pod_template():
    mail = _load("cp_mail_for_policies2", "deploy/aws/mail.py")
    src = (ROOT / "deploy/aws/mail.py").read_text()
    assert "POSTFIX_POLICY_EXCEPTION)" in src  # passed to _deployment, which puts it on the template
    assert set(mail.POSTFIX_POLICY_EXCEPTION["policies.strata/exception"].split(",")) == {
        "run-as-non-root", "read-only-root-fs", "added-capabilities"}


# ---- every image is ours or pinned by digest -----------------------------------------------------------

def test_every_image_in_deploy_is_ours_or_pinned_by_digest():
    seen = 0
    for p in sorted((ROOT / "deploy").rglob("*.y*ml")):
        for line in p.read_text().splitlines():
            m = re.match(r"\s*(?:-\s*)?image:\s*[\"']?([^\s\"'#]+)", line)
            if not m:
                continue
            ref = m.group(1)
            if "{{" in line or re.fullmatch(r"__[A-Z_]+__", ref):
                continue  # the chart's own image, or ours filled in by deploy.sh
            if p.relative_to(ROOT).as_posix() == "deploy/ci/probe-job.yaml":
                assert ref == "control-plane:ci"  # ours, in the HA-02 kind cluster (no policies there)
                continue
            assert re.search(r":[^/@]+@sha256:[0-9a-f]{64}$", ref), (p.name, ref)
            assert ":latest" not in ref, (p.name, ref)
            seen += 1
    assert seen >= 6
    pins = re.findall(r'^([A-Z_]+)_IMAGE="\$\{[A-Z_]+:-([^}]+)\}"', DEPLOY, re.M)
    assert {n for n, _ in pins} >= {"ENGINE", "MAILPIT", "POSTFIX", "ESO", "CNPG_OPERATOR"}
    for name, ref in pins:
        assert re.search(r":[^/@]+@sha256:[0-9a-f]{64}$", ref), name
    # The operator is installed with that image (its chart's default is a tag).
    assert '--set-string "image.repository=${CNPG_OPERATOR_IMAGE%%:*}"' in DEPLOY
    assert '--set-string "image.tag=${CNPG_OPERATOR_IMAGE#*:}"' in DEPLOY
    # No literal image in the Python that writes pods: they come from deploy.sh's pins.
    for p in (ROOT / "deploy").rglob("*.py"):
        assert not re.search(r"[\"']image[\"']:\s*[\"'][a-z]", p.read_text()), p.name


def test_kyverno_images_are_the_charts_app_version_by_digest():
    m = re.search(r"^# Kyverno (\d+\.\d+\.\d+) \(chart (\d+\.\d+\.\d+)", DEPLOY, re.M)
    assert m, "deploy.sh names Kyverno's version and its chart's"
    app, chart = m.groups()
    assert f'KYVERNO_CHART_VERSION="${{KYVERNO_CHART_VERSION:-{chart}}}"' in DEPLOY
    images = []

    def walk(o):
        if isinstance(o, dict):
            if "repository" in o and "tag" in o:
                images.append((o["repository"], o["tag"]))
            for v in o.values():
                walk(v)
    values = yaml.safe_load(VALUES.read_text())
    walk(values)
    assert values["global"]["image"]["registry"] == "ghcr.io"
    assert {r for r, _ in images} >= {"kyverno/kyverno", "kyverno/kyvernopre", "kyverno/background-controller",
                                      "kyverno/cleanup-controller", "kyverno/reports-controller", "kyverno/kyverno-cli",
                                      "kyverno/readiness-checker"}
    for repo, tag in images:
        assert re.fullmatch(rf"v{re.escape(app)}@sha256:[0-9a-f]{{64}}", tag), (repo, tag)


def test_kyverno_is_sized_for_staging_and_survives_a_drain():
    v = yaml.safe_load(VALUES.read_text())
    ac = v["admissionController"]
    assert ac["replicas"] == 3
    assert ac["podDisruptionBudget"]["enabled"] is True and ac["podDisruptionBudget"]["minAvailable"] == 2
    assert ac["topologySpreadConstraints"][0]["topologyKey"] == "topology.kubernetes.io/zone"
    assert ac["container"]["resources"]["requests"] and ac["container"]["resources"]["limits"]["memory"]
    for c in ("backgroundController", "cleanupController", "reportsController"):
        assert v[c]["replicas"] == 1 and v[c]["resources"]["requests"], c
    assert v["features"]["policyExceptions"]["enabled"] is False
    assert "kube-system" in v["config"]["webhooks"]["namespaceSelector"]["matchExpressions"][0]["values"]


def test_the_kyverno_chart_is_pinned_with_its_checksum_and_installed_from_the_file():
    m = re.search(r'^KYVERNO_CHART_SHA256="\$\{KYVERNO_CHART_SHA256-([0-9a-f]*)\}"', DEPLOY, re.M)
    assert m and len(m.group(1)) == 64
    assert "# renovate: datasource=helm registryUrl=https://kyverno.github.io/kyverno depName=kyverno\nKYVERNO_CHART_VERSION=" in DEPLOY
    body = _function("policies")
    assert 'fetch_chart kyverno/kyverno "$KYVERNO_CHART_VERSION" "$KYVERNO_CHART_SHA256"' in body
    assert 'helm upgrade --install kyverno "$chart"' in body and 'policies/kyverno-values.yaml' in body
    assert "--wait" in body


# ---- signing --------------------------------------------------------------------------------------------

def _job(text: str, name: str) -> str:
    m = re.search(rf"^  {name}:\n(.*?)(?=^  [a-z][a-z0-9_-]*:\n|\Z)", text, re.S | re.M)
    assert m, name
    return m.group(1)


def test_staging_signs_keyless_with_provenance_and_the_sbom():
    assert "id-token: write" in STAGING  # GitHub OIDC -> Fulcio
    job = _job(STAGING, "image")
    assert COSIGN_INSTALLER in job and "cosign-release: v3.1.4" in job
    push, sign = job.index("docker push"), job.index("deploy/aws/deploy.sh sign --image")
    assert push < job.index(COSIGN_INSTALLER) < sign
    assert "--format cyclonedx" in job and "--sbom" in job[sign:]
    assert re.search(r"TRIVY: aquasec/trivy:[0-9.]+@sha256:[0-9a-f]{64}", job)
    assert "CP_SIGNER_REPOSITORY: ${{ github.repository }}" in STAGING
    assert "CP_POLICY_MODE: ${{ vars.CP_POLICY_MODE || 'Audit' }}" in STAGING
    body = _function("sign_images")
    assert "for slot in primary recovery" in body and "sign_image.sh" in body and "@$digest" in body


def test_the_rehearsal_signs_with_a_run_key_and_enforces():
    job = _job(TEST_WF, "staging-rehearsal")
    assert COSIGN_INSTALLER in job and "cosign-release: v3.1.4" in job
    assert "registry: true" in job and "registry_name: kind-registry" in job
    assert re.search(r"registry_image: registry:[0-9.]+@sha256:[0-9a-f]{64}", job)
    assert "kind_publish.sh control-plane:ci control-plane)" in job
    assert "--unsigned" in job and "CP_POLICY_UNSIGNED_IMAGE" in job and "CP_REHEARSAL_COSIGN_PUB" in job
    assert "kind load" not in job  # from the registry, signed, not loaded unsigned onto the nodes
    deploy = job.index("deploy/aws/deploy.sh rehearsal")
    assert deploy < job.index("deploy.sh policies selftest rehearsal")
    assert "deploy.sh policies report rehearsal --strict" in job
    assert "CP_SIGNER_REPOSITORY: ${{ github.repository }}" in job
    # Enforce there by default (a key is set); Audit elsewhere unless asked.
    body = _function("policy_mode")
    assert '[ "$1" = rehearsal ] && [ -n "${CP_REHEARSAL_COSIGN_PUB:-}" ]' in body and "m=Enforce" in body


def test_every_action_is_pinned_by_sha():
    for text in (STAGING, TEST_WF):
        for line in text.splitlines():
            if re.match(r"\s*(-\s*)?uses:", line) and "./" not in line:
                assert re.search(r"@[0-9a-f]{40} # v\d", line), line


def test_sign_image_signs_by_digest_only(tmp_path):
    for ref in ("kind-registry:5000/control-plane:ci", "123.dkr.ecr.us-east-1.amazonaws.com/cp-staging/control-plane:abc",
                "control-plane@sha256:" + "0" * 64):
        r = subprocess.run(["bash", str(ROOT / "deploy/ci/sign_image.sh"), ref], capture_output=True, text=True)
        assert r.returncode != 0 and "by digest" in r.stderr, ref
    text = (ROOT / "deploy/ci/sign_image.sh").read_text()
    assert "--type slsaprovenance1" in text and "--type cyclonedx" in text
    assert "--tlog-upload=false" in text and "--insecure-ignore-tlog=true" in text  # the keyed (rehearsal) path only
    assert "--certificate-oidc-issuer https://token.actions.githubusercontent.com" in text
    r = subprocess.run(["bash", str(ROOT / "deploy/ci/kind_publish.sh"), "control-plane:ci", "Bad Name"],
                       capture_output=True, text=True)
    assert r.returncode != 0 and "usage" in r.stderr


def test_the_provenance_names_the_workflow_the_policy_checks():
    env = {"GITHUB_SERVER_URL": "https://github.com", "GITHUB_REPOSITORY": "acme/app", "GITHUB_REF": "refs/heads/main",
           "GITHUB_SHA": "a" * 40, "GITHUB_WORKFLOW_REF": "acme/app/.github/workflows/staging.yml@refs/heads/main",
           "GITHUB_RUN_ID": "7", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_EVENT_NAME": "workflow_dispatch"}
    p = prov.predicate(env, started="2026-12-03T00:00:00Z")
    bd = p["buildDefinition"]
    assert bd["buildType"] == prov.BUILD_TYPE
    assert bd["externalParameters"]["workflow"] == {"ref": "refs/heads/main", "repository": "https://github.com/acme/app",
                                                    "path": ".github/workflows/staging.yml"}
    assert bd["resolvedDependencies"][0]["digest"]["gitCommit"] == "a" * 40
    assert p["runDetails"]["builder"]["id"] == "https://github.com/acme/app/.github/workflows/staging.yml@refs/heads/main"
    # What the policy's attestation conditions read, rendered for this repository.
    att = _rules(_by_name(pol.render(_policies(), "Audit", "staging", repository="acme/app"))["strata-verify-images"])[
        "verify-control-plane-image"]["verifyImages"][0]["attestations"][0]
    conds = {c["key"]: c["value"] for c in att["conditions"][0]["all"]}
    assert conds["{{ buildDefinition.externalParameters.workflow.repository }}"] == bd["externalParameters"]["workflow"]["repository"]
    try:
        prov.predicate({})
    except SystemExit as e:
        assert "not a GitHub Actions run" in str(e)
    else:
        raise AssertionError("a predicate outside Actions")


# ---- deploy.sh's side ---------------------------------------------------------------------------------

def _bash(script: str, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                          env={"PATH": "/usr/bin:/bin", **(env or {})})


def test_policy_mode_defaults_and_refuses_nonsense():
    fn = 'die() { echo "$*" >&2; exit 1; }\n' + _function("policy_mode")
    assert _bash(fn + "policy_mode primary").stdout.strip() == "Audit"
    assert _bash(fn + "policy_mode rehearsal").stdout.strip() == "Audit"  # unsigned, on a laptop
    assert _bash(fn + "policy_mode rehearsal", {"CP_REHEARSAL_COSIGN_PUB": "/k.pub"}).stdout.strip() == "Enforce"
    assert _bash(fn + "policy_mode primary", {"CP_POLICY_MODE": "Enforce"}).stdout.strip() == "Enforce"
    assert _bash(fn + "policy_mode rehearsal", {"CP_POLICY_MODE": "off", "CP_REHEARSAL_COSIGN_PUB": "/k"}).stdout.strip() == "off"
    r = _bash(fn + "policy_mode primary", {"CP_POLICY_MODE": "enforce"})
    assert r.returncode != 0 and "Audit, Enforce or off" in r.stderr


def test_the_pods_deploy_sh_runs_itself_are_ones_the_policies_admit():
    fn = _function("restricted_pod")
    for args in ("cp-dbinit", "cp-mail-port25 65534", "x 0 '{\"policies.strata/exception\":\"run-as-non-root\"}'"):
        r = _bash(fn + f"restricted_pod {args}")
        assert r.returncode == 0, r.stderr
        pod = json.loads(r.stdout)
        sc, c = pod["spec"]["securityContext"], pod["spec"]["containers"][0]
        assert c["name"] == args.split()[0]
        assert c["securityContext"] == {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                        "capabilities": {"drop": ["ALL"]}}
        assert c["resources"]["requests"]["cpu"] and c["resources"]["requests"]["memory"]
        assert sc["runAsNonRoot"] is (sc["runAsUser"] != 0)
    for name in ("cp-dbinit", "cp-seed", "cp-mail-port25"):
        m = re.search(rf"kubectl run {name} .*?\n(.*?)\n", DEPLOY)
        assert m and f'--overrides="$(restricted_pod {name}' in m.group(0) + m.group(1), name
    assert re.search(r"^  policies \"\$mode\".*\n  operator$", DEPLOY, re.M)  # before anything they judge


def test_the_report_lists_our_failures_and_strict_fails_on_them():
    reports = {"items": [{
        "metadata": {"namespace": "cp"}, "scope": {"kind": "Pod", "name": "web", "namespace": "cp"},
        "results": [
            {"policy": "strata-pod-security", "rule": "run-as-non-root", "result": "fail", "message": "every container\n runs"},
            {"policy": "strata-pod-security", "rule": "privileged", "result": "pass"},
            {"policy": "someone-elses", "rule": "x", "result": "fail", "message": "not ours"},
        ]}]}
    rows = pol.failures(reports)
    assert [r["policy"] for r in rows] == ["someone-elses", "strata-pod-security"]
    assert rows[1]["name"] == "web" and rows[1]["message"] == "every container runs"
    assert pol.summary(reports)["strata-pod-security/run-as-non-root"]["fail"] == 1
    text = pol.report_text(reports)
    assert "Violations: 1" in text and "cp/Pod/web" in text and "someone-elses" not in text
    script = str(ROOT / "deploy/aws/policies.py")
    r = subprocess.run(["python3", script, "report", "--strict"], input=json.dumps(reports), capture_output=True, text=True)
    assert r.returncode == 1
    reports["items"][0]["results"][0]["result"] = "pass"
    r = subprocess.run(["python3", script, "report", "--strict"], input=json.dumps(reports), capture_output=True, text=True)
    assert r.returncode == 0 and "Violations: 0" in r.stdout


def test_deploy_sh_parses_and_has_the_commands():
    assert subprocess.run(["bash", "-n", str(ROOT / "deploy/aws/deploy.sh")]).returncode == 0
    for f in ("deploy/ci/sign_image.sh", "deploy/ci/kind_publish.sh"):
        assert subprocess.run(["bash", "-n", str(ROOT / f)]).returncode == 0, f
    assert 'policies) policies_cmd "${pos[@]}" ;;' in DEPLOY and 'sign) sign_images "$image" ;;' in DEPLOY
    assert "deploy/aws/deploy.sh policies [install|report|selftest|remove]" in DEPLOY


def test_the_rehearsal_pushes_through_localhost_and_the_cluster_pulls_the_same_digest(tmp_path):
    # CI's Docker refused plain HTTP to kind-registry:5000 (only localhost may skip TLS), so the
    # runner pushes and signs through localhost:<port>; the nodes pull that digest as kind-registry.
    fake = tmp_path / "bin"
    fake.mkdir()
    log = tmp_path / "docker.log"
    (fake / "docker").write_text(
        "#!/usr/bin/env bash\n"
        f"echo \"$*\" >> {log}\n"
        "if [ \"$1\" = push ]; then echo \"ci: digest: sha256:" + "a" * 64 + " size: 1\"; fi\n")
    (fake / "docker").chmod(0o755)
    env = {**os.environ, "PATH": f"{fake}:{os.environ['PATH']}", "RUNNER_TEMP": str(tmp_path)}
    r = subprocess.run(["bash", str(ROOT / "deploy/ci/kind_publish.sh"), "control-plane:ci", "control-plane-unsigned",
                        "--unsigned"], capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == "kind-registry:5000/control-plane-unsigned@sha256:" + "a" * 64
    assert "push localhost:5000/control-plane-unsigned:ci" in log.read_text()
    assert "kind-registry" not in log.read_text()


def test_the_gvisor_installer_excepts_exactly_what_its_install_step_needs():
    ds = next(d for d in yaml.safe_load_all((ROOT / "deploy/aws/k8s/gvisor.yaml").read_text())
              if d and d.get("kind") == "DaemonSet")
    tpl = ds["spec"]["template"]
    names = {n.strip() for n in tpl["metadata"]["annotations"]["policies.strata/exception"].split(",")}
    assert tpl["metadata"]["labels"]["policies.strata/managed"] == "true"
    spec = tpl["spec"]
    need = set()
    if spec.get("hostPID") or spec.get("hostNetwork") or spec.get("hostIPC"):
        need.add("host-namespaces")
    for c in spec.get("initContainers", []) + spec["containers"]:
        sc = c.get("securityContext") or {}
        if sc.get("privileged"):
            need.add("privileged")
        if not sc.get("runAsNonRoot"):
            need.add("run-as-non-root")
        if sc.get("allowPrivilegeEscalation") is not False:
            need.add("no-privilege-escalation")
        if "ALL" not in ((sc.get("capabilities") or {}).get("drop") or []):
            need.add("drop-all-capabilities")
        if not sc.get("readOnlyRootFilesystem"):
            need.add("read-only-root-fs")
    assert need <= names, f"missing exceptions: {sorted(need - names)}"
    assert names <= need, f"exceptions it doesn't need: {sorted(names - need)}"


# ---- the policies.kyverno.io policies (strata-policies.yaml; the migration off ClusterPolicies) ------------

CEL_FILE = ROOT / "deploy/aws/policies/strata-policies.yaml"


def _cel() -> list[dict]:
    return [d for d in yaml.safe_load_all(CEL_FILE.read_text()) if d]


def _check(p: dict) -> str:
    return p["metadata"]["annotations"]["policies.strata/check"]


def _expressions(o):
    if isinstance(o, dict):
        for k, v in o.items():
            if k == "expression" and isinstance(v, str):
                yield v
            else:
                yield from _expressions(v)
    elif isinstance(o, list):
        for v in o:
            yield from _expressions(v)


def test_one_new_policy_for_every_clusterpolicy_rule_and_in_the_same_namespaces():
    legacy = {r["name"]: p for p in _policies() for r in p["spec"]["rules"]}
    cel = {_check(p): p for p in _cel()}
    assert set(cel) == set(legacy) and len(cel) == len(_cel()) == 23
    for check, p in cel.items():
        assert p["apiVersion"] == "policies.kyverno.io/v1", check
        assert p["kind"] == ("ImageValidatingPolicy" if check == "verify-control-plane-image" else "ValidatingPolicy")
        assert p["metadata"]["name"].startswith("strata-"), check
        # As the file stands (stage 1), every one only reports and fails open; policies.py sets both.
        assert p["spec"]["validationActions"] == ["Audit"] and p["spec"]["failurePolicy"] == "Ignore", check
        old = legacy[check]
        # The ClusterPolicy's webhook matchConditions, word for word: the same namespaces judged.
        old_ns = old["spec"]["webhookConfiguration"]["matchConditions"][0]["expression"]
        new_ns = p["spec"]["matchConditions"][0]["expression"]
        assert " ".join(new_ns.split()) == " ".join(old_ns.split()), check
        # Background scans where the ClusterPolicy has them.
        assert p["spec"]["evaluation"]["background"]["enabled"] is old["spec"]["background"], check
        # Pods (and their ephemeral containers) or Poolers, as the rule matches.
        rr = p["spec"]["matchConstraints"]["resourceRules"]
        kinds = [k for r in old["spec"]["rules"] if r["name"] == check for k in r["match"]["any"][0]["resources"]["kinds"]]
        if kinds == ["Pod"]:
            assert rr[0]["resources"] == ["pods", "pods/ephemeralcontainers"], check
            assert rr[0]["operations"] == ["CREATE", "UPDATE"], check
        else:
            assert kinds == ["postgresql.cnpg.io/v1/Pooler"] and rr[0]["resources"] == ["poolers"], check
            ops = [r["match"]["any"][0]["resources"]["operations"] for r in old["spec"]["rules"] if r["name"] == check][0]
            assert rr[0]["operations"] == ops, check


def test_the_parity_run_may_drop_the_clusterpolicies_match_conditions():
    # tests/admission/parity.py removes the ClusterPolicies' webhook matchConditions (the CLI can't
    # evaluate them); their rules' match namespaces must say the same.
    want = {"cp", "cp-*", "cnpg-system", "external-secrets"}
    for p in _policies():
        cond = p["spec"]["webhookConfiguration"]["matchConditions"][0]["expression"]
        for r in p["spec"]["rules"]:
            ns = set(r["match"]["any"][0]["resources"]["namespaces"])
            if p["metadata"]["name"] == "strata-poolers":
                assert ns == {"cp"} and cond == "request.namespace == 'cp'"
            else:
                assert ns == want | ({"kube-system"} if "kube-system" in cond else set()), (p["metadata"]["name"], r["name"])


def test_no_comment_inside_a_cel_expression():
    # A folded YAML scalar is one line to CEL: a '#' there is a syntax error (Kyverno rejects the
    # policy), a '//' comments out the rest. Comments go on their own lines in a literal block (|-).
    for p in _cel():
        for e in _expressions(p):
            for line in e.splitlines():
                if line.strip().startswith("//"):
                    continue  # a comment line (a literal block's)
                code = re.sub(r"'[^']*'", "''", line)  # outside the string literals
                assert "#" not in code and "//" not in code, (p["metadata"]["name"], line[:100])


def test_exceptable_checks_honour_the_exception_and_the_rest_do_not():
    for p in _cel():
        check, text = _check(p), json.dumps(p["spec"])
        if check in pol.EXCEPTABLE:
            assert f"'{check}' in variables.exceptions && variables.reasonGiven" in text, check
            assert all(v["expression"].lstrip().startswith("variables.excepted ||") for v in p["spec"]["validations"]), check
            if check in ("privileged", "host-namespaces", "host-path"):
                assert "request.namespace == 'kube-system'" in text, check  # kube-system only
        else:
            assert "variables.excepted" not in text and "exception'" not in text.replace("exception-reason", "") \
                or check == "exception-has-reason", check


def test_the_poolers_controller_may_change_pg_hba_only():
    # Not in the parity run (an UPDATE by a service account): the expression, checked by hand.
    p = _by_name(_cel())["strata-poolers-controller-changes-pg-hba-only"]
    spec = p["spec"]
    assert spec["matchConstraints"]["resourceRules"][0]["operations"] == ["UPDATE"]
    conds = {c["name"]: c["expression"] for c in spec["matchConditions"]}
    assert conds["cp-only"] == "request.namespace == 'cp'"
    assert conds["a-cp-service-account"] == "request.userInfo.username.startsWith('system:serviceaccount:cp:')"
    e = " ".join(spec["validations"][0]["expression"].split())
    for part in ("object.spec.all(k, k == 'pgbouncer' || (k in oldObject.spec && object.spec[k] == oldObject.spec[k]))",
                 "oldObject.spec.all(k, k == 'pgbouncer' || k in object.spec)",
                 "variables.newPgb.all(k, k == 'pg_hba' ||", "variables.oldPgb.all(k, k == 'pg_hba' || k in variables.newPgb)",
                 "object.metadata.?labels.orValue({}) == oldObject.metadata.?labels.orValue({})",
                 "object.metadata.?annotations.orValue({}) == oldObject.metadata.?annotations.orValue({})"):
        assert part in e, part


def test_render_the_new_policies_for_each_cel_mode_and_environment():
    src = _policies() + _cel()
    pin = "ghcr.io/cloudnative-pg/pgbouncer:1.26.1@sha256:" + "ab" * 32
    for cel_mode in pol.MODES:
        for env in pol.ENVIRONMENTS:
            items = pol.render(src, "Enforce", env, KEY if env == "rehearsal" else None, pgbouncer=pin, cel_mode=cel_mode)
            legacy = [p for p in items if p["kind"] == "ClusterPolicy"]
            new = _by_name([p for p in items if p["kind"] in pol.CEL_KINDS])
            assert len(legacy) == 5 and len(new) == 23
            # The ClusterPolicies keep CP_POLICY_MODE; the new ones follow --cel-mode.
            assert all(p["metadata"]["annotations"]["policies.strata/mode"] == "Enforce" for p in legacy)
            text = json.dumps(list(new.values()))
            assert pol.OURS_PLACEHOLDER not in text and pol.PGBOUNCER_PLACEHOLDER not in text and pin in text
            for p in new.values():
                assert p["metadata"]["labels"]["app.kubernetes.io/managed-by"] == "deploy.sh"
                assert p["metadata"]["annotations"]["policies.strata/mode"] == cel_mode
                assert p["metadata"]["annotations"]["policies.strata/environment"] == env
                assert p["spec"]["validationActions"] == (["Deny"] if cel_mode == "Enforce" else ["Audit"])
                assert p["spec"]["failurePolicy"] == ("Fail" if cel_mode == "Enforce" else "Ignore")
            ours = list(pol.STAGING_IMAGES) if env == "staging" else [pol.REHEARSAL_IMAGES]
            iv = new["strata-verify-images"]["spec"]
            assert iv["matchImageReferences"] == [{"glob": g} for g in ours]
            assert iv["validationConfigurations"]["mutateDigest"] is iv["validationConfigurations"]["verifyDigest"] \
                is (cel_mode == "Enforce")
            assert iv["validationConfigurations"]["required"] is True
            cosign = iv["attestors"][0]["cosign"]
            if env == "rehearsal":
                assert cosign == {"key": {"data": KEY}, "ctlog": {"insecureIgnoreTlog": True, "insecureIgnoreSCT": True}}
                assert iv["credentials"] == {"allowInsecureRegistry": True}
            else:
                assert cosign["keyless"]["identities"] == [{
                    "issuer": "https://token.actions.githubusercontent.com",
                    "subjectRegExp": pol.signer_subject(pol.FILE_REPOSITORY)}]
                assert cosign["ctlog"]["url"] == pol.REKOR and "credentials" not in iv
            # Our registries as one expression, in the image policy and the reference checks alike.
            regex = pol.glob_regex(ours)
            for name in ("strata-verify-images", "strata-image-references-allowed-registries",
                         "strata-image-references-require-digest"):
                assert f"matches(r'{regex}')" in json.dumps(new[name]["spec"]).replace("\\\\", "\\"), name


def test_render_the_new_policies_without_signatures_and_for_another_repository():
    src = _policies() + _cel()
    new = _by_name([p for p in pol.render(src, "Audit", "rehearsal", signatures=False) if p["kind"] in pol.CEL_KINDS])
    assert "strata-verify-images" not in new and len(new) == 22
    # Nothing counts as ours when nothing checks the signature: no exemption from the digest rule.
    assert "matches(r'^$')" in json.dumps(new["strata-image-references-require-digest"]["spec"])
    out = _by_name(pol.render(src, "Audit", "staging", repository="acme/plat.form"))
    text = json.dumps(out["strata-verify-images"])
    assert pol.FILE_REPOSITORY not in text and "'https://github.com/acme/plat.form'" in text
    assert out["strata-verify-images"]["spec"]["attestors"][0]["cosign"]["keyless"]["identities"][0]["subjectRegExp"] \
        == pol.signer_subject("acme/plat.form")
    try:
        pol.render(src, "Audit", "staging", cel_mode="Warn")
    except SystemExit:
        pass
    else:
        raise AssertionError("rendered")


def test_glob_regex_is_kyvernos_glob():
    r = re.compile(pol.glob_regex(list(pol.STAGING_IMAGES)))
    assert r.match("111122223333.dkr.ecr.us-east-1.amazonaws.com/cp-staging/control-plane:v1")
    assert r.match("111122223333.dkr.ecr-fips.us-east-1.amazonaws.com/cp-x/y@sha256:" + "0" * 64)
    assert not r.match("111122223333.dkr.ecr.us-east-1.amazonaws.com/other/control-plane:v1")
    assert not r.match("111122223333XdkrXecr.us-east-1.amazonaws.com/cp-x/y")  # the dots are dots
    assert re.compile(pol.glob_regex(["a?c"])).match("abc") and not re.compile(pol.glob_regex(["a?c"])).match("abbc")
    assert pol.glob_regex([]) == "^$"


def test_deploy_sh_applies_both_files_and_cleans_up_every_kind():
    fn = _function("policies")
    assert '-f "$HERE/policies/cluster-policies.yaml"' in fn and '-f "$HERE/policies/strata-policies.yaml"' in fn
    for res in ("clusterpolicies.kyverno.io", "validatingpolicies.policies.kyverno.io",
                "imagevalidatingpolicies.policies.kyverno.io"):
        assert res in fn, res
        assert res in _function("policies_cmd"), res  # policies remove
    # The new ones only report in stage 1: not ready is a warning, never a stop.
    assert "conditionStatus.ready" in fn and "WARNING: not every" in fn
    # Kyverno re-checks a policy's readiness only when it changes: a new chart or values re-stamps
    # every one (staging, 2026-12-06: a permission added by the values stayed unseen).
    stamp = fn.index('"policies.strata/kyverno=$kyverno_stamp"')
    assert '$KYVERNO_CHART_VERSION-$(sha256sum "$HERE/policies/kyverno-values.yaml"' in fn
    assert stamp < fn.index("conditionStatus.ready")


def test_the_parity_job_runs_the_pinned_cli_offline():
    step = TEST_WF[TEST_WF.index("Admission policies: the policies.kyverno.io ones judge"):]
    step = step[:step.index("\n      - name:")]
    assert "tests/admission/parity.py" in step and "--network none" in step
    assert "kyverno-values.yaml" in step and "v*@sha256:*" in step


def test_a_new_policys_results_read_as_its_check_and_the_report_survives_head():
    reports = {"items": [{"metadata": {"namespace": "cp"}, "scope": {"kind": "Pod", "name": "web", "namespace": "cp"},
                          "results": [{"policy": "strata-pod-security-seccomp", "result": "fail", "message": "m"},
                                      {"policy": "strata-pod-security-seccomp", "result": "pass"}]}]}
    assert pol.summary(reports) == {"strata-pod-security-seccomp": {"pass": 1, "fail": 1, "error": 0, "skip": 0}}
    text = pol.report_text(reports)
    assert "None" not in text and "cp/Pod/web: strata-pod-security-seccomp (fail): m" in text
    r = subprocess.run(f"python3 {ROOT / 'deploy/aws/policies.py'} report | head -1", shell=True,
                       input=json.dumps(reports), capture_output=True, text=True)
    assert r.stdout.startswith("Admission policies") and "BrokenPipe" not in r.stderr


def test_the_reports_controller_may_read_what_the_new_policies_match():
    # Kyverno marks a background-scanning policies.kyverno.io policy ready only if its reports
    # controller may get/list/watch every resource the policy matches: pods/ephemeralcontainers too.
    values = yaml.safe_load(VALUES.read_text())
    extra = values["reportsController"]["rbac"]["clusterRole"]["extraResources"]
    matched = {r for p in _cel() if p["spec"]["evaluation"]["background"]["enabled"]
               for rr in p["spec"]["matchConstraints"]["resourceRules"] for r in rr["resources"]}
    granted = {r for e in extra if e["apiGroups"] == [""] for r in e["resources"]}
    assert matched - {"pods"} <= granted and matched == {"pods", "pods/ephemeralcontainers"}
    assert all(set(e) == {"apiGroups", "resources"} for e in extra)  # the chart grants read only
