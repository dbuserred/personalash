"""Supply-chain and admission regressions (TM-INFRA-13 and TM-INFRA-14, docs/threat-model.md).

Each block is a finding that once held, with the test that showed it. Most are offline reads of the
policies (deploy/aws/policies/strata-policies.yaml, rendered by deploy/aws/policies.py), the staging
workflow, deploy.sh and the Dockerfile. The ones that need Kyverno's engine run the Kyverno CLI
(`kyverno apply`, KYVERNO_BIN or `kyverno` on PATH) and skip without it; the chart's workloads also
need helm (HELM_BIN or `helm` on PATH). The CLI evaluates the policies' matchConditions too.

  KYVERNO_BIN=/path/to/kyverno HELM_BIN=/path/to/helm python -m pytest tests/test_admission_regressions.py
"""
from __future__ import annotations

import copy
import fnmatch
import importlib.util
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
POLICY_FILE = ROOT / "deploy/aws/policies/strata-policies.yaml"
STAGING = (ROOT / ".github/workflows/staging.yml").read_text()
DEPLOY = (ROOT / "deploy/aws/deploy.sh").read_text()
KEY = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtest\n-----END PUBLIC KEY-----\n"
DIGEST1 = "sha256:" + "1" * 64
DIGEST2 = "sha256:" + "2" * 64
ACCOUNT, REGION, REPO = "123456789012", "us-east-1", "cp-staging/control-plane"
OUR_STAGING_IMAGE = f"{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com/{REPO}:0123456789ab"
OUR_REHEARSAL_IMAGE = f"kind-registry.localhost:5000/control-plane@{DIGEST2}"


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pol = _load("cp_policies_regressions", "deploy/aws/policies.py")
pg_endpoint = _load("cp_pg_endpoint_regressions", "deploy/aws/pg_endpoint.py")
mail = _load("cp_mail_regressions", "deploy/aws/mail.py")


def _source() -> list[dict]:
    return [d for d in yaml.safe_load_all(POLICY_FILE.read_text()) if d]


def rendered(mode: str = "Enforce", env: str = "staging") -> list[dict]:
    return pol.render(_source(), mode, env, KEY if env == "rehearsal" else None)


def by_name(items: list[dict]) -> dict[str, dict]:
    return {p["metadata"]["name"]: p for p in items}


def by_check(items: list[dict]) -> dict[str, dict]:
    return {p["metadata"]["annotations"]["policies.strata/check"]: p for p in items}


def cel(p: dict) -> str:
    """A policy's expressions (variables, validations, match conditions), whitespace folded."""
    spec = p["spec"]
    parts = [c["expression"] for c in spec.get("matchConditions") or []]
    parts += [v["expression"] for v in spec.get("variables") or []] + [v["expression"] for v in spec.get("validations") or []]
    return " ".join(" ".join(parts).split())


def ours_regex(p: dict) -> re.Pattern:
    """The rendered regular expression a policy calls our registries (matches(r'...'))."""
    m = re.search(r"matches\(r'([^']*)'\)", cel(p))
    assert m, p["metadata"]["name"]
    return re.compile(m.group(1))


def kyverno_wildcard(pattern: str, value: str) -> bool:
    """Kyverno's wildcard.Match: '*' matches any run of characters ('/' and '.' included), '?' one."""
    return fnmatch.fnmatchcase(value, pattern)


def _function(name: str) -> str:
    m = re.search(rf"^{name}\(\) {{.*?^}}\n", DEPLOY, re.S | re.M)
    assert m, name
    return m.group(0)


def _cel_admits(expr: str, namespace: str) -> bool:
    """The tiny CEL subset these matchConditions use: ==, !=, startsWith, joined by || and &&."""
    def atom(a: str) -> bool:
        a = a.strip()
        m = re.fullmatch(r"request\.namespace\s*(==|!=)\s*'([^']*)'", a)
        if m:
            return (namespace == m.group(2)) == (m.group(1) == "==")
        m = re.fullmatch(r"request\.namespace\.startsWith\('([^']*)'\)", a)
        assert m, f"not in the subset this test reads: {a}"
        return namespace.startswith(m.group(1))
    return any(all(atom(a) for a in alt.split("&&")) for alt in " ".join(expr.split()).split("||"))


# ---- the Kyverno CLI ----------------------------------------------------------------------------------

def _tool(env: str, name: str) -> str | None:
    exe = os.environ.get(env)
    if exe and os.path.isfile(exe) and os.access(exe, os.X_OK):
        return exe
    return shutil.which(name)


def need_kyverno() -> str:
    exe = _tool("KYVERNO_BIN", "kyverno")
    if not exe:
        pytest.skip("Kyverno CLI not found (set KYVERNO_BIN)")
    return exe


def restricted_pod(name: str, image: str, ns: str = "cp", annotations: dict | None = None,
                   pod_sc: dict | None = None, ctr_sc: dict | None = None, volumes: list | None = None,
                   **ctr_extra) -> dict:
    """A pod the policies admit, unless the arguments change it."""
    psc = {"runAsNonRoot": True, "runAsUser": 10001, "runAsGroup": 10001,
           "seccompProfile": {"type": "RuntimeDefault"}}
    psc.update(pod_sc or {})
    csc = {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}}
    csc.update(ctr_sc or {})
    ctr = {"name": "c", "image": image, "securityContext": csc,
           "resources": {"requests": {"cpu": "10m", "memory": "16Mi"}}}
    ctr.update(ctr_extra)
    spec = {"securityContext": {k: v for k, v in psc.items() if v is not None}, "containers": [ctr]}
    if volumes:
        spec["volumes"] = volumes
    meta = {"name": name, "namespace": ns}
    if annotations:
        meta["annotations"] = annotations
    return {"apiVersion": "v1", "kind": "Pod", "metadata": meta, "spec": spec}


def kyverno_results(resources: list[dict], mode: str = "Enforce", env: str = "staging",
                    policies: list[str] | None = None, values: dict | None = None,
                    username: str | None = None, items: list[dict] | None = None) -> dict[str, list[dict]]:
    """`kyverno apply` of the rendered policies (or items); results per resource name. policies: name prefixes."""
    exe = need_kyverno()
    items = items if items is not None else rendered(mode, env)
    if policies:
        items = [p for p in items if any(p["metadata"]["name"].startswith(n) for n in policies)]
    with tempfile.TemporaryDirectory() as d:
        pf, rf = Path(d, "policies.yaml"), Path(d, "resources.yaml")
        pf.write_text(yaml.safe_dump_all(items, sort_keys=False))
        rf.write_text(yaml.safe_dump_all(resources, sort_keys=False))
        args = [exe, "apply", str(pf), "-r", str(rf), "--policy-report", "--output-format", "json",
                "--crd-paths", str(ROOT / "tests/admission/pooler-crd.yaml")]
        if values:
            Path(d, "values.yaml").write_text(yaml.safe_dump({"apiVersion": "cli.kyverno.io/v1alpha1",
                                                               "kind": "Values", **values}))
            args += ["-f", str(Path(d, "values.yaml"))]
        if username:
            Path(d, "user.yaml").write_text(yaml.safe_dump({"apiVersion": "cli.kyverno.io/v1alpha1",
                                                             "kind": "UserInfo", "userInfo": {"username": username}}))
            args += ["-u", str(Path(d, "user.yaml"))]
        proc = subprocess.run(args, capture_output=True, text=True, timeout=600)
    out = proc.stdout
    start = out.find("{")
    if start < 0:
        pytest.fail(f"no JSON report from kyverno: {proc.stdout[-2000:]} {proc.stderr[-2000:]}")
    report, _ = json.JSONDecoder().raw_decode(out, start)
    res: dict[str, list[dict]] = {}
    for r in report.get("results") or []:
        res.setdefault(r["resources"][0]["name"], []).append(r)
    return res


def admitted(results: list[dict]) -> bool:
    """Enforce admits a resource when no rule fails or errors on it."""
    return not any(r["result"] in ("fail", "error") for r in results)


def summary(results: list[dict]) -> str:
    return "; ".join(f"{r['policy']}={r['result']}" for r in results if r["result"] != "skip")


def failed(results: list[dict], policy: str) -> bool:
    return any(r["policy"] == policy and r["result"] == "fail" for r in results)


def checks(results: list[dict], result: str) -> set[str]:
    """The checks (policies.strata/check) whose policies gave this result."""
    names = {p["metadata"]["name"]: p["metadata"]["annotations"]["policies.strata/check"] for p in rendered()}
    return {names.get(r["policy"], r["policy"]) for r in results if r["result"] == result}


def namespaces_condition(p: dict) -> str:
    """A policy's namespace matchCondition (the first): strata-namespaces, or the Poolers' cp-only."""
    c = p["spec"]["matchConditions"][0]
    assert c["name"] in ("strata-namespaces", "cp-only"), c["name"]
    return c["expression"]


# ---- 1. our ECR repositories under ECR's other hostnames were never signature-checked -------------------
# strata-verify-images matched only <acct>.dkr.ecr.<region>.amazonaws.com/cp-*/*, and require-digest
# exempted the same pattern. ECR also serves the registry as dkr.ecr-fips (FIPS) and dkr-ecr(-fips).on.aws
# (dual-stack), all authenticated by the nodes' credential provider: `<acct>.dkr.ecr-fips...cp-staging/
# control-plane@sha256:<unsigned>` ran in Enforce with no signature check.

ALIASES = [
    f"{ACCOUNT}.dkr.ecr-fips.{REGION}.amazonaws.com/{REPO}@{DIGEST2}",
    f"{ACCOUNT}.dkr-ecr.{REGION}.on.aws/{REPO}@{DIGEST2}",
    f"{ACCOUNT}.dkr-ecr-fips.{REGION}.on.aws/{REPO}@{DIGEST2}",
]


def _verified(image: str) -> bool:
    iv = by_name(rendered("Enforce", "staging"))["strata-verify-images"]
    return any(kyverno_wildcard(g["glob"], image) for g in iv["spec"]["matchImageReferences"]) \
        and bool(ours_regex(iv).match(image))


def test_canonical_hostname_is_verified():
    assert _verified(f"{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com/{REPO}@{DIGEST2}")


@pytest.mark.parametrize("image", ALIASES)
def test_ecr_endpoint_aliases_of_our_repository_are_signature_checked(image):
    assert _verified(image), f"{image} reaches our ECR repository but strata-verify-images never checks it"


def test_the_digest_exemption_and_the_allowlist_name_exactly_the_verified_registries():
    """An image exempt from require-digest, or allowed as ours, is one whose signature is checked."""
    for env in pol.ENVIRONMENTS:
        out = by_check(rendered("Enforce", env))
        refs = [g["glob"] for g in out["verify-control-plane-image"]["spec"]["matchImageReferences"]]
        want = pol.glob_regex(refs)
        # One expression for our registries everywhere: the signature check's own, and the digest
        # exemption's and the allowlist's (the other environment's registry is not allowed here).
        for check in ("verify-control-plane-image", "require-digest", "allowed-registries"):
            assert ours_regex(out[check]).pattern == want, (env, check)


def test_enforce_refuses_our_repository_through_the_fips_endpoint_unsigned():
    res = kyverno_results([restricted_pod("fips-alias", ALIASES[0])])["fips-alias"]
    assert not admitted(res), f"admitted without a signature check: {summary(res)}"


# ---- 2. no registry allowlist: any digest-pinned image from anywhere ran in cp ---------------------------
# The policies required a digest of a third-party image but never said which registries or
# repositories may run, so ghcr.io/anyone/anything@sha256:... was admitted in Enforce. The controller's
# service account may patch the PgBouncer Poolers, whose spec.template becomes pods in cp.

FOREIGN = f"ghcr.io/attacker/payload:1.0@{DIGEST1}"


def test_policies_declare_a_registry_allowlist():
    p = by_check(rendered("Enforce", "staging"))["allowed-registries"]
    e = cel(p)
    assert "variables.images.all(i, i.matches(" in e and "variables.thirdParty.exists(p, i.startsWith(p))" in e
    assert "excepted" not in e and "policies.strata/exception" not in e  # no exception skips it


def _allowed_third_party() -> list[str]:
    """The allowlist's prefixes (the CEL list thirdParty), as Kyverno-style globs: '<prefix>*'."""
    p = by_check(_source())["allowed-registries"]
    expr = next(v["expression"] for v in p["spec"]["variables"] if v["name"] == "thirdParty")
    return [prefix + "*" for prefix in re.findall(r"^\s*'([^']+)',?\s*$", expr, re.M)]


def _pinned_images() -> dict[str, str]:
    """Every third-party image deploy/ runs in the clusters the policies cover: {image: where}."""
    found = {}
    skip = {"deploy/ci"}  # the HA-02 kind cluster (no policies), and CI's docker runs
    for p in sorted((ROOT / "deploy").rglob("*.y*ml")):
        rel = p.relative_to(ROOT).as_posix()
        if any(rel.startswith(s) for s in skip):
            continue
        for line in p.read_text().splitlines():
            m = re.match(r"\s*(?:-\s*)?image:\s*[\"']?([^\s\"'#{]+)", line)
            if m and not re.fullmatch(r"__[A-Z_]+__", m.group(1)):
                found[m.group(1)] = rel
    for name, ref in re.findall(r'^([A-Z_]+_IMAGE)="\$\{[A-Z_]+:-([^}]+)\}"', DEPLOY, re.M):
        found[ref] = f"deploy.sh {name}"
    found[mail.MAILPIT_IMAGE] = "mail.py"
    found[mail.POSTFIX_IMAGE] = "mail.py"
    found[pg_endpoint.PGBOUNCER_IMAGE] = "pg_endpoint.py"
    return found


def test_the_allowlist_is_what_deploy_pins_and_nothing_more():
    allowed = _allowed_third_party()
    pinned = _pinned_images()
    assert len(pinned) >= 12
    for image, where in pinned.items():
        assert any(kyverno_wildcard(a, image) for a in allowed), f"{image} ({where}) would be refused"
    for a in allowed:
        assert any(kyverno_wildcard(a, i) for i in pinned), f"{a}: allowed, but deploy/ runs no such image"
        # A literal registry/repository, then a tag: the wildcard can't reach another repository.
        assert re.fullmatch(r"[a-z0-9][a-z0-9./_-]*:\*", a), a
    # The registries we don't trust by name are not in it.
    for image in (FOREIGN, f"docker.io/library/busybox:1@{DIGEST1}", f"ghcr.io/cloudnative-pg-evil/x:1@{DIGEST1}",
                  f"evil.example/ghcr.io/cloudnative-pg/postgresql:17@{DIGEST1}", f"valkey/valkey-evil:1@{DIGEST1}"):
        assert not any(kyverno_wildcard(a, image) for a in allowed), image


def test_enforce_refuses_a_foreign_image_pinned_by_digest():
    res = kyverno_results([restricted_pod("foreign", FOREIGN)])["foreign"]
    assert not admitted(res), f"a foreign image by digest is admitted in cp: {summary(res)}"
    assert failed(res, "strata-image-references-allowed-registries"), summary(res)


def test_the_controller_may_only_get_and_patch_the_named_poolers():
    role = (ROOT / "deploy/helm/control-plane/templates/rbac-pg-endpoint.yaml").read_text().split("---")[0]
    assert role.count("- apiGroups:") == 1 and 'resources: ["poolers"]' in role
    assert 'verbs: ["get", "patch"]' in role and "resourceNames:" in role


def _poolers() -> list[dict]:
    out = []
    for o in pg_endpoint.manifests("staging", None, ["10.0.0.0/8"], read=True):
        if o["kind"] == "Pooler":
            o["metadata"]["namespace"] = "cp"
            out.append(o)
    return out


def test_the_pooler_policy_names_the_pgbouncer_pin():
    out = by_check(rendered("Enforce", "staging"))
    p = out["pooler-pod-template"]
    assert pol.PGBOUNCER_PLACEHOLDER not in json.dumps(p) and pg_endpoint.PGBOUNCER_IMAGE in json.dumps(p)
    rr = p["spec"]["matchConstraints"]["resourceRules"][0]
    assert rr["apiGroups"] == ["postgresql.cnpg.io"] and rr["resources"] == ["poolers"]
    assert rr["operations"] == ["CREATE", "UPDATE"]
    hba = out["controller-changes-pg-hba-only"]["spec"]
    assert {c["name"]: c["expression"] for c in hba["matchConditions"]}["a-cp-service-account"] == \
        "request.userInfo.username.startsWith('system:serviceaccount:cp:')"
    assert hba["matchConstraints"]["resourceRules"][0]["operations"] == ["UPDATE"]
    try:
        pol.render(_source(), "Enforce", "staging", pgbouncer="ghcr.io/cloudnative-pg/pgbouncer:1.26.1")
    except SystemExit:
        pass
    else:
        raise AssertionError("rendered with a PgBouncer image by tag")


def _pooler_variants() -> dict[str, dict]:
    good = _poolers()[0]
    out = {"good": good}

    def variant(name, change):
        v = copy.deepcopy(good)
        v["metadata"]["name"] = name
        change(v["spec"]["template"])
        out[name] = v
    variant("other-image", lambda t: t["spec"]["containers"][0].update(image=f"ghcr.io/cloudnative-pg/pgbouncer:1.24.1@{DIGEST1}"))
    variant("foreign-image", lambda t: t["spec"]["containers"][0].update(image=FOREIGN))
    variant("no-image", lambda t: t["spec"]["containers"][0].pop("image"))
    variant("command", lambda t: t["spec"]["containers"][0].update(command=["sh", "-c", "id"]))
    variant("env", lambda t: t["spec"]["containers"][0].update(env=[{"name": "LD_PRELOAD", "value": "/x.so"}]))
    variant("sidecar", lambda t: t["spec"]["containers"].append({"name": "side", "image": pg_endpoint.PGBOUNCER_IMAGE}))
    variant("init-image", lambda t: t["spec"]["initContainers"][0].update(image=FOREIGN))
    variant("secret-volume", lambda t: t["spec"].update(volumes=[{"name": "s", "secret": {"secretName": "cp-secrets"}}]))
    variant("service-account", lambda t: t["spec"].update(serviceAccountName="cp-control-plane"))
    variant("exception", lambda t: t["metadata"].update(annotations={
        "policies.strata/exception": "run-as-non-root,added-capabilities",
        "policies.strata/exception-reason": "a reason long enough to count"}))
    variant("label", lambda t: t["metadata"]["labels"].update({"app.kubernetes.io/name": "control-plane"}))
    return out


def test_every_pooler_deploy_writes_is_admitted_and_nothing_else():
    variants = _pooler_variants()
    res = kyverno_results(list(variants.values()) + _poolers()[1:], policies=["strata-poolers"])
    for p in _poolers():
        assert admitted(res[p["metadata"]["name"]]), (p["metadata"]["name"], summary(res[p["metadata"]["name"]]))
    for name in variants:
        if name != "good":
            assert not admitted(res[name]), f"a Pooler template with {name} is admitted: {summary(res[name])}"


def _cel_literal(o) -> str:
    """A JSON value as a CEL literal: maps and lists of mixed types need each value as dyn()."""
    if isinstance(o, dict):
        return "{" + ", ".join(f"{json.dumps(k)}: dyn({_cel_literal(v)})" for k, v in o.items()) + "}"
    if isinstance(o, list):
        return "[" + ", ".join(f"dyn({_cel_literal(v)})" for v in o) + "]"
    return json.dumps(o)


def _with_old_object(policy: dict, old: dict) -> dict:
    """The policy, judging a CREATE as if it were an UPDATE from `old`: the Kyverno CLI's UPDATE
    passes the object itself as oldObject, so a change can't be shown to it. oldObject becomes a
    variable holding `old` as a literal (JSON is CEL), and the expressions are Kyverno's own."""
    p = copy.deepcopy(policy)
    spec = p["spec"]
    spec["matchConstraints"]["resourceRules"][0]["operations"] = ["CREATE"]
    spec["variables"] = [{"name": "old", "expression": _cel_literal(old)}] + [
        {**v, "expression": v["expression"].replace("oldObject", "variables.old")} for v in spec.get("variables", [])]
    spec["validations"] = [{**v, "expression": v["expression"].replace("oldObject", "variables.old")}
                           for v in spec["validations"]]
    assert "oldObject" not in json.dumps(spec)
    return p


def test_a_service_account_in_cp_changes_only_the_poolers_pg_hba():
    good = _poolers()[0]
    good["metadata"]["annotations"] = {"cnpg.io/reconciliationLoop": "enabled"}
    old = copy.deepcopy(good)
    old["spec"]["pgbouncer"]["pg_hba"] = ["host all all 0.0.0.0/0 reject"]
    cases = {"pg-hba": good}

    def case(name, change):
        v = copy.deepcopy(good)
        change(v)
        cases[name] = v
    case("instances", lambda v: v["spec"].update(instances=5))
    case("type", lambda v: v["spec"].update(type="rw" if v["spec"]["type"] != "rw" else "ro"))
    case("source-ranges", lambda v: v["spec"]["serviceTemplate"]["spec"].update(loadBalancerSourceRanges=["0.0.0.0/0"]))
    case("pool-mode", lambda v: v["spec"]["pgbouncer"].update(poolMode="session"))
    case("auth-query", lambda v: v["spec"]["pgbouncer"].update(authQuery="SELECT usename, passwd FROM pg_shadow WHERE usename=$1"))
    case("new-pgbouncer-key", lambda v: v["spec"]["pgbouncer"].update(parameters={"auth_type": "trust"}))
    case("removed-key", lambda v: v["spec"].pop("serviceTemplate"))
    case("annotation", lambda v: v["metadata"].update(annotations={"cnpg.io/reconciliationLoop": "disabled"}))
    case("label", lambda v: v["metadata"].setdefault("labels", {}).update({"x": "y"}))
    for name, v in cases.items():
        v["metadata"]["name"] = f"engine-pooler-{name}"
    policy = by_check(rendered("Enforce", "staging"))["controller-changes-pg-hba-only"]
    items = [_with_old_object(policy, old)]
    res = kyverno_results(list(cases.values()), items=items, username="system:serviceaccount:cp:cp-control-plane")
    assert not failed(res["engine-pooler-pg-hba"], policy["metadata"]["name"]), summary(res["engine-pooler-pg-hba"])
    assert any(r["result"] == "pass" for r in res["engine-pooler-pg-hba"]), summary(res["engine-pooler-pg-hba"])
    for name in cases:
        if name != "pg-hba":
            got = res[f"engine-pooler-{name}"]
            assert failed(got, policy["metadata"]["name"]), f"the controller's service account changed {name}: {summary(got)}"
    # deploy.sh (the deploy role, not a service account) may change the rest: the policy doesn't match it.
    res = kyverno_results([cases["instances"]], items=items,
                          username="arn:aws:sts::123456789012:assumed-role/cp-deploy/session")
    assert admitted(res.get("engine-pooler-instances", [])), summary(res.get("engine-pooler-instances", []))
    assert not any(r["result"] == "pass" for r in res.get("engine-pooler-instances", []))  # not judged at all


# ---- 3. staging signed whatever the tag pointed to, not the image it built -------------------------------
# The image job skipped the build when the tag existed, and sign_images signed each region's
# tag-resolved digest with provenance claiming this run built it: a tag pushed first by anyone with
# ecr:PutImage was signed as staging.yml@main.

def _job(text: str, name: str) -> str:
    m = re.search(rf"^  {name}:\n(.*?)(?=^  [a-z][a-z0-9_-]*:\n|\Z)", text, re.S | re.M)
    assert m, name
    return m.group(1)


def _steps(job: str) -> list[str]:
    return re.split(r"\n(?=      - )", job)


def test_the_sign_step_signs_the_digest_this_job_pushed():
    sign_line = next(line for line in STAGING.splitlines() if "deploy.sh sign" in line)
    assert re.search(r"digest", sign_line), (
        f"the sign step passes only a tag, so it signs whatever ECR holds under it: {sign_line.strip()}")
    assert '--image "${{ steps.push.outputs.tag }}@${{ steps.push.outputs.digest }}"' in sign_line
    push = next(s for s in _steps(_job(STAGING, "image")) if "id: push" in s)
    # The digest comes from this run's own push, and the tag in ECR must name it.
    assert 'docker push "$repo:$tag" | tee "$RUNNER_TEMP/push.log"' in push
    assert re.search(r'digest="\$\(sed -n .*digest: .*push\.log', push)
    assert '[ "$(ecr_digest)" = "$digest" ] ||' in push
    assert 'echo "digest=$digest" >> "$GITHUB_OUTPUT"' in push and 'echo "image=$repo@$digest"' in push


def test_an_existing_tag_is_not_signed_without_being_verified():
    steps = _steps(_job(STAGING, "image"))
    push = next(s for s in steps if "id: push" in s)
    assert "already pushed" not in push and 'echo "existing=true"' in push
    check = [i for i, s in enumerate(steps) if "if: steps.push.outputs.existing == 'true'" in s]
    sign = next(i for i, s in enumerate(steps) if "deploy.sh sign" in s)
    assert len(check) == 1 and check[0] < sign
    body = steps[check[0]]
    assert 'cosign verify "${oidc[@]}" "$ref"' in body and "|| refuse" in body
    assert "cosign verify-attestation" in body and "--type slsaprovenance1" in body
    assert 'id="${GITHUB_SERVER_URL}/${GITHUB_WORKFLOW_REF}"' in body
    assert '[ "$commit" = "$GITHUB_SHA" ] || refuse' in body  # built from this commit, by this workflow
    installer = next(i for i, s in enumerate(steps) if "sigstore/cosign-installer@" in s)
    assert installer < check[0]


def test_sign_images_refuses_a_region_whose_tag_resolves_to_another_digest():
    body = _function("sign_images")
    assert re.search(r'"\$digest"\s*!=\s*"\$\{?\w+\}?"|"\$\{?\w+\}?"\s*!=\s*"\$digest"', body), (
        "sign_images signs each region's tag-resolved digest without comparing it to the built one")


def _run_sign_images(tmp_path, ref: str, digests: dict[str, str]) -> subprocess.CompletedProcess:
    """sign_images with AWS, docker and sign_image.sh faked: each region's tag resolves to digests[region]."""
    bin_ = tmp_path / "bin"
    bin_.mkdir(exist_ok=True)
    (bin_ / "aws").write_text(
        "#!/usr/bin/env bash\n"
        "case \"$*\" in\n"
        "  *get-caller-identity*) echo 123456789012 ;;\n"
        "  *get-login-password*) echo pw ;;\n"
        + "".join(f"  *describe-images*--region\\ {r}\\ *) echo {d} ;;\n" for r, d in digests.items())
        + "esac\n")
    (bin_ / "docker").write_text("#!/usr/bin/env bash\ncat >/dev/null\n")
    ci = tmp_path / "deploy/ci"
    ci.mkdir(parents=True, exist_ok=True)
    (ci / "sign_image.sh").write_text(f"echo \"$1\" >> {tmp_path}/signed\n")
    for f in ("aws", "docker"):
        (bin_ / f).chmod(0o755)
    script = ('log() { echo "$*"; }\ndie() { echo "$*" >&2; exit 1; }\n'
              "load_config() { :; }\ncfg() { echo cp-staging/control-plane; }\n"
              "region_of() { [ \"$1\" = primary ] && echo us-east-1 || echo us-east-2; }\n"
              "seq() { echo 1; }\nsleep() { :; }\n"
              + _function("sign_images") + f'ROOT={tmp_path}\nsign_images "$1"\n')
    return subprocess.run(["bash", "-c", script, "sign", ref], capture_output=True, text=True,
                          env={"PATH": f"{bin_}:/usr/bin:/bin"})


def test_sign_images_signs_only_the_pushed_digest_in_both_regions(tmp_path):
    good = DIGEST1
    r = _run_sign_images(tmp_path, f"0123456789ab@{good}", {"us-east-1": good, "us-east-2": good})
    assert r.returncode == 0, r.stderr
    signed = (tmp_path / "signed").read_text().split()
    assert signed == [f"123456789012.dkr.ecr.us-east-1.amazonaws.com/cp-staging/control-plane@{good}",
                      f"123456789012.dkr.ecr.us-east-2.amazonaws.com/cp-staging/control-plane@{good}"]
    (tmp_path / "signed").unlink()
    # The recovery region's tag was pushed by someone else first: nothing there is signed.
    r = _run_sign_images(tmp_path, f"0123456789ab@{good}", {"us-east-1": good, "us-east-2": DIGEST2})
    assert r.returncode != 0 and "not the image the workflow pushed" in r.stderr
    assert (tmp_path / "signed").read_text().split() == [
        f"123456789012.dkr.ecr.us-east-1.amazonaws.com/cp-staging/control-plane@{good}"]
    # A tag alone is refused: it says nothing about what was built.
    for ref in ("0123456789ab", f"0123456789ab@sha256:{'1' * 10}", f"@{good}"):
        r = _run_sign_images(tmp_path, ref, {"us-east-1": good})
        assert r.returncode != 0 and "not a tag alone" in r.stderr, ref


def test_only_the_jobs_that_assume_the_deploy_role_get_an_oidc_token():
    wf = yaml.safe_load(STAGING)
    assert wf["permissions"] == {"contents": "read"}  # no id-token for the whole workflow
    for name, job in wf["jobs"].items():
        if "aws-actions/configure-aws-credentials" in json.dumps(job):  # GitHub OIDC -> the deploy role
            assert job["permissions"] == {"contents": "read", "id-token": "write"}, name
        else:
            assert job.get("permissions") in (None, {"contents": "read"}), name
    # Only the image job signs.
    for name, job in wf["jobs"].items():
        if name != "image":
            assert "cosign" not in json.dumps(job) and "deploy.sh sign" not in json.dumps(job), name


# ---- 4. the kube-system rules never ran -----------------------------------------------------------------
# Every policy's rules listed kube-system (our labelled installers), but the matchConditions admitted
# only cp, cp-* and cnpg-system, and Kyverno applies them to the background scan too: the privileged
# gVisor installer was never evaluated.

@pytest.mark.parametrize("mode", ["Audit", "Enforce"])
def test_policies_that_name_kube_system_can_evaluate_it(mode):
    for p in rendered(mode, "staging"):
        name, cond = p["metadata"]["name"], namespaces_condition(p)
        if name.startswith("strata-poolers"):
            assert cond == "request.namespace == 'cp'", name
            continue
        for ns in ("cp", "cp-monitoring", "cnpg-system", "external-secrets"):
            assert _cel_admits(cond, ns), (name, ns)
        assert not any(_cel_admits(cond, other) for other in ("kyverno", "default")), name
        # kube-system: every check but the signature's (Kyverno's webhooks are never sent it; the
        # background scan judges our labelled installers there, and only those).
        assert _cel_admits(cond, "kube-system") == (name != "strata-verify-images"), name
        if _cel_admits(cond, "kube-system"):
            assert "policies.strata/managed" in p["spec"]["matchConditions"][1]["expression"], name


def test_kyverno_never_sends_kube_system_to_the_webhooks():
    v = yaml.safe_load((ROOT / "deploy/aws/policies/kyverno-values.yaml").read_text())
    sel = v["config"]["webhooks"]["namespaceSelector"]["matchExpressions"][0]
    assert sel["operator"] == "NotIn" and "kube-system" in sel["values"]


def test_the_gvisor_installer_passes_in_kube_system():
    docs = [d for d in yaml.safe_load_all((ROOT / "deploy/aws/k8s/gvisor.yaml").read_text()) if d]
    ds = next(d for d in docs if d["kind"] == "DaemonSet")
    pod = _pod_of(ds, "kube-system")
    res = kyverno_results([pod], policies=["strata-image-references", "strata-resource-requests", "strata-pod-security"])
    got = res[pod["metadata"]["name"]]
    assert admitted(got), summary(got)
    # Checked, not skipped: its exceptions apply, the rest pass.
    assert checks(got, "pass") >= {"allowed-registries", "seccomp", "allowed-capabilities", "volume-types",
                                   "read-only-root-fs"}
    # Without its label it is not ours, and nothing judges it.
    unlabelled = copy.deepcopy(pod)
    unlabelled["metadata"]["name"] = "unlabelled"
    del unlabelled["metadata"]["labels"]["policies.strata/managed"]
    unlabelled["spec"]["containers"][0]["image"] = FOREIGN
    res = kyverno_results([unlabelled], policies=["strata-image-references", "strata-pod-security"])
    assert all(r["result"] == "skip" for r in res.get("unlabelled", [])), summary(res.get("unlabelled", []))


# ---- 5. a self-written exception added any capability ----------------------------------------------------
# drop-all-capabilities and added-capabilities are exceptable by two annotations on the pod itself, so
# whoever shapes a pod template (a Deployment, a Job, a Pooler's spec.template) ran root with SYS_ADMIN,
# SYS_MODULE, SYS_PTRACE, NET_ADMIN, BPF in cp: privileged in all but the flag.

DANGEROUS = ["SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "NET_ADMIN", "BPF", "SYS_RAWIO", "DAC_READ_SEARCH"]
WHY = {"policies.strata/exception": "drop-all-capabilities,added-capabilities,run-as-non-root,no-privilege-escalation",
       "policies.strata/exception-reason": "needs a few capabilities for its work, reviewed"}
POSTFIX_CAPS = ["CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "SETGID", "SETUID", "NET_BIND_SERVICE", "SYS_CHROOT"]


def test_a_non_exceptable_rule_refuses_dangerous_capabilities():
    e = cel(by_check(rendered("Enforce", "staging"))["allowed-capabilities"])
    assert "excepted" not in e and "policies.strata/exception" not in e
    allowed = re.findall(r"'([A-Z_]+)'", re.search(r"a in \[([^\]]*)\]", e).group(1))
    assert sorted(allowed) == sorted(POSTFIX_CAPS)  # NET_BIND_SERVICE and what Postfix needs, no more
    assert not set(DANGEROUS) & set(allowed)
    assert "allowed-capabilities" in pol.NON_EXCEPTABLE and "allowed-capabilities" not in pol.EXCEPTABLE


def test_postfix_adds_only_allowed_capabilities():
    pod, ctr = mail._pod_security(root=True)
    assert set(ctr["capabilities"]["add"]) <= set(POSTFIX_CAPS)


def test_enforce_refuses_sys_admin_even_with_an_exception():
    pods = [restricted_pod(f"cap-{n}", f"ghcr.io/cloudnative-pg/pgbouncer:1.24.1@{DIGEST1}",
                           annotations=WHY, pod_sc={"runAsNonRoot": False, "runAsUser": 0},
                           ctr_sc={"allowPrivilegeEscalation": True, "capabilities": {"add": [c]}})
            for n, c in enumerate(DANGEROUS + ["ALL", "sys_admin", "CAP_SYS_ADMIN"])]
    res = kyverno_results(pods)
    for p in pods:
        got = res[p["metadata"]["name"]]
        assert not admitted(got), f"{p['metadata']['name']} admitted in cp with a self-written exception: {summary(got)}"
        assert checks(got, "fail") == {"allowed-capabilities"}, summary(got)


# ---- 6. strata-pod-security was not the restricted profile -----------------------------------------------
# No check of seccomp (Unconfined passed), procMount (Unmasked passed), AppArmor (Unconfined passed),
# sysctls (any passed), volume types (nfs, iscsi, ... passed) or Windows host processes.

IMG = f"ghcr.io/cloudnative-pg/pgbouncer:1.24.1@{DIGEST1}"
CASES = {
    "seccomp-unconfined": dict(pod_sc={"seccompProfile": {"type": "Unconfined"}}),
    "seccomp-unset": dict(pod_sc={"seccompProfile": None}),
    "seccomp-container-unconfined": dict(ctr_sc={"seccompProfile": {"type": "Unconfined"}}),
    "proc-unmasked": dict(ctr_sc={"procMount": "Unmasked"}),
    "apparmor-unconfined": dict(pod_sc={"appArmorProfile": {"type": "Unconfined"}}),
    "apparmor-container-unconfined": dict(ctr_sc={"appArmorProfile": {"type": "Unconfined"}}),
    "apparmor-annotation-unconfined": dict(annotations={"container.apparmor.security.beta.kubernetes.io/c": "unconfined"}),
    "unsafe-sysctl": dict(pod_sc={"sysctls": [{"name": "kernel.msgmax", "value": "65536"}]}),
    "nfs-volume": dict(volumes=[{"name": "n", "nfs": {"server": "10.0.0.10", "path": "/"}}],
                       volumeMounts=[{"name": "n", "mountPath": "/mnt"}]),
    "iscsi-volume": dict(volumes=[{"name": "i", "iscsi": {"targetPortal": "10.0.0.10:3260",
                                                          "iqn": "iqn.2001-04.com.example:storage", "lun": 0}}]),
    "csi-volume": dict(volumes=[{"name": "c", "csi": {"driver": "example.csi.driver"}}]),
    "host-process": dict(pod_sc={"windowsOptions": {"hostProcess": True}}),
    "host-process-container": dict(ctr_sc={"windowsOptions": {"hostProcess": True}}),
}
FINE = {
    "seccomp-on-every-container": dict(pod_sc={"seccompProfile": None}, ctr_sc={"seccompProfile": {"type": "RuntimeDefault"}}),
    "seccomp-localhost": dict(pod_sc={"seccompProfile": {"type": "Localhost", "localhostProfile": "p.json"}}),
    "apparmor-runtime-default": dict(pod_sc={"appArmorProfile": {"type": "RuntimeDefault"}},
                                     annotations={"container.apparmor.security.beta.kubernetes.io/c": "runtime/default"}),
    "safe-sysctl": dict(pod_sc={"sysctls": [{"name": "net.ipv4.ip_unprivileged_port_start", "value": "0"}]}),
    "usual-volumes": dict(volumes=[{"name": "a", "emptyDir": {}}, {"name": "b", "configMap": {"name": "x"}},
                                   {"name": "c", "secret": {"secretName": "x"}}, {"name": "d", "projected": {"sources": []}},
                                   {"name": "e", "persistentVolumeClaim": {"claimName": "x"}},
                                   {"name": "f", "downwardAPI": {"items": []}}]),
}


@pytest.fixture(scope="module")
def restricted_results():
    pods = [restricted_pod(name, IMG, **kw) for name, kw in {**CASES, **FINE}.items()]
    return kyverno_results(pods)


@pytest.mark.parametrize("case", list(CASES))
def test_enforce_refuses_what_restricted_refuses(restricted_results, case):
    res = restricted_results[case]
    assert not admitted(res), f"{case} admitted in cp in Enforce: {summary(res)}"


@pytest.mark.parametrize("case", list(FINE))
def test_enforce_admits_what_restricted_admits(restricted_results, case):
    res = restricted_results[case]
    assert admitted(res), f"{case} refused: {summary(res)}"


@pytest.mark.parametrize("field", ["seccompProfile", "procMount", "appArmorProfile", "sysctls", "nfs", "hostProcess"])
def test_pod_security_mentions_each_restricted_field(field):
    text = json.dumps([p["spec"] for p in rendered("Enforce", "staging") if p["metadata"]["name"].startswith("strata-pod-security-")])
    if field == "nfs":  # a volume-type allowlist names the allowed types instead
        assert "persistentVolumeClaim" in text, "only hostPath volumes are refused"
    else:
        assert field in text, f"strata-pod-security never checks {field}"


def test_the_restricted_rules_take_no_exception():
    r = {c: p for c, p in by_check(_source()).items() if p["metadata"]["name"].startswith("strata-pod-security-")}
    assert set(r) == {*pol.EXCEPTABLE, *pol.NON_EXCEPTABLE, "exception-has-reason"}
    for name in pol.NON_EXCEPTABLE:
        assert "excepted" not in cel(r[name]) and "policies.strata/exception" not in cel(r[name]), name


# ---- 7. ephemeral containers skipped every pod-security check --------------------------------------------
# `kubectl debug --profile=sysadmin` added a privileged root container to a running API pod.

def test_pod_security_checks_ephemeral_containers():
    missing = []
    for p in rendered("Enforce", "staging"):
        name, spec = p["metadata"]["name"], p["spec"]
        if name.startswith("strata-poolers"):
            continue
        # kubectl debug adds them through pods/ephemeralcontainers: matched, and judged.
        assert "pods/ephemeralcontainers" in spec["matchConstraints"]["resourceRules"][0]["resources"], name
        if "variables.containers" in cel(p) and "ephemeralContainers" not in cel(p):
            missing.append(name)
    assert not missing, f"checks that never look at ephemeral containers: {missing}"


def test_enforce_refuses_a_privileged_ephemeral_container():
    pod = restricted_pod("debugged", f"ghcr.io/cloudnative-pg/pgbouncer:1.24.1@{DIGEST1}")
    pod["spec"]["ephemeralContainers"] = [{
        "name": "debugger", "image": f"ghcr.io/cloudnative-pg/pgbouncer:1.24.1@{DIGEST1}", "targetContainerName": "c",
        "securityContext": {"privileged": True, "runAsUser": 0, "runAsNonRoot": False,
                            "allowPrivilegeEscalation": True, "capabilities": {"add": ["SYS_ADMIN"]}}}]
    res = kyverno_results([pod])["debugged"]
    assert not admitted(res), f"a privileged root ephemeral container is admitted: {summary(res)}"
    assert {"privileged", "run-as-non-root", "allowed-capabilities"} <= checks(res, "fail"), summary(res)


# ---- 8. the image we sign was built from a base image by tag ---------------------------------------------

def test_every_base_image_is_pinned_by_digest():
    froms = [line.split()[1] for line in (ROOT / "Dockerfile").read_text().splitlines() if line.startswith("FROM ")]
    assert froms
    unpinned = [f for f in froms if not re.search(r"@sha256:[0-9a-f]{64}$", f)]
    assert not unpinned, f"base images by tag only: {unpinned}"
    for f in froms:  # tag kept for reading (and Renovate's pinDigests to follow it)
        assert re.fullmatch(r"[a-z0-9./_-]+:[\w.-]+@sha256:[0-9a-f]{64}", f), f
    renovate = json.loads((ROOT / "renovate.json").read_text())
    assert renovate["pinDigests"] is True and "dockerfile" in renovate["enabledManagers"]


# ---- 9. external-secrets, which holds the role that reads cp-secrets, was out of scope -------------------

def test_external_secrets_is_in_scope():
    for p in rendered("Enforce", "staging"):
        if p["metadata"]["name"].startswith("strata-poolers"):
            continue
        assert _cel_admits(namespaces_condition(p), "external-secrets"), p["metadata"]["name"]


def test_the_external_secrets_operator_requests_resources_and_is_pinned():
    v = yaml.safe_load((ROOT / "deploy/aws/policies/external-secrets-values.yaml").read_text())
    for part in (v, v["webhook"], v["certController"]):
        assert part["resources"]["requests"]["cpu"] and part["resources"]["requests"]["memory"]
    body = _function("external_secrets_operator")
    assert '-f "$HERE/policies/external-secrets-values.yaml"' in body
    for c in ("image", "webhook.image", "certController.image"):
        assert f'{c}.repository="${{ESO_IMAGE%%:*}}"' in body and f'{c}.tag="${{ESO_IMAGE#*:}}"' in body
    eso = re.search(r'^ESO_IMAGE="\$\{ESO_IMAGE:-([^}]+)\}"', DEPLOY, re.M).group(1)
    assert any(kyverno_wildcard(a, eso) for a in _allowed_third_party())


def test_eso_pods_as_the_chart_writes_them_are_admitted():
    """The chart's pod spec for its three Deployments (2.15.0, rendered as deploy.sh installs it):
    non-root uid 1000, read-only, drop ALL, RuntimeDefault, plus the requests from the values file."""
    v = yaml.safe_load((ROOT / "deploy/aws/policies/external-secrets-values.yaml").read_text())
    eso = re.search(r'^ESO_IMAGE="\$\{ESO_IMAGE:-([^}]+)\}"', DEPLOY, re.M).group(1)
    sc = {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}, "readOnlyRootFilesystem": True,
          "runAsNonRoot": True, "runAsUser": 1000, "seccompProfile": {"type": "RuntimeDefault"}}
    pods = []
    for name, res, vols in (("external-secrets", v["resources"], []),
                            ("external-secrets-webhook", v["webhook"]["resources"],
                             [{"name": "certs", "secret": {"secretName": "external-secrets-webhook"}}]),
                            ("external-secrets-cert-controller", v["certController"]["resources"], [])):
        spec = {"containers": [{"name": name, "image": eso, "securityContext": sc, "resources": res}]}
        if vols:
            spec["volumes"] = vols
        pods.append({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": "external-secrets"},
                     "spec": spec})
    res = kyverno_results(pods, policies=["strata-image-references", "strata-resource-requests", "strata-pod-security"])
    for p in pods:
        assert admitted(res[p["metadata"]["name"]]), (p["metadata"]["name"], summary(res[p["metadata"]["name"]]))


# ---- the in-cluster self-test refuses what no exception allows -------------------------------------------

def test_the_selftest_tries_a_foreign_registry_sys_admin_and_no_seccomp():
    body = _function("policies_selftest")
    assert 'policy_try strata-image-references "an image from a registry deploy/ doesn\'t pin, by digest"' in body
    assert 'policy_try strata-pod-security "SYS_ADMIN, with an exception and its reason"' in body
    assert 'policy_try strata-pod-security "seccomp Unconfined"' in body
    # The overrides those lines build are what they say (restricted_pod, then sed).
    fn = _function("restricted_pod")
    notes = '{"policies.strata/exception":"added-capabilities","policies.strata/exception-reason":"the self-test: no exception adds SYS_ADMIN"}'
    r = subprocess.run(["bash", "-c", fn + f"restricted_pod x 10001 '{notes}'"
                        + """ | sed 's/"drop":\\["ALL"\\]/"drop":["ALL"],"add":["SYS_ADMIN"]/'"""],
                       capture_output=True, text=True)
    pod = json.loads(r.stdout)
    assert pod["spec"]["containers"][0]["securityContext"]["capabilities"] == {"drop": ["ALL"], "add": ["SYS_ADMIN"]}
    assert pod["metadata"]["annotations"]["policies.strata/exception"] == "added-capabilities"
    r = subprocess.run(["bash", "-c", fn + """restricted_pod x | sed 's/"RuntimeDefault"/"Unconfined"/'"""],
                       capture_output=True, text=True)
    assert json.loads(r.stdout)["spec"]["securityContext"]["seccompProfile"] == {"type": "Unconfined"}
    m = re.search(r'"registry\.invalid/selftest/not-allowed:1@sha256:\$\(printf \'0%\.0s\' \$\(seq 64\)\)"', body)
    assert m and not any(kyverno_wildcard(a, "registry.invalid/selftest/not-allowed:1@sha256:" + "0" * 64)
                         for a in _allowed_third_party() + pol.OURS)


# ---- every workload deploy/ runs passes, in Enforce, in both environments ---------------------------------

FILL = {"__PULL__": "IfNotPresent", "__CACHE_MEMORY_REQUEST__": "256Mi", "__CACHE_MEMORY_LIMIT__": "512Mi",
        "__CACHE_STORAGE_CLASS__": "gp3", "__CACHE_STORAGE_SIZE__": "1Gi", "__CACHE_PROXY_REPLICAS__": "2",
        "__NAME__": "cp-capacity-step", "__DEADLINE__": "600", "__CMD__": '"python"', "__CPU__": "500m",
        "__API_REPLICAS__": "2", "__WORKERS__": "2", "__SUSPEND__": "false", "__CP_NAMESPACE__": "cp"}
CONTROLLERS = ("Deployment", "StatefulSet", "DaemonSet", "Job", "ReplicaSet")


def _pod_of(obj: dict, default_ns: str) -> dict:
    kind, meta = obj["kind"], obj["metadata"]
    if kind == "Pod":
        tpl = {"metadata": meta, "spec": obj["spec"]}
    elif kind == "CronJob":
        tpl = obj["spec"]["jobTemplate"]["spec"]["template"]
    else:
        tpl = obj["spec"]["template"]
    tmeta = tpl.get("metadata") or {}
    return {"apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": f"{kind.lower()}-{meta['name']}", "namespace": meta.get("namespace") or default_ns,
                         "labels": dict(tmeta.get("labels") or {}), "annotations": dict(tmeta.get("annotations") or {})},
            "spec": copy.deepcopy(tpl["spec"])}


def _manifest_pods(env: str) -> list[dict]:
    ours = OUR_STAGING_IMAGE if env == "staging" else OUR_REHEARSAL_IMAGE
    engine = re.search(r'^ENGINE_IMAGE="\$\{ENGINE_IMAGE:-([^}]+)\}"', DEPLOY, re.M).group(1)
    pods = []
    files = sorted((ROOT / "deploy/aws/k8s").glob("*.yaml")) + sorted((ROOT / "deploy/monitoring/k8s").glob("*.yaml"))
    for f in files:
        text = f.read_text().replace("__IMAGE__", ours).replace("__ENGINE_IMAGE__", engine)
        for k, v in FILL.items():
            text = text.replace(k, v)
        text = re.sub(r"__[A-Z0-9_]+__", "x", text)
        ns = "cp-capacity" if f.name.startswith("capacity") else "cp"
        for doc in yaml.safe_load_all(text):
            if doc and doc.get("kind") in (*CONTROLLERS, "Pod", "CronJob"):
                pods.append(_pod_of(doc, ns))
    return pods


def _python_pods() -> list[dict]:
    pods = []
    cfg = {"environment": "staging", "regions": {"primary": {"region": "us-east-1", "vpc_cidr": "10.10.0.0/16"}},
           "mail": {"domain": "strata.example.com", "from": "Strata <no-reply@strata.example.com>",
                    "hostname": "smtp.strata.example.com",
                    "ses": {"enabled": True, "region": "us-east-1", "endpoint": "email-smtp.us-east-1.amazonaws.com",
                            "secret_name": "cp-staging/mail-ses-smtp"},
                    "direct": {"enabled": True, "secret_name": "cp-staging/mail-dkim", "selector": "strata"}}}
    for mode in ("capture", "relay", "direct"):
        r = mail.render(cfg, "primary", mode)
        for o in r["objects"]:
            if o["kind"] == "Deployment":
                p = _pod_of(o, mail.NS)
                p["metadata"]["name"] += f"-{mode}"
                pods.append(p)
    operator = re.search(r'^CNPG_OPERATOR_IMAGE="\$\{CNPG_OPERATOR_IMAGE:-([^}]+)\}"', DEPLOY, re.M).group(1)
    for pooler in _poolers():
        # What CloudNativePG makes of the template (pg_endpoint.py: its own securityContext, an emptyDir
        # and the cluster's certificates as secrets, the operator's image for bootstrap-controller).
        tpl = copy.deepcopy(pooler["spec"]["template"])
        spec = tpl["spec"]
        spec["initContainers"][0]["image"] = operator
        for c in spec["containers"] + spec["initContainers"]:
            c["securityContext"]["runAsNonRoot"] = True
        spec["volumes"] = [{"name": "scratch-data", "emptyDir": {}}, {"name": "ca", "secret": {"secretName": "engine-ca"}},
                           {"name": "server-tls", "secret": {"secretName": "engine-server"}}]
        pods.append({"apiVersion": "v1", "kind": "Pod",
                     "metadata": {"name": f"pod-{pooler['metadata']['name']}", "namespace": "cp",
                                  "labels": tpl["metadata"]["labels"]}, "spec": spec})
    return pods


def _chart_pods(env: str) -> list[dict]:
    helm = _tool("HELM_BIN", "helm")
    if not helm:
        pytest.skip("helm not found (set HELM_BIN)")
    chart = ROOT / "deploy/helm/control-plane"
    base = ["-f", str(ROOT / "deploy/aws/values-staging.yaml")]
    if env == "staging":
        repo, tag = OUR_STAGING_IMAGE.rsplit(":", 1)
        runs = [base + ["--set", "pgEndpoint.enabled=true", "--set", "controller.useApiIdentity=true",
                        "--set-string", "api.serviceAccount.roleArn=arn:aws:iam::123456789012:role/x"],
                base + ["-f", str(ROOT / "deploy/aws/values-staging-standby.yaml")]]
    else:
        repo, tag = OUR_REHEARSAL_IMAGE.rsplit(":", 1)
        runs = [base + ["-f", str(ROOT / "deploy/aws/values-rehearsal.yaml"), "--set", "pgEndpoint.enabled=true",
                        "--set-string", "image.pullPolicy=IfNotPresent"]]
    pods = []
    for n, extra in enumerate(runs):
        out = subprocess.run([helm, "template", "cp", str(chart), "-n", "cp", *extra, "--set-string", f"image.repository={repo}",
                              "--set-string", f"image.tag={tag}"], capture_output=True, text=True, timeout=120)
        assert out.returncode == 0, out.stderr
        for doc in yaml.safe_load_all(out.stdout):
            if doc and doc.get("kind") in (*CONTROLLERS, "Pod", "CronJob"):
                p = _pod_of(doc, "cp")
                p["metadata"]["name"] += f"-{n}"
                pods.append(p)
    return pods


# The signature can't be checked offline; every other policy judges the real workloads.
OFFLINE = ["strata-image-references", "strata-resource-requests", "strata-pod-security"]


@pytest.mark.parametrize("env", ["staging", "rehearsal"])
def test_every_manifest_and_generated_workload_passes_in_enforce(env):
    pods = _manifest_pods(env) + _python_pods()
    assert len(pods) >= 20
    res = kyverno_results(pods, env=env, policies=OFFLINE)
    bad = {p["metadata"]["name"]: summary(res.get(p["metadata"]["name"], [])) for p in pods
           if not admitted(res.get(p["metadata"]["name"], []))}
    assert not bad, bad
    for p in pods:  # each one was judged, not skipped
        got = res.get(p["metadata"]["name"], [])
        assert "allowed-registries" in checks(got, "pass"), p["metadata"]["name"]


@pytest.mark.parametrize("env", ["staging", "rehearsal"])
def test_every_chart_workload_passes_in_enforce(env):
    pods = _chart_pods(env)
    assert len(pods) >= 4
    res = kyverno_results(pods, env=env, policies=OFFLINE)
    bad = {p["metadata"]["name"]: summary(res.get(p["metadata"]["name"], [])) for p in pods
           if not admitted(res.get(p["metadata"]["name"], []))}
    assert not bad, bad
    for p in pods:
        assert res.get(p["metadata"]["name"]), p["metadata"]["name"]


# ---- CloudNativePG: the operator chart and the pods the operator makes pass in Enforce --------------------
# The operator's own Deployment (the pinned chart, rendered with deploy.sh's settings), and what the
# operator builds from deploy.sh's Clusters and pg_endpoint.py's Poolers: the instance pods, the
# initdb, join and recovery jobs' pods, the pooler pods. tests/cnpg_operator_pods.json holds the
# latter, generated with the pinned operator's own code (pkg/specs, pkg/specs/pgbouncer at its tag;
# see generated_by) for the engine (rehearsal and staging shapes), the rehearsal's store and the three
# Poolers; regenerate it when the operator is bumped. Images are filled in with today's pins.

def _cnpg_pin(name: str) -> str:
    return re.search(rf'^{name}="\$\{{{name}-?:?-?([^}}]+)\}}"', DEPLOY, re.M).group(1)


def _cnpg_operator_pods() -> list[dict]:
    data = json.loads((ROOT / "tests/cnpg_operator_pods.json").read_text())
    operator = _cnpg_pin("CNPG_OPERATOR_IMAGE")
    version = operator.split(":", 1)[1].split("@")[0]
    assert f"CloudNativePG v{version} " in data["generated_by"], "regenerate tests/cnpg_operator_pods.json for " + version
    text = json.dumps(data["pods"])
    for k, v in {"__CNPG_OPERATOR_IMAGE__": operator, "__ENGINE_IMAGE__": _cnpg_pin("ENGINE_IMAGE"),
                 "__PGBOUNCER_IMAGE__": pg_endpoint.PGBOUNCER_IMAGE}.items():
        text = text.replace(k, v)
    pods = json.loads(text)
    assert all("__" not in c["image"] for p in pods for c in p["spec"]["containers"] + p["spec"].get("initContainers", []))
    return pods


def test_the_cnpg_operator_pods_pass_in_enforce():
    pods = _cnpg_operator_pods()
    names = {p["metadata"]["name"] for p in pods}
    assert {"engine-instance", "engine-initdb", "engine-join", "engine-full-recovery", "engine-staging-instance",
            "store-instance", "engine-pooler-tx-pod", "engine-pooler-session-pod", "engine-pooler-read-pod"} <= names
    for env in ("staging", "rehearsal"):
        res = kyverno_results(pods, env=env, policies=OFFLINE)
        bad = {n: summary(res.get(n, [])) for n in names if not admitted(res.get(n, []))}
        assert not bad, (env, bad)
        for n in names:  # each one judged, not skipped
            assert "allowed-registries" in checks(res.get(n, []), "pass"), (env, n)


def _cnpg_chart() -> Path | None:
    import hashlib

    version, pin = _cnpg_pin("CNPG_CHART_VERSION"), _cnpg_pin("CNPG_CHART_SHA256")
    cache = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "cp-charts"
    for p in (os.environ.get("CNPG_CHART_TGZ"), cache / f"cloudnative-pg-{version}.tgz"):
        if p and Path(p).is_file() and hashlib.sha256(Path(p).read_bytes()).hexdigest() == pin:
            return Path(p)
    return None


def test_the_cnpg_operator_chart_passes_in_enforce():
    """The operator's Deployment as deploy.sh installs it (operator(): its image by digest, requests)."""
    helm, chart = _tool("HELM_BIN", "helm"), _cnpg_chart()
    if not (helm and chart):
        pytest.skip("needs helm (HELM_BIN) and the pinned CloudNativePG chart (CNPG_CHART_TGZ or deploy.sh's cache)")
    operator = _cnpg_pin("CNPG_OPERATOR_IMAGE")
    body = re.search(r"^operator\(\) \{.*?^\}\n", DEPLOY, re.S | re.M).group(0)
    for arg in ('--set-string "image.repository=${CNPG_OPERATOR_IMAGE%%:*}"', '--set-string "image.tag=${CNPG_OPERATOR_IMAGE#*:}"',
                "--set-string resources.requests.cpu=50m", "--set-string resources.requests.memory=128Mi"):
        assert arg in body, arg
    out = subprocess.run([helm, "template", "cnpg", str(chart), "--namespace", "cnpg-system", "--kube-version", "1.34.0",
                          "--set-string", f"image.repository={operator.split(':', 1)[0]}",
                          "--set-string", f"image.tag={operator.split(':', 1)[1]}",
                          "--set-string", "resources.requests.cpu=50m", "--set-string", "resources.requests.memory=128Mi",
                          "--set-file", f"monitoringQueriesConfigMap.queries={ROOT / 'deploy/monitoring/cnpg-queries.yaml'}"],
                         capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr
    docs = [d for d in yaml.safe_load_all(out.stdout) if d]
    pods = [_pod_of(d, "cnpg-system") for d in docs if d.get("kind") in CONTROLLERS]
    assert [p["metadata"]["name"] for p in pods] == ["deployment-cnpg-cloudnative-pg"]
    assert pods[0]["spec"]["containers"][0]["image"] == operator
    res = kyverno_results(pods, env="staging", policies=OFFLINE)
    assert admitted(res["deployment-cnpg-cloudnative-pg"]), summary(res["deployment-cnpg-cloudnative-pg"])
    # 1.30's primary Lease: the operator may delete one left behind (release notes 1.30.2), as the chart grants.
    role = next(d for d in docs if d["kind"] == "ClusterRole" and d["metadata"]["name"] == "cnpg-cloudnative-pg")
    leases = next(r for r in role["rules"] if "leases" in r.get("resources", []))
    assert {"create", "delete", "get", "list", "update", "watch"} <= set(leases["verbs"])
