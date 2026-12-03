"""renovate.json (deploy/aws/README.md, "Dependency updates"): the rules that matter, checked offline
(the Renovate CLI isn't available here), and its custom managers' regexes run against the files they
are meant to read, so a pin they would miss is caught now rather than never updated."""
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CFG = json.loads((ROOT / "renovate.json").read_text())


def _py(rx: str) -> re.Pattern:
    """Renovate's regexes (RE2/JS) use (?<name>...); Python spells it (?P<name>...)."""
    return re.compile(re.sub(r"\(\?<([A-Za-z]+)>", r"(?P<\1>", rx))


def _files(pattern: str) -> list[Path]:
    rx = re.compile(pattern.strip("/"))
    out = []
    for p in ROOT.rglob("*"):
        rel = p.relative_to(ROOT)
        if p.is_file() and not any(x.startswith(".") or x == "node_modules" for x in rel.parts[:-1]) \
                and rx.search(rel.as_posix()):
            out.append(p)
    return sorted(out)


def _manager(description_start: str) -> dict:
    return next(m for m in CFG["customManagers"] if m["description"].startswith(description_start))


def test_two_weeks_digests_and_security_updates():
    assert CFG["minimumReleaseAge"] == "14 days"            # the repository's two-weeks rule
    assert CFG["internalChecksFilter"] == "strict"          # no PR (not even a branch) before then
    assert CFG["pinDigests"] is True
    assert "helpers:pinGitHubActionDigests" in CFG["extends"]
    va = CFG["vulnerabilityAlerts"]
    assert va["enabled"] is True and va["minimumReleaseAge"] == "14 days" and "security" in va["labels"]
    assert CFG["osvVulnerabilityAlerts"] is True
    assert CFG.get("automerge") is False


def test_a_schedule_and_pr_limits():
    assert CFG["schedule"] == ["* * * * 0,6"]  # weekends
    assert 0 < CFG["prConcurrentLimit"] <= 10 and 0 < CFG["prHourlyLimit"] <= 5
    assert CFG["timezone"] == "UTC"


def test_every_ecosystem_is_covered():
    assert set(CFG["enabledManagers"]) == {"pep621", "dockerfile", "github-actions", "terraform", "custom.regex"}
    assert _files(CFG["pep621"]["managerFilePatterns"][0]) == [ROOT / "pyproject.toml"]
    tf = _files(CFG["terraform"]["managerFilePatterns"][0])
    assert ROOT / "deploy/aws/terraform/modules/region/versions.tf" in tf and ROOT / "deploy/aws/terraform/staging/versions.tf" in tf


def test_minor_and_patch_grouped_monthly_per_ecosystem_and_majors_apart():
    rules = CFG["packageRules"]
    groups = {tuple(r["matchManagers"]): r for r in rules if r.get("groupName") and "matchManagers" in r}
    assert set(groups) == {("pep621",), ("dockerfile",), ("github-actions",), ("custom.regex",), ("terraform",)}
    for r in groups.values():
        assert "major" not in r["matchUpdateTypes"] and {"minor", "patch"} <= set(r["matchUpdateTypes"])
        assert r["schedule"] == ["* * 1-7 * 0,6"]  # the first weekend of the month
    assert len({r["groupName"] for r in groups.values()}) == 5
    major = next(r for r in rules if r.get("matchUpdateTypes") == ["major"])
    assert "groupName" not in major and "major" in major["labels"]


def test_the_engine_stays_on_postgres_17():
    rule = next(r for r in CFG["packageRules"] if r.get("matchPackageNames") == ["ghcr.io/cloudnative-pg/postgresql"])
    assert re.match(rule["allowedVersions"].strip("/"), "17.13-system-trixie")
    assert not re.match(rule["allowedVersions"].strip("/"), "18.1-system-trixie")


def test_every_image_pin_in_deploy_sh_is_found_with_its_digest():
    m = _manager("Images deploy.sh deploys")
    sh = (ROOT / "deploy/aws/deploy.sh").read_text()
    pins = re.findall(r'^([A-Z_]+)_IMAGE="\$\{[A-Z_]+:-([^}]+)\}"', sh, re.M)
    assert {n for n, _ in pins} == {"ENGINE", "MAILPIT", "POSTFIX", "ESO", "CNPG_OPERATOR"}
    found = {}
    for rx in m["matchStrings"]:
        for g in _py(rx).finditer(sh):
            found[g["depName"]] = (g["currentValue"], g["currentDigest"])
    for _, ref in pins:
        name, rest = ref.split(":", 1)
        tag, _, digest = rest.partition("@")
        assert found[name] == (tag, digest or None), ref
    assert m["datasourceTemplate"] == "docker"


def test_the_pgbouncer_pin_is_found_with_its_digest():
    """pg_endpoint.py's PGBOUNCER_IMAGE: a Python string over two lines, which no other manager reads."""
    m = _manager("The PgBouncer image the Poolers run")
    assert [p.relative_to(ROOT).as_posix() for p in _files(m["managerFilePatterns"][0])] == ["deploy/aws/pg_endpoint.py"]
    text = (ROOT / "deploy/aws/pg_endpoint.py").read_text()
    found = [(g["depName"], g["currentValue"], g["currentDigest"]) for rx in m["matchStrings"] for g in _py(rx).finditer(text)]
    import importlib.util
    import os

    spec = importlib.util.spec_from_file_location("pg_endpoint_renovate", ROOT / "deploy/aws/pg_endpoint.py")
    mod = importlib.util.module_from_spec(spec)
    env = os.environ.pop("PGBOUNCER_IMAGE", None)
    try:
        spec.loader.exec_module(mod)
    finally:
        if env is not None:
            os.environ["PGBOUNCER_IMAGE"] = env
    name, rest = mod.PGBOUNCER_IMAGE.split(":", 1)
    tag, _, digest = rest.partition("@")
    assert found == [(name, tag, digest)]
    assert m["datasourceTemplate"] == "docker"


def test_cloudnative_pg_moves_as_one_and_waits_for_a_person_on_minors():
    """The chart, the operator image (its appVersion) and its PgBouncer change together; an operator
    minor restarts every instance, so it waits for approval on the Dependency Dashboard."""
    rules = CFG["packageRules"]
    group = next(r for r in rules if r.get("groupName") == "CloudNativePG (chart, operator, PgBouncer)")
    assert set(group["matchPackageNames"]) == {"cloudnative-pg", "ghcr.io/cloudnative-pg/cloudnative-pg",
                                               "ghcr.io/cloudnative-pg/pgbouncer"}
    approval = next(r for r in rules if r.get("dependencyDashboardApproval") is True)
    assert set(approval["matchUpdateTypes"]) == {"minor", "major"}
    assert set(approval["matchPackageNames"]) == {"cloudnative-pg", "ghcr.io/cloudnative-pg/cloudnative-pg"}
    assert rules.index(approval) > next(i for i, r in enumerate(rules) if r.get("matchUpdateTypes") == ["major"])
    # The rehearsal's from-pins are what staging ran: no manager reads them.
    for mgr in CFG["customManagers"]:
        for pattern in mgr["managerFilePatterns"]:
            assert not re.search(pattern.strip("/"), "deploy/ci/cnpg-upgrade-from.env"), mgr["description"]


def test_every_chart_version_has_a_renovate_comment_and_is_found():
    m = _manager("Helm charts deploy.sh installs")
    sh = (ROOT / "deploy/aws/deploy.sh").read_text()
    versions = dict(re.findall(r'^([A-Z_]+)_CHART_VERSION="\$\{[A-Z_]+:-([^}]+)\}"', sh, re.M))
    assert set(versions) == {"CNPG", "LBC", "ESO", "KYVERNO"}
    found = {g["depName"]: (g["registryUrl"], g["currentValue"]) for rx in m["matchStrings"] for g in _py(rx).finditer(sh)}
    assert found == {
        "cloudnative-pg": ("https://cloudnative-pg.github.io/charts", versions["CNPG"]),
        "aws-load-balancer-controller": ("https://aws.github.io/eks-charts", versions["LBC"]),
        "external-secrets": ("https://charts.external-secrets.io", versions["ESO"]),
        "kyverno": ("https://kyverno.github.io/kyverno", versions["KYVERNO"]),
    }
    # ... and they are the repositories deploy.sh installs from.
    for url in ("https://cloudnative-pg.github.io/charts", "https://aws.github.io/eks-charts", "https://charts.external-secrets.io",
                "https://kyverno.github.io/kyverno"):
        assert f"helm repo add" in sh and url in sh


def test_image_lines_in_the_manifests_are_found_and_placeholders_are_not():
    m = _manager("image: lines")
    rx = _py(m["matchStrings"][0])
    files = _files(m["managerFilePatterns"][0])
    assert ROOT / "deploy/monitoring/k8s/monitoring.yaml" in files and ROOT / "deploy/aws/k8s/valkey.yaml" in files
    seen = 0
    for f in files:
        for line in f.read_text().splitlines():
            ref = re.search(r"image:\s*[\"']?([^\s\"'#]+)", line)
            if not ref or "__" in ref.group(1) or "{{" in line:
                assert not (ref and "__" in ref.group(1) and rx.search(line)), (f, line)
                continue
            g = rx.search(line)
            assert g, (f, line)
            assert ref.group(1).startswith(f"{g['depName']}:{g['currentValue']}"), (f, line)
            if "@sha256:" in ref.group(1):
                assert g["currentDigest"] and g["currentDigest"] in ref.group(1), (f, line)
            seen += 1
    assert seen >= 5


def test_workflow_images_run_with_docker_are_found():
    m = _manager("Images CI runs")
    wf = (ROOT / ".github/workflows/test.yml").read_text()
    names = {g["depName"] for rx in m["matchStrings"] for g in _py(rx).finditer(wf)}
    assert {"aquasec/trivy", "prom/prometheus", "prom/alertmanager", "registry"} <= names


def test_kyverno_images_are_found_and_move_with_the_chart():
    """The admission controller's images (policies/kyverno-values.yaml) and the cosign CI signs with."""
    m = _manager("Kyverno's images")
    text = (ROOT / "deploy/aws/policies/kyverno-values.yaml").read_text()
    found = {g["depName"]: (g["currentValue"], g["currentDigest"]) for rx in m["matchStrings"] for g in _py(rx).finditer(text)}
    tags = re.findall(r"^\s+tag: (\S+)", text, re.M)
    assert len(found) >= 5 and len(found) == len(set(tags))  # every image, each once
    assert {"kyverno/kyverno", "kyverno/kyvernopre", "kyverno/kyverno-cli"} <= set(found)
    assert all(d and d.startswith("sha256:") for _, d in found.values())
    assert m["depNameTemplate"] == "ghcr.io/{{{depName}}}" and m["datasourceTemplate"] == "docker"
    group = next(r for r in CFG["packageRules"] if r.get("groupName") == "Kyverno (chart and images)")
    assert set(group["matchPackageNames"]) == {"kyverno", "ghcr.io/kyverno/**"}
    cos = _manager("The cosign release")
    for wf in ("staging.yml", "test.yml"):
        text = (ROOT / ".github/workflows" / wf).read_text()
        assert [g["currentValue"] for g in _py(cos["matchStrings"][0]).finditer(text)] == ["v3.1.4"], wf


def test_actions_stay_pinned_by_sha_with_their_version_comment():
    """What pinGitHubActionDigests keeps: `uses: owner/repo@<40 hex> # vN`."""
    for wf in (ROOT / ".github/workflows").glob("*.yml"):
        for line in wf.read_text().splitlines():
            if re.match(r"\s*(-\s*)?uses:", line) and "./" not in line:
                assert re.search(r"@[0-9a-f]{40} # v\d", line), (wf.name, line)


def test_the_readme_says_how_to_install_the_app():
    readme = (ROOT / "deploy/aws/README.md").read_text()
    section = readme[readme.index("## Dependency updates"):]
    assert "github.com/apps/renovate" in section and "renovate.json" in section
