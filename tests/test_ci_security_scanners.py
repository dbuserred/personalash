"""CI's security scanners (docs/security-scanning.md), checked offline: the jobs exist and run on every
pull request, every scanner is pinned (actions by commit, images by tag and digest, rules by commit),
the jobs get no more permission than reading the repository, each one fails on what it should, and
every suppression says why (and, where it can, when it expires). The helpers the jobs call
(deploy/ci/security_scan.py) are tested here too.
"""
from __future__ import annotations

import datetime as dt
import importlib.util
import json
import re
import tomllib
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
TEST_WF = ROOT / ".github/workflows/test.yml"
SECURITY_WF = ROOT / ".github/workflows/security.yml"
SCANNER_JOBS = ("security", "sast", "secrets", "iac")
IMAGE_PIN = re.compile(r"[a-z0-9.\-/]+:v?[0-9][A-Za-z0-9._-]*@sha256:[0-9a-f]{64}")


def _wf(path: Path) -> dict:
    return yaml.safe_load(path.read_text())


def _on(wf: dict) -> dict:
    return wf.get("on", wf.get(True))  # PyYAML reads the bare key `on` as True


def _steps_text(job: dict) -> str:
    return "\n".join(str(s.get("run", "")) for s in job["steps"])


def _scan_mod():
    spec = importlib.util.spec_from_file_location("security_scan", ROOT / "deploy/ci/security_scan.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---- the jobs -------------------------------------------------------------------------------------

def test_the_scanner_jobs_exist_and_run_on_every_pull_request():
    wf = _wf(TEST_WF)
    assert "pull_request" in _on(wf)
    for name in SCANNER_JOBS:
        job = wf["jobs"][name]
        # Not limited to full runs: docs-only and Terraform-only changes are scanned too.
        assert "if" not in job, name
        assert job["runs-on"] == "ubuntu-latest" and 0 < job["timeout-minutes"] <= 20, name
    # They don't wait for anything but `changes` (the security job only), so they run in parallel.
    assert wf["jobs"]["security"]["needs"] == "changes"
    assert all("needs" not in wf["jobs"][n] for n in ("sast", "secrets", "iac"))


def test_mains_whole_history_is_scanned_for_secrets_after_every_merge():
    wf = _wf(SECURITY_WF)
    on = _on(wf)
    assert on["push"]["branches"] == ["main"] and "schedule" in on and "workflow_dispatch" in on
    job = wf["jobs"]["secrets-history"]
    checkout = next(s for s in job["steps"] if str(s.get("uses", "")).startswith("actions/checkout@"))
    assert checkout["with"]["fetch-depth"] == 0
    assert "--log-opts=HEAD" in _steps_text(job)


@pytest.mark.parametrize("path,job", [(TEST_WF, "secrets"), (SECURITY_WF, "secrets-history")])
def test_gitleaks_fails_on_a_leak_and_on_scanning_nothing(path, job):
    run = _steps_text(_wf(path)["jobs"][job])
    assert "--exit-code 1" in run and "--redact" in run and "--config .gitleaks.toml" in run
    # Without safe.directory git refuses the runner's checkout inside the container, and gitleaks
    # reports "0 commits scanned ... no leaks found" with exit code 0: the job checks it scanned some.
    assert "GIT_CONFIG_KEY_0=safe.directory" in run
    assert "commits scanned" in run and 'exit "$rc"' in run and "PIPESTATUS[0]" in run


def test_pull_requests_scan_their_own_commits():
    run = _steps_text(_wf(TEST_WF)["jobs"]["secrets"])
    assert '${{ github.event.pull_request.base.sha }}' in run and 'range="$base..HEAD"' in run
    checkout = next(s for s in _wf(TEST_WF)["jobs"]["secrets"]["steps"] if "uses" in s)
    assert checkout["with"]["fetch-depth"] == 0


def test_each_scanner_fails_on_high_and_critical():
    jobs = _wf(TEST_WF)["jobs"]
    sec = _steps_text(jobs["security"])
    # Our image: OS and Python packages, a fixable HIGH or CRITICAL fails (before: CRITICAL only).
    assert re.search(r"--scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 control-plane:ci", sec)
    assert "--ignorefile /src/.trivyignore.yaml" in sec
    assert "pip-audit --skip-editable" in sec  # pip-audit stays, and fails on any known vulnerability
    assert re.search(r'"\$OSV_SCANNER" scan --no-resolve\s+\\?\s*--config /src/osv-scanner.toml', sec)
    assert "-L /osv/requirements.txt -L /src/terraform-provider-cp/go.mod" in sec
    assert "--format cyclonedx" in sec  # the SBOM
    sast = _steps_text(jobs["sast"])
    assert "security_scan.py semgrep-rules /rules" in sast and "security_scan.py semgrep-gate" in sast
    # Semgrep's defaults (5 s per rule and file, skip a file after 3 timeouts) left two findings in
    # the dashboard's app.js unreported: give rules longer and never skip a file.
    assert "--timeout 30 --timeout-threshold 0" in sast
    iac = _steps_text(jobs["iac"])
    assert "--severity HIGH,CRITICAL --exit-code 1" in iac and "--ignorefile .trivyignore.yaml" in iac
    assert "for target in deploy/aws/terraform Dockerfile" in iac
    assert "--skip-check-update" in iac  # the checks built into the pinned image, not a moving bundle
    assert "lint" in iac and "--config .kube-linter.yaml" in iac
    for values in ("values-primary.yaml", "values-standby.yaml", "values-kind.yaml",
                   "deploy/aws/values-staging-standby.yaml", "deploy/aws/values-rehearsal.yaml"):
        assert values in iac or values.split("/")[-1] in iac
    assert "deploy/aws/k8s/*.yaml deploy/ci/*.yaml deploy/monitoring/k8s/*.yaml" in iac


def test_the_sbom_is_kept_as_an_artifact():
    steps = _wf(TEST_WF)["jobs"]["security"]["steps"]
    up = [s for s in steps if str(s.get("uses", "")).startswith("actions/upload-artifact@")]
    assert up and "control-plane.cdx.json" in up[0]["with"]["path"]


# ---- pins -----------------------------------------------------------------------------------------

def test_scanner_images_are_pinned_by_tag_and_digest_and_agree():
    wf = _wf(TEST_WF)
    images = {}
    for path in (TEST_WF, SECURITY_WF):
        for name, job in _wf(path)["jobs"].items():
            for key, value in (job.get("env") or {}).items():
                if key in ("TRIVY", "OSV_SCANNER", "SEMGREP", "GITLEAKS", "KUBE_LINTER"):
                    assert IMAGE_PIN.fullmatch(value), (name, key, value)
                    images.setdefault(key, set()).add(value)
    assert set(images) == {"TRIVY", "OSV_SCANNER", "SEMGREP", "GITLEAKS", "KUBE_LINTER"}
    assert all(len(v) == 1 for v in images.values()), images  # one version of each tool
    rules_ref = wf["jobs"]["sast"]["env"]["SEMGREP_RULES_REF"]
    assert re.fullmatch(r"[0-9a-f]{40}", rules_ref)
    rules_checkout = [s for s in wf["jobs"]["sast"]["steps"] if s.get("with", {}).get("repository") == "semgrep/semgrep-rules"]
    assert rules_checkout and rules_checkout[0]["with"]["ref"] == "${{ env.SEMGREP_RULES_REF }}"
    assert re.search(r"pip-audit==\d+\.\d+\.\d+", TEST_WF.read_text())


def test_renovate_keeps_every_scanner_pin_up_to_date_digest_included():
    cfg = json.loads((ROOT / "renovate.json").read_text())
    rxs = [re.compile(re.sub(r"\(\?<([A-Za-z]+)>", r"(?P<\1>", rx))
           for m in cfg["customManagers"] if any(re.search(p.strip("/"), ".github/workflows/test.yml")
                                                for p in m["managerFilePatterns"]) for rx in m["matchStrings"]]
    for path in (TEST_WF, SECURITY_WF):
        text = path.read_text()
        for ref in re.findall(r"^\s+(?:TRIVY|OSV_SCANNER|SEMGREP|GITLEAKS|KUBE_LINTER): (\S+)$", text, re.M):
            name, rest = ref.split(":", 1)
            tag, digest = rest.split("@")
            hits = [g for rx in rxs for g in rx.finditer(text) if g.groupdict().get("depName") == name]
            assert hits, ref
            assert all(g["currentValue"] == tag and g.groupdict().get("currentDigest") == digest for g in hits), ref
    rules = next(m for m in cfg["customManagers"] if m.get("datasourceTemplate") == "git-refs")
    assert rules["depNameTemplate"] == "https://github.com/semgrep/semgrep-rules"


def test_actions_in_the_scanner_workflows_are_pinned_by_commit_with_their_version():
    for path in (TEST_WF, SECURITY_WF):
        for line in path.read_text().splitlines():
            if re.match(r"\s*(-\s*)?uses:", line):
                assert re.search(r"uses: [\w.-]+/[\w./-]+@[0-9a-f]{40} # v\d", line), (path.name, line)


# ---- permissions ----------------------------------------------------------------------------------

def test_scanner_jobs_may_only_read_the_repository():
    for path, jobs in ((TEST_WF, SCANNER_JOBS), (SECURITY_WF, ("secrets-history",))):
        wf = _wf(path)
        assert wf["permissions"] == {"contents": "read"}, path.name
        for name in jobs:
            job = wf["jobs"][name]
            assert job["permissions"] == {"contents": "read"}, name
            text = yaml.safe_dump(job)
            # No repository secret, and no token handed to a scanner.
            assert not re.search(r"\$\{\{\s*(secrets\.|github\.token)", text), name
            for step in job["steps"]:
                if str(step.get("uses", "")).startswith("actions/checkout@"):
                    assert step["with"]["persist-credentials"] is False, name


def test_scanners_that_need_no_network_get_none():
    jobs = _wf(TEST_WF)["jobs"]
    for name, image in (("sast", "$SEMGREP"), ("secrets", "$GITLEAKS"), ("iac", "$TRIVY"), ("iac", "$KUBE_LINTER")):
        runs = [line for line in _steps_text(jobs[name]).replace("\\\n", " ").splitlines() if "docker run" in line
                and image in line]
        assert runs and all("--network none" in r for r in runs), (name, image)


# ---- suppressions carry reasons -------------------------------------------------------------------

def _tracked_text_files():
    for base in ("control_plane", "deploy", "loadtest", "demo", ".github"):
        for p in (ROOT / base).rglob("*"):
            if p.is_file() and p.suffix in (".py", ".js", ".yml", ".yaml", ".html", ".sh", ".tf") and "__pycache__" not in p.parts:
                yield p
    yield ROOT / ".gitleaks.toml"


def test_every_nosemgrep_names_its_rule_and_says_why():
    seen = 0
    for p in _tracked_text_files():
        for n, line in enumerate(p.read_text(errors="replace").splitlines(), 1):
            if not re.search(r"(?:#|//)\s*nosemgrep", line):
                continue
            seen += 1
            m = re.search(r"(?:#|//) nosemgrep: ([a-z0-9][a-z0-9_.-]*(?:, [a-z0-9][a-z0-9_.-]*)*) -- (.+)$", line)
            assert m, f"{p.relative_to(ROOT)}:{n}: write `nosemgrep: <rule-id> -- <reason>`"
            assert len(m.group(2).strip()) >= 20, f"{p.relative_to(ROOT)}:{n}: say why"
    assert seen >= 70  # the reviewed findings of the first scan


def test_gitleaks_allowlists_are_narrow_and_say_why():
    cfg = tomllib.loads((ROOT / ".gitleaks.toml").read_text())
    assert cfg["extend"]["useDefault"] is True
    # A global allowlist's paths skip whole files: a real key added to a listed test would go unseen.
    assert "allowlist" not in cfg and "allowlists" not in cfg
    lists = [a for r in cfg["rules"] for a in r.get("allowlists", [])]
    assert lists and all(set(r) == {"id", "allowlists"} for r in cfg["rules"])  # default rules, only narrowed
    for a in lists:
        assert len(a.get("description", "")) >= 40, a
        assert a["condition"] == "AND" and a["regexTarget"] == "secret" and a["paths"] and a["regexes"], a
        for p in a["paths"]:
            assert p.startswith("^") and p.endswith("$") and ".*" not in p, p
            assert (ROOT / p[1:-1].replace("\\.", ".")).is_file(), p  # an existing file, named exactly
        for rx in a["regexes"]:
            body = rx[1:-1]
            assert rx.startswith("^") and rx.endswith("$"), rx
            # An exact value: no classes, wildcards or open repetitions (an optional last letter at most).
            assert not re.search(r"(?<!\\)[.\[\]*+{}()|]|\\[wdsWDS]", body), rx


def _future(date, limit_days=366):
    if isinstance(date, dt.datetime):
        date = date.date()
    assert isinstance(date, dt.date), date
    return (date - dt.date.today()).days <= limit_days


def test_trivy_ignores_say_why_and_expire():
    doc = yaml.safe_load((ROOT / ".trivyignore.yaml").read_text())
    entries = [(k, e) for k in ("vulnerabilities", "misconfigurations", "secrets", "licenses") for e in (doc.get(k) or [])]
    for kind, e in entries:
        assert e.get("id") and len(e.get("statement", "")) >= 40, e
        assert "expired_at" in e and _future(e["expired_at"]), e  # never accepted for more than a year
        if kind == "misconfigurations":
            assert e.get("paths"), e  # for the file it was accepted in, not everywhere
    assert not (ROOT / ".trivyignore").exists()  # one ignore file, the one CI passes


def test_osv_ignores_say_why_and_expire():
    cfg = tomllib.loads((ROOT / "osv-scanner.toml").read_text())
    for v in cfg.get("IgnoredVulns", []):
        assert v.get("id") and len(v.get("reason", "")) >= 40, v
        assert "ignoreUntil" in v and _future(v["ignoreUntil"]), v


def _kube_linter_checks() -> set[str]:
    cfg = yaml.safe_load((ROOT / ".kube-linter.yaml").read_text())
    assert cfg["checks"]["doNotAutoAddDefaults"] is True
    return set(cfg["checks"]["include"])


def test_kube_linter_enforces_the_security_checks():
    assert {"privileged-container", "privilege-escalation-container", "run-as-non-root", "no-read-only-root-fs",
            "host-network", "host-pid", "host-ipc", "docker-sock", "sensitive-host-mounts", "env-var-secret",
            "latest-tag", "access-to-secrets", "cluster-admin-role-binding", "wildcard-in-rules"} <= _kube_linter_checks()


def test_kube_linter_exceptions_name_an_enforced_check_and_say_why():
    checks, seen = _kube_linter_checks(), 0
    for p in list((ROOT / "deploy").rglob("*.yaml")):
        if "templates" in p.parts:
            continue
        for doc in yaml.safe_load_all(p.read_text().replace("__", "x")):
            if not isinstance(doc, dict):
                continue
            notes = (doc.get("metadata") or {}).get("annotations") or {}
            for key, why in notes.items():
                if key.startswith("ignore-check.kube-linter.io/"):
                    seen += 1
                    assert key.split("/", 1)[1] in checks, (p.name, key)  # not a stale exception
                    assert isinstance(why, str) and len(why) >= 30, (p.name, key)
    assert seen >= 8  # fewer since the admission policies: the tour's and test Vault's are fixed, not excepted


def test_semgrepignore_leaves_shipped_code_in():
    lines = [x.strip() for x in (ROOT / ".semgrepignore").read_text().splitlines() if x.strip() and not x.startswith("#")]
    assert "tests/" in lines
    assert not any(x.rstrip("/") in ("control_plane", "deploy", "loadtest", "demo", ".github") for x in lines)


# ---- the helpers ------------------------------------------------------------------------------------

def test_every_manifest_renders_with_no_placeholder_left(tmp_path):
    mod = _scan_mod()
    files = sorted([*(ROOT / "deploy/aws/k8s").glob("*.yaml"), *(ROOT / "deploy/ci").glob("*.yaml"),
                    *(ROOT / "deploy/monitoring/k8s").glob("*.yaml")])
    for f in files:
        out = mod.k8s_render(f.read_text())
        assert not re.search(r"__[A-Z0-9_]+__", out), f.name
        for doc in yaml.safe_load_all(out):
            spec = (doc or {}).get("spec") or {}
            if "replicas" in spec:
                assert isinstance(spec["replicas"], int), f.name  # kube-linter skips an object it can't decode
            if "suspend" in spec:
                assert isinstance(spec["suspend"], bool), f.name
    with pytest.raises(SystemExit, match="__NEW_THING__|NEW_THING"):
        mod.k8s_render("image: __NEW_THING__\n")


def test_the_semgrep_gate_fails_on_error_only(capsys):
    mod = _scan_mod()

    def finding(sev):
        return {"check_id": "out.some-rule", "path": "x.py", "start": {"line": 1}, "extra": {"severity": sev}}

    assert mod.semgrep_gate({"results": [finding("WARNING"), finding("INFO")], "errors": []}) == 0
    assert mod.semgrep_gate({"results": [finding("WARNING"), finding("ERROR")], "errors": []}) == 1
    assert "1 blocking" in capsys.readouterr().out


def test_semgrep_rules_are_the_security_ones(tmp_path):
    mod = _scan_mod()
    (tmp_path / "python/lang").mkdir(parents=True)
    (tmp_path / "python/lang/a.yaml").write_text(yaml.safe_dump({"rules": [
        {"id": "sec", "metadata": {"category": "security"}, "severity": "ERROR"},
        {"id": "style", "metadata": {"category": "best-practice"}, "severity": "ERROR"}]}))
    (tmp_path / "python/lang/a.test.yaml").write_text(yaml.safe_dump({"rules": [{"id": "fixture", "metadata": {"category": "security"}}]}))
    (tmp_path / "python/lang/a.py").write_text("x = 1\n")
    assert [r["id"] for r in mod.semgrep_rules(tmp_path)] == ["sec"]
    assert mod.main(["semgrep-rules", str(tmp_path), str(tmp_path / "out.json")]) == 2  # too few: never scan with none


# ---- the docs ---------------------------------------------------------------------------------------

def test_the_docs_say_what_runs_and_the_readme_links_them():
    doc = (ROOT / "docs/security-scanning.md").read_text()
    for word in ("Semgrep", "gitleaks", "Trivy", "kube-linter", "OSV-Scanner", "pip-audit", "SBOM",
                 ".gitleaks.toml", ".trivyignore.yaml", "osv-scanner.toml", ".kube-linter.yaml", "nosemgrep",
                 "expired_at", "ignoreUntil"):
        assert word in doc, word
    assert "docs/security-scanning.md" in (ROOT / "README.md").read_text()
