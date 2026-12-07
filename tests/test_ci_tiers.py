"""Which CI jobs a change needs (deploy/ci/ci_tier.py, .github/workflows/test.yml's `changes` job)."""
from __future__ import annotations

import importlib.util
import json
import subprocess
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
WF = yaml.safe_load((ROOT / ".github/workflows/test.yml").read_text())
spec = importlib.util.spec_from_file_location("ci_tier", ROOT / "deploy/ci/ci_tier.py")
tiers = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tiers)


def test_the_tier_of_a_change():
    assert tiers.tier(["README.md", "docs/strata.md", "deploy/aws/terraform/staging/main.tf"]) == "light"
    assert tiers.tier(["deploy/aws/deploy.sh", "tests/test_admission_policies.py", "deploy/aws/README.md"]) == "deploy"
    assert tiers.tier(["deploy/helm/control-plane/templates/deployment-api.yaml", "tests/admission/cases.yaml"]) == "deploy"
    # Anything of the app's, the image's or CI's own runs everything; so does a test of the app.
    for f in ("control_plane/api/app.py", "Dockerfile", ".github/workflows/test.yml", "pyproject.toml",
              "tests/test_access_matrix.py", "tests/test_gone_now.py", "demo/demo.sh"):
        assert tiers.tier(["deploy/aws/deploy.sh", f]) == "full", f
    assert tiers.tier([]) == "full"


def test_every_required_pytest_job_exists_in_every_tier():
    # Branch protection requires each configuration and shard by name: a missing one never reports
    # and blocks the merge. The workflow names the job from exactly these three values.
    assert WF["jobs"]["pytest"]["name"] == \
        "pytest (${{ matrix.python-version }}, ${{ matrix.metadata-store }}, ${{ matrix.shard }})"
    want = {(py, store, f"{k}/4") for py, store in tiers.CONFIGS for k in range(1, 5)}
    assert len(want) == 16
    for t in ("light", "deploy", "full"):
        m = tiers.matrix(t)["include"]
        assert {(e["python-version"], e["metadata-store"], e["shard"]) for e in m} == want and len(m) == 16, t
        running = [e for e in m if e["mode"] != "skip"]
        if t in ("full", "light"):
            # A pull request: production's configuration only, every shard of it.
            assert {(e["python-version"], e["metadata-store"]) for e in running} == {("3.13", "postgres")}
            assert len(running) == 4 and all(e["mode"] == "shard" for e in running)
        else:
            assert len(running) == 1 and running[0]["mode"] == "files"
            files = running[0]["files"].split()
            assert "tests/test_admission_policies.py" in files and "tests/test_switchover.py" in files
            assert all((ROOT / f).is_file() and "deploy/" in (ROOT / f).read_text() for f in files)


def test_the_weekly_and_manual_runs_run_every_configuration():
    m = tiers.matrix("full", every_config=True)["include"]
    assert len(m) == 16 and all(e["mode"] == "shard" for e in m)
    on = WF.get(True, WF.get("on"))
    assert on["schedule"] == [{"cron": "23 4 * * 1"}] and "workflow_dispatch" in on
    # No pull request base there: the changes job asks for everything.
    run = WF["jobs"]["changes"]["steps"][1]["run"]
    assert 'python3 deploy/ci/ci_tier.py --all' in run and '[ -n "$BASE" ]' in run


def test_a_new_push_cancels_the_pull_requests_older_run():
    # github.ref is refs/pull/<n>/merge for a pull request: one group per PR, from no event text
    # (tests/test_threat_model_infra.py).
    assert WF["concurrency"] == {"group": "tests-${{ github.ref }}",
                                 "cancel-in-progress": "${{ github.event_name == 'pull_request' }}"}


def test_a_skipped_job_runs_nothing_and_the_test_step_takes_the_files_from_the_environment():
    steps = WF["jobs"]["pytest"]["steps"]
    assert steps[0]["if"] == "matrix.mode == 'skip'"
    assert all(s.get("if") == "matrix.mode != 'skip'" for s in steps[1:])
    test = [s for s in steps if s.get("name") == "Test"][0]
    assert test["env"] == {"MODE": "${{ matrix.mode }}", "FILES": "${{ matrix.files }}"}
    assert "${{ matrix.files }}" not in test["run"]  # never expanded into the script itself


def test_the_jobs_each_tier_runs():
    jobs = WF["jobs"]
    for j in ("clients", "loadtest", "demo", "image-arm64"):
        assert jobs[j]["if"] == "needs.changes.outputs.full == 'true'", j
    for j in ("deploy", "staging-rehearsal"):
        assert jobs[j]["if"] == "needs.changes.outputs.deploy == 'true'", j
    for j in ("security", "sast", "secrets", "iac", "infra"):
        assert "if" not in jobs[j], j
    outs = jobs["changes"]["outputs"]
    assert set(outs) == {"full", "deploy", "matrix"}


def test_the_cli_prints_the_step_outputs():
    r = subprocess.run(["python3", str(ROOT / "deploy/ci/ci_tier.py")], input="deploy/aws/deploy.sh\n",
                       capture_output=True, text=True, check=True)
    out = dict(line.split("=", 1) for line in r.stdout.splitlines())
    assert out["tier"] == "deploy" and out["full"] == "false" and out["deploy"] == "true"
    assert len(json.loads(out["matrix"])["include"]) == 16
    r = subprocess.run(["python3", str(ROOT / "deploy/ci/ci_tier.py"), "--all"], input="", capture_output=True,
                       text=True, check=True)
    assert "tier=full" in r.stdout and "full=true" in r.stdout
    m = json.loads(r.stdout.split("matrix=", 1)[1])["include"]
    assert all(e["mode"] == "shard" for e in m)
