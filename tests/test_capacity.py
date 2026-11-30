"""The capacity test (loadtest/capacity.py) and how deploy.sh runs it (k8s/capacity*.yaml)."""
import re
from pathlib import Path

import yaml

from loadtest.capacity import JUDGED, plan_stage, stage_passed

ROOT = Path(__file__).resolve().parents[1]
K8S = ROOT / "deploy/aws/k8s"


def test_plan_stage_adds_exactly_the_missing_databases():
    sizes = plan_stage(250_000, 500_000, 100, 0.9)
    assert sum(sizes) == 250_000 and len(sizes) == 2_500
    assert plan_stage(500_000, 500_000, 100, 0.9) == []
    assert sum(plan_stage(0, 150, 100, 0.9)) == 150  # fewer than a tenant's worth still gets one tenant


def _budgets(**over):
    b = {k: {"measured": 1, "budget": 10} for k in JUDGED}
    b["active tenants, fewest at once (steady)"] = {"measured": 500, "budget": 500}
    for k, v in over.items():
        b[k] = v
    return b


def test_a_stage_passes_only_when_every_budget_is_met():
    assert stage_passed(_budgets()) == (True, [])
    ok, missed = stage_passed(_budgets(**{"server errors": {"measured": 3, "budget": 0}}))
    assert not ok and missed == ["server errors: 3 > 0"]
    ok, missed = stage_passed(_budgets(**{"active tenants, fewest at once (steady)": {"measured": 400, "budget": 500}}))
    assert not ok and "active tenants" in missed[0]


def test_a_stage_without_wakes_is_judged_by_the_rest():
    ok, _ = stage_passed(_budgets(**{"wake a database p95 (s), steady state": {"measured": None, "budget": 10}}))
    assert ok
    ok, missed = stage_passed(_budgets(**{"management change p99 (ms)": {"measured": None, "budget": 500}}))
    assert not ok and "no measurement" in missed[0]


def test_manifests_parse_and_use_only_the_placeholders_deploy_sh_fills():
    deploy = (ROOT / "deploy/aws/deploy.sh").read_text()
    for name, filled in (("capacity.yaml", {"IMAGE", "API_REPLICAS", "WORKERS"}),
                         ("capacity-job.yaml", {"NAME", "CMD", "DEADLINE", "CPU", "IMAGE"})):
        text = (K8S / name).read_text()
        assert set(re.findall(r"__([A-Z_]+)__", text)) == filled, name
        for p in filled:
            assert f"__{p}__" in deploy, (name, p)
        docs = [d for d in yaml.safe_load_all(text.replace("__CMD__", '"python"')) if d]
        assert docs


def test_the_store_url_never_reaches_a_command_line():
    """The URL holds the store's password: it travels secret to environment, not as an argument."""
    for name in ("capacity.yaml", "capacity-job.yaml"):
        text = (K8S / name).read_text()
        assert "secretKeyRef: {name: cp-cap, key: CP_DATABASE_URL}" in text
        assert "--db" not in text
    deploy = (ROOT / "deploy/aws/deploy.sh").read_text()
    start = deploy[deploy.index("capacity_start() {"):deploy.index("capacity_report() {")]
    assert "--from-env-file=<(printf" in start and "--db" not in start


def test_the_test_control_plane_is_kept_apart_from_staging():
    deploy = (ROOT / "deploy/aws/deploy.sh").read_text()
    assert "CAP_NS=cp-capacity" in deploy
    start = deploy[deploy.index("capacity_start() {"):deploy.index("capacity_report() {")]
    assert 'path="/cp_capacity"' in start  # its own database on the store, not staging's
    stop = deploy[deploy.index("capacity_stop() {"):deploy.index("capacity_cmd() {")]
    assert "delete namespace \"$CAP_NS\"" in stop and "drop database if exists cp_capacity" in stop
    for name in ("capacity.yaml", "capacity-job.yaml"):
        for doc in yaml.safe_load_all((K8S / name).read_text().replace("__CMD__", '"python"')):
            if doc:
                assert "namespace" not in doc["metadata"], "deploy.sh applies them into cp-capacity"


def test_start_migrates_before_the_api_and_reads_nothing_from_it_until_then():
    """The test's API and controller start after the migration (before it, they failed on missing
    tables), so nothing that runs first may read from them: the migration job's image once came
    from the test's own API deployment, which didn't exist yet ("cp-cap-api" not found)."""
    deploy = (ROOT / "deploy/aws/deploy.sh").read_text()
    start = deploy[deploy.index("capacity_start() {"):deploy.index("capacity_report() {")]
    job = deploy[deploy.index("capacity_job() {"):deploy.index("capacity_wait() {")]
    assert start.index("capacity_wait cap-migrate") < start.index("k8s/capacity.yaml")
    assert "cp-cap-api" not in job and "cp-control-plane-api" in job
