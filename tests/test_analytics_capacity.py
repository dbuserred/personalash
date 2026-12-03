"""Analytics runners sized to the pod's memory, and a runner that dies says why (a query on staging's
1 GiB API pods ended "without a result": the pod ran two workers, each allowed four runners)."""
import signal
import subprocess
from pathlib import Path

import pytest
import yaml

from control_plane import errors
from control_plane.strata import analytics as A

GiB = 1024 ** 3


def test_runners_fit_beside_the_api_in_the_pods_memory(monkeypatch):
    monkeypatch.delenv("CP_ANALYTICS_MAX_RUNNERS", raising=False)
    # The old shape: 1 GiB, two workers -> no room for more than one runner per worker.
    assert A.max_runners(limit=1 * GiB, workers=2, cpus=2) == 1
    # 2 GiB, two workers: one each (two per pod, 1.5 GB plus the API's 512 MB).
    assert A.max_runners(limit=2 * GiB, workers=2, cpus=2) == 1
    assert A.max_runners(limit=4 * GiB, workers=2, cpus=2) == 2
    for limit, workers in ((1 * GiB, 2), (2 * GiB, 2), (4 * GiB, 2), (8 * GiB, 1)):
        n = A.max_runners(limit=limit, workers=workers, cpus=8)
        assert n >= 1
        if n > 1:
            assert A.API_RESERVE_BYTES + n * workers * A.RUNNER_BUDGET_BYTES <= limit
    # No container limit: by CPU, as before.
    assert A.max_runners(limit=0, workers=2, cpus=2) == 4
    monkeypatch.setenv("CP_ANALYTICS_MAX_RUNNERS", "3")
    assert A.max_runners(limit=1 * GiB, workers=2, cpus=2) == 3


def test_the_runner_volunteers_to_the_oom_killer():
    assert "/proc/self/oom_score_adj" in A.RUNNER and '"1000"' in A.RUNNER


@pytest.mark.parametrize("rc, err, kind, words", [
    (-signal.SIGKILL, "", errors.CapacityExhausted, "ran short of memory"),
    (-signal.SIGXCPU, "", errors.InvalidRequest, "CPU time"),
    (1, "duckdb.OutOfMemoryException: Out of Memory Error", errors.InvalidRequest, "ran out of memory"),
    (-signal.SIGSEGV, "", errors.InvalidRequest, "exit -11"),
])
def test_a_runner_that_ends_without_a_result_says_why(rc, err, kind, words):
    e = A._stopped(subprocess.CompletedProcess([], rc, stdout="", stderr=err))
    assert isinstance(e, kind) and words in e.message, e.message


def test_the_api_pods_memory_limit_leaves_room_for_runners():
    vals = yaml.safe_load((Path(__file__).resolve().parents[1] / "deploy/helm/control-plane/values.yaml").read_text())
    limit = vals["api"]["resources"]["limits"]["memory"]
    assert limit.endswith("Gi") and int(limit[:-2]) * GiB >= A.API_RESERVE_BYTES + vals["api"]["workers"] * A.RUNNER_BUDGET_BYTES


def test_the_runner_never_prints_a_progress_bar_into_its_result(tmp_path):
    """stdout is the runner's result channel. DuckDB prints a progress bar there for a statement past
    2 s, which turned a slow query's answer into "stopped without a result (exit 0)" on staging
    (a TPC-H join). The bar is off before any statement, and the locked configuration keeps it off."""
    import json
    import sys

    def run(sql):
        p = subprocess.run([sys.executable, "-I", "-c", A.RUNNER, "s.duckdb", "query", "1", "512MB", "1000",
                            str(GiB)], input=json.dumps({"sql": sql, "datasets": {}}), capture_output=True,
                           text=True, cwd=tmp_path, timeout=60)
        return json.loads(p.stdout)

    out = run("select current_setting('enable_progress_bar'), current_setting('enable_progress_bar_print')")
    assert out["rows"] == [[False, False]], out
    assert "error" in run("SET enable_progress_bar_print = true")  # the tenant can't turn it back on
