"""The sandbox worker (control_plane/sandbox.py): analytics runners and dbt runs on request from the
API and controller, over an authenticated channel, with the same limits and messages as the local
processes; and the switch (CP_SANDBOX_URL) that sends work there, never silently back to a local
process when it is set.

These tests start their own workers (in this process) and run in every CP_TEST_SANDBOX mode."""
import json
import os
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import duckdb
import pytest

from control_plane import errors, sandbox
from control_plane.config import Settings
from control_plane.strata import analytics as A
from control_plane.strata.dbt import sandbox as SB
from tests import sandbox_worker

TENANT, SESSION = "ten_0123456789abcdef0123", "ses_00000000000000000001"
GiB = 1024 ** 3


@pytest.fixture
def worker(tmp_path, tmp_path_factory, monkeypatch):
    w = sandbox_worker.start(tmp_path, tmp_path_factory.getbasetemp(), "remote", analytics_slots_n=2, dbt_slots=1,
                             metrics_token="m" * 40)
    monkeypatch.setenv("CP_SANDBOX_URL", w.url)
    monkeypatch.setenv("CP_SANDBOX_TOKEN", w.token)
    yield w
    w.stop()


@pytest.fixture
def session(tmp_path):
    path = tmp_path / "data" / "analytics" / TENANT / f"{SESSION}.duckdb"
    path.parent.mkdir(parents=True, exist_ok=True)
    con = duckdb.connect(str(path))
    con.execute("CREATE TABLE t AS SELECT range AS i FROM range(5)")
    con.close()
    return path


def _post(w, path, body, token=None):
    req = urllib.request.Request(w.url + path, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json",
                                          **({"Authorization": f"Bearer {token}"} if token else {})})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:  # nosemgrep: dynamic-urllib-use-detected -- a local test worker
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


# ---- the channel ---------------------------------------------------------------------------------------

def test_jobs_are_refused_without_the_shared_secret(worker, session):
    job = {"session": f"{TENANT}/{SESSION}.duckdb", "mode": "query", "stdin": json.dumps({"sql": "select 1"}),
           "fsize": GiB, "timeout": 30}
    for token in (None, "", "wrong-" + "x" * 40, worker.token[:-1]):
        for path in ("/v1/analytics", "/v1/dbt"):
            status, _ = _post(worker, path, job, token)
            assert status == 401, (path, token)
    assert _post(worker, "/v1/analytics", job, worker.token)[0] == 200
    # Readiness needs no secret and says which runtime the worker is under; metrics need theirs.
    with urllib.request.urlopen(worker.url + "/healthz") as r:  # nosemgrep: dynamic-urllib-use-detected -- a local test worker
        h = json.loads(r.read())
    assert h["ok"] and h["runtime"] in ("gvisor", "runc") and h["slots"] == {"analytics": 2, "dbt": 1}
    with pytest.raises(urllib.error.HTTPError) as e:
        urllib.request.urlopen(worker.url + "/metrics")  # nosemgrep: dynamic-urllib-use-detected -- a local test worker
    assert e.value.code == 404
    req = urllib.request.Request(worker.url + "/metrics", headers={"Authorization": "Bearer " + "m" * 40})
    with urllib.request.urlopen(req) as r:  # nosemgrep: dynamic-urllib-use-detected -- a local test worker
        text = r.read().decode()
    assert 'cp_sandbox_jobs_total{kind="analytics",result="ok"} 1' in text
    assert 'cp_sandbox_jobs_total{kind="auth",result="refused"} 8' in text
    assert 'cp_sandbox_slots{kind="analytics"} 2' in text and "cp_sandbox_info{" in text


def test_a_worker_needs_a_real_token(tmp_path):
    with pytest.raises(SystemExit):
        sandbox.Worker(Settings(data_dir=str(tmp_path)), "short")


def test_the_worker_only_touches_session_files_and_dataset_files(worker, session, tmp_path):
    ok = {"session": f"{TENANT}/{SESSION}.duckdb", "mode": "query", "fsize": GiB, "timeout": 30,
          "stdin": json.dumps({"sql": "select 1"})}
    bad = [
        {**ok, "session": f"{TENANT}/../{TENANT}/{SESSION}.duckdb"},
        {**ok, "session": f"../etc/{SESSION}.duckdb"},
        {**ok, "session": f"{TENANT}/{SESSION}.db"},
        {**ok, "mode": "shell"},
        {**ok, "fsize": 0},
        {**ok, "timeout": 99999},
        {**ok, "stdin": json.dumps({"sql": "select 1", "datasets": {"x": {"t": ["/etc/passwd"]}}})},
        {**ok, "mode": "import", "stdin": json.dumps({"csv": "/etc/passwd", "table": "t", "columns": [], "limit": 1})},
        {**ok, "mode": "import", "stdin": json.dumps({"csv": f"{SESSION}.duckdb.import-x/../../y.csv", "table": "t",
                                                      "columns": [], "limit": 1})},
        {**ok, "mode": "import", "stdin": json.dumps({"csv": f"ses_00000000000000000009.duckdb.import-ab.csv",
                                                      "table": "t", "columns": [], "limit": 1})},
    ]
    for job in bad:
        status, body = _post(worker, "/v1/analytics", job, worker.token)
        assert status == 400, (job, body)
    # A session this worker can't see (a data volume that isn't shared): 404, which the API reports
    # as a retryable 503 (never as "no such session").
    status, _ = _post(worker, "/v1/analytics", {**ok, "session": f"{TENANT}/ses_00000000000000000002.duckdb"},
                      worker.token)
    assert status == 404
    with pytest.raises(errors.Unavailable):
        sandbox.analytics(session.with_name("ses_00000000000000000002.duckdb"), "query",
                          json.dumps({"sql": "select 1"}), GiB, 30)


# ---- analytics: round trip, errors, limits ---------------------------------------------------------------

def test_a_query_runs_on_the_worker_and_answers_like_a_local_one(worker, session, monkeypatch):
    local = []
    real = A._spawn
    monkeypatch.setattr(A, "_spawn", lambda *a, **k: (local.append(threading.current_thread().name), real(*a, **k))[1])
    out = A._run(session, "query", "select sum(i) as s, 'x' as label from t")
    assert out["columns"] == ["s", "label"] and out["rows"] == [[10, "x"]]
    # The runner started in the worker's request thread (the worker's own _spawn), not in the caller.
    assert local and all(n != threading.current_thread().name for n in local)
    monkeypatch.delenv("CP_SANDBOX_URL")
    assert A._run(session, "query", "select sum(i) as s, 'x' as label from t") == out


def test_an_import_runs_on_the_worker(worker, session):
    csv = session.with_name(session.name + ".import-abc123.csv")
    csv.write_text("a,b\n1,x\n2,\n")
    out = A._run(session, "import", json.dumps({"table": "imp", "csv": str(csv), "columns": [["a", "INTEGER"], ["b", "VARCHAR"]],
                                                "limit": 10}))
    assert out == {"table": "imp", "rows": 2}
    assert A._run(session, "query", "select a, b from imp order by a")["rows"] == [[1, "x"], [2, None]]


def test_errors_from_the_worker_get_the_same_messages(worker, session, monkeypatch):
    with pytest.raises(errors.InvalidRequest) as e:
        A._run(session, "query", "select * from read_text('/etc/hostname')")
    assert "can only use its own tables" in e.value.message
    with pytest.raises(errors.InvalidRequest) as e:
        A._run(session, "query", "select * from no_such_table")
    assert "no_such_table" in e.value.message and str(session.parent) not in e.value.message
    # A runner the kernel stopped (memory, CPU time) is reported as _stopped reports it here.
    for rc, kind, words in ((-signal.SIGKILL, errors.CapacityExhausted, "ran short of memory"),
                            (-signal.SIGXCPU, errors.InvalidRequest, "CPU time")):
        monkeypatch.setattr(A, "_spawn", lambda *a, rc=rc, **k: subprocess.CompletedProcess([], rc, "", ""))
        with pytest.raises(kind) as e:
            A._run(session, "query", "select 1")
        assert words in e.value.message
    # Past the time limit: stopped on the worker, the same message as a local timeout.

    def slow(*a, **k):
        raise subprocess.TimeoutExpired("runner", 30)

    monkeypatch.setattr(A, "_spawn", slow)
    with pytest.raises(errors.InvalidRequest) as e:
        A._run(session, "query", "select 1")
    assert "took longer than" in e.value.message


def test_a_query_past_its_time_limit_is_killed_on_the_worker(worker, session):
    t0 = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        sandbox.analytics(session, "query", json.dumps({"sql": "select count(*) from range(100000000000)"}), GiB, 2)
    assert time.monotonic() - t0 < 20


def test_the_worker_caps_runners_at_once_and_says_so_retryably(worker, session, monkeypatch):
    monkeypatch.setattr(sandbox, "SLOT_WAIT_S", 0.1)
    monkeypatch.setattr(sandbox, "BUSY_RETRY_S", 0.5)
    w = worker.worker
    assert w.analytics_slots == 2
    w._a.acquire()
    w._a.acquire()  # other tenants' runners hold both slots
    try:
        with pytest.raises(errors.CapacityExhausted) as e:
            A._run(session, "query", "select 1")
        assert e.value.retry_after and "at capacity" in e.value.message
    finally:
        w._a.release()
        w._a.release()
    assert A._run(session, "query", "select 1")["rows"] == [[1]]
    # Two queries at once both run (two slots).
    outs = []
    threads = [threading.Thread(target=lambda: outs.append(sandbox.analytics(
        session, "read", json.dumps({"sql": "select 1"}), GiB, 30).returncode)) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert outs == [0, 0]


def test_slots_are_sized_from_the_pods_memory(monkeypatch):
    monkeypatch.delenv("CP_ANALYTICS_MAX_RUNNERS", raising=False)
    # 3 GiB: the worker's reserve, one dbt slot, then two 768 MB runner budgets.
    assert sandbox.analytics_slots(limit=3 * GiB, dbt_slots=1) == 2
    assert sandbox.analytics_slots(limit=1 * GiB, dbt_slots=1) == 1
    for limit in (2 * GiB, 3 * GiB, 4 * GiB, 8 * GiB):
        n = sandbox.analytics_slots(limit=limit, dbt_slots=1)
        if n > 1:
            assert sandbox.WORKER_RESERVE_BYTES + (n + 1) * A.RUNNER_BUDGET_BYTES <= limit
    monkeypatch.setenv("CP_ANALYTICS_MAX_RUNNERS", "3")
    assert sandbox.analytics_slots(limit=1 * GiB) == 3


# ---- the switch ------------------------------------------------------------------------------------------

@pytest.mark.local_sandbox
def test_unset_runners_start_locally(session, monkeypatch):
    monkeypatch.delenv("CP_SANDBOX_URL", raising=False)
    called = []
    real = A._spawn
    monkeypatch.setattr(A, "_spawn", lambda *a, **k: (called.append(a[1]), real(*a, **k))[1])
    monkeypatch.setattr(sandbox, "analytics", lambda *a, **k: pytest.fail("no worker is configured"))
    assert A._run(session, "query", "select 1")["rows"] == [[1]]
    assert called == ["query"]


def test_set_and_down_is_a_retryable_503_never_a_local_runner(session, monkeypatch):
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]  # nothing listens here once it's closed
    monkeypatch.setenv("CP_SANDBOX_URL", f"http://127.0.0.1:{port}")
    monkeypatch.setenv("CP_SANDBOX_TOKEN", "t" * 40)
    monkeypatch.setattr(A, "_spawn", lambda *a, **k: pytest.fail("a local runner started while CP_SANDBOX_URL is set"))
    with pytest.raises(errors.Unavailable) as e:
        A._run(session, "query", "select 1")
    assert e.value.status_code == 503 and e.value.retry_after and e.value.body()["error"]["retryable"]
    assert "sandbox" in e.value.message
    # Set without a token: the same (and the log says why), still never local.
    monkeypatch.delenv("CP_SANDBOX_TOKEN")
    with pytest.raises(errors.Unavailable):
        A._run(session, "query", "select 1")


def test_a_worker_that_refuses_the_token_is_a_503_too(worker, session, monkeypatch):
    monkeypatch.setenv("CP_SANDBOX_TOKEN", "x" * 40)
    with pytest.raises(errors.Unavailable):
        A._run(session, "query", "select 1")


# ---- dbt ---------------------------------------------------------------------------------------------------

FAKE_CLI = r'''
import json, os, sys, time
def cli():
    cmd = sys.argv[1]
    prof = open(os.path.join(os.environ["DBT_PROFILES_DIR"], "profiles.yml")).read()
    password = next(iter(json.loads(prof).values()))["outputs"]["strata"]["password"]
    print("fake dbt " + cmd + " password=" + password + " cwd-project=" + str(os.path.isfile("dbt_project.yml")))
    sys.stdout.flush()
    t = os.environ["DBT_TARGET_PATH"]; os.makedirs(t, exist_ok=True)
    json.dump({"results": [{"unique_id": "model.x." + cmd, "status": "success", "execution_time": 0.1}]},
              open(os.path.join(t, "run_results.json"), "w"))
    nodes = {"model.x.py": {"language": "python"}} if cmd == "pymodel" else {"model.x.a": {"language": "sql"}}
    json.dump({"nodes": nodes}, open(os.path.join(t, "manifest.json"), "w"))
    if cmd == "sleep":
        time.sleep(60)
    sys.exit(1 if cmd == "fail" else 0)
'''


@pytest.fixture
def fake_dbt_worker(tmp_path, tmp_path_factory, monkeypatch):
    root = tmp_path / "fakedbt"
    (root / "dbt" / "cli").mkdir(parents=True)
    (root / "dbt" / "adapters" / "postgres").mkdir(parents=True)
    for p in ("dbt/__init__.py", "dbt/cli/__init__.py", "dbt/adapters/__init__.py", "dbt/adapters/postgres/__init__.py"):
        (root / p).write_text("")
    (root / "dbt" / "cli" / "main.py").write_text(FAKE_CLI)
    py = tmp_path / "fakepython"
    py.write_text(f"#!{sys.executable}\nimport sys\nsys.path.insert(0, {str(root)!r})\na = sys.argv[1:]\n"
                  "a = a[1:] if a[:1] == ['-I'] else a\nsys.argv = ['-c'] + a[2:]\n"
                  "exec(compile(a[1], '<string>', 'exec'), {'__name__': '__main__'})\n")
    py.chmod(0o755)
    monkeypatch.setenv("CP_TEST_DBT_PYTHON", str(py))
    # A dbt worker, as deployed (no analytics sessions: process mode is allowed there).
    w = sandbox_worker.start(tmp_path, tmp_path_factory.getbasetemp(), "remote", dbt_slots=1, kind="dbt")
    monkeypatch.setenv("CP_SANDBOX_URL", w.url)
    monkeypatch.setenv("CP_SANDBOX_TOKEN", w.token)
    yield w
    w.stop()


def _job(tmp_path, argvs, password="run-only-password-123", timeout_s=60):
    proj = tmp_path / "proj"
    proj.mkdir(exist_ok=True)
    (proj / "dbt_project.yml").write_text("name: x\nprofile: x\n")
    (proj / "models").mkdir(exist_ok=True)
    (proj / "models" / "a.sql").write_text("select 1")
    return sandbox.DbtJob(project=proj, argvs=argvs, host="127.0.0.1", port=9, sslmode=None, dbname="db",
                          role="o_x_dbt", password=password, profile="x", schema="analytics", threads=1, timeout_s=timeout_s)


def test_a_dbt_run_round_trip(fake_dbt_worker, tmp_path):
    sink = SB.LogSink([])
    stream = sandbox.dbt(_job(tmp_path, [["deps"], ["run"], ["test"]]), sink=sink, cancelled=lambda: False)
    assert stream.isolation in ("namespace", "process") and stream.runtime in ("gvisor", "runc")
    got = [(argv, out.returncode, [r["unique_id"] for r in out.run_results["results"]]) for argv, out in stream]
    assert got == [(["deps"], 0, ["model.x.deps"]), (["run"], 0, ["model.x.run"]), (["test"], 0, ["model.x.test"])]
    assert stream.finished
    log = sink.text()
    assert "$ dbt run" in log and "fake dbt run" in log and "cwd-project=True" in log
    assert "run-only-password-123" not in log and "password=[REDACTED]" in log  # the run's password, redacted
    # The worker's copy of the run (project, profiles.yml with the password, socket) is gone.
    assert not list((tmp_path / "sandbox-work").glob("sdbt-*"))


def test_a_failed_command_or_python_models_stop_the_run_on_the_worker(fake_dbt_worker, tmp_path):
    for argvs, ran in (([["run"], ["fail"], ["test"]], [["run"], ["fail"]]),
                       ([["pymodel"], ["test"]], [["pymodel"]])):
        stream = sandbox.dbt(_job(tmp_path, argvs), sink=SB.LogSink([]), cancelled=lambda: False)
        assert [a for a, _ in stream] == ran and stream.finished


def _procs_mentioning(text: str) -> list[int]:
    out = []
    for d in Path("/proc").iterdir():
        if d.name.isdigit():
            try:
                if text.encode() in (d / "cmdline").read_bytes():
                    out.append(int(d.name))
            except OSError:
                pass
    return out


def test_cancelling_a_remote_dbt_run_kills_it_on_the_worker(fake_dbt_worker, tmp_path):
    flag = {"stop": False}
    sink = SB.LogSink([])
    stream = sandbox.dbt(_job(tmp_path, [["sleep"], ["run"]]), sink=sink, cancelled=lambda: flag["stop"])
    work = tmp_path / "sandbox-work"

    def cancel_once_sleeping():
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and "fake dbt sleep" not in sink.text():
            time.sleep(0.1)
        flag["ws"] = str(next(work.glob("sdbt-*")))
        flag["running"] = _procs_mentioning(flag["ws"])
        flag["stop"] = True

    t = threading.Thread(target=cancel_once_sleeping)
    t.start()
    t0 = time.monotonic()
    got = list(stream)
    t.join()
    assert got == [] and not stream.finished and time.monotonic() - t0 < 30
    assert flag["running"]  # dbt was running, in the run's directory
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and (_procs_mentioning(flag["ws"]) or list(work.glob("sdbt-*"))):
        time.sleep(0.1)
    assert not _procs_mentioning(flag["ws"]), "the cancelled run's processes are still alive on the worker"
    assert not list(work.glob("sdbt-*"))
    assert fake_dbt_worker.worker.metrics.jobs.get(("dbt", "cancelled")) == 1


def test_a_worker_without_dbt_says_so(fake_dbt_worker, tmp_path, monkeypatch):
    monkeypatch.setattr(SB, "dbt_available", lambda settings: False)
    with pytest.raises(sandbox.DbtFailed) as e:
        sandbox.dbt(_job(tmp_path, [["run"]]), sink=SB.LogSink([]), cancelled=lambda: False)
    assert "isn't installed on the sandbox worker" in str(e.value)


def test_a_dbt_run_with_no_worker_is_unavailable(tmp_path, monkeypatch):
    monkeypatch.setenv("CP_SANDBOX_URL", "http://127.0.0.1:9")
    monkeypatch.setenv("CP_SANDBOX_TOKEN", "t" * 40)
    with pytest.raises(errors.Unavailable):
        sandbox.dbt(_job(tmp_path, [["run"]]), sink=SB.LogSink([]), cancelled=lambda: False)


def test_the_worker_hides_its_token_from_what_it_runs(tmp_path, monkeypatch):
    """The token comes from a file (dbt's namespace sandbox hides /var/run/secrets) and isn't left in
    the worker's environment; runners and dbt get environments built from nothing anyway."""
    assert "CP_SANDBOX_TOKEN_FILE" in Path(sandbox.__file__).read_text()
    assert 'env={"PATH": os.environ.get("PATH", ""), "HOME": "/nonexistent"}' in Path(A.__file__).read_text()
    assert set(SB.environment(tmp_path)) & {"CP_SANDBOX_TOKEN", "CP_SANDBOX_TOKEN_FILE"} == set()
    assert "/var/run/secrets" in SB.CREDENTIAL_DIRS
