"""A sandbox worker (control_plane/sandbox.py) for tests.

The analytics, dbt, dashboards and notebooks suites run in either mode: unset, runners start
locally as they always did; with CP_TEST_SANDBOX set, every test gets its own worker and
CP_SANDBOX_URL / CP_SANDBOX_TOKEN pointing at it (tests/conftest.py), so the same tests go through
the remote path:

    CP_TEST_SANDBOX=remote   the worker in this process (a thread): fast, and monkeypatches apply
    CP_TEST_SANDBOX=process  `python -m control_plane sandbox-worker` as a subprocess

Under gVisor: run pytest itself in one sandbox with CP_TEST_SANDBOX=process, e.g.
`runsc --network=none do -volume <dir> bash -c '<start a Postgres>; pytest ...'`: the tests, the
worker and its runners then all run on gVisor's kernel, talking over the sandbox's loopback.
"""
from __future__ import annotations

import dataclasses
import os
import secrets
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

MODE = os.environ.get("CP_TEST_SANDBOX", "").strip().lower()


@dataclasses.dataclass
class Running:
    url: str
    token: str
    stop: object
    worker: object = None  # the Worker, in-process mode


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _dbt_python() -> str:
    return os.environ.get("CP_TEST_DBT_PYTHON") or sys.executable


def start(tmp_path: Path, basetemp: Path, mode: str = "remote", dbt_sandbox: str = "auto", kind: str = "all",
          **worker_kw) -> Running:
    """`dbt_sandbox`: the worker's CP_DBT_SANDBOX (a deployment sets it alike on every pod; a test
    that runs dbt in a given mode starts its worker with it, see `follow`). `kind`: the worker's
    CP_SANDBOX_KIND; a "dbt" worker gets a data directory with no analytics sessions in it, as the
    chart's dbt workers mount none."""
    from control_plane.config import Settings

    token = secrets.token_urlsafe(32)
    data = tmp_path / ("data" if kind != "dbt" else "dbt-worker-data")
    if kind != "dbt":
        (data / "analytics").mkdir(parents=True, exist_ok=True)
    work = tmp_path / "sandbox-work"
    work.mkdir(exist_ok=True)
    if mode == "remote":
        import threading

        from control_plane import sandbox

        settings = Settings(data_dir=str(data), dbt_python=_dbt_python(), dbt_work_dir=str(work), dbt_sandbox=dbt_sandbox)
        worker = sandbox.Worker(settings, token, datasets_roots=[basetemp], kind=kind, **worker_kw)
        srv = sandbox.make_server(worker, "127.0.0.1", 0)
        threading.Thread(target=srv.serve_forever, daemon=True, name="sandbox-worker").start()

        def stop():
            srv.shutdown()
            srv.server_close()

        return Running(f"http://127.0.0.1:{srv.server_address[1]}", token, stop, worker)
    port = _free_port()
    # The token in a file, as the chart mounts it: a worker refuses one in its environment.
    token_file = tmp_path / f"sandbox-token-{port}"
    token_file.write_text(token)
    token_file.chmod(0o600)
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path), "CP_DATA_DIR": str(data),
           "CP_DBT_PYTHON": _dbt_python(), "CP_DBT_WORK_DIR": str(work), "CP_SANDBOX_PORT": str(port),
           "CP_SANDBOX_DATASETS_DIRS": str(basetemp), "CP_SANDBOX_TOKEN_FILE": str(token_file),
           "CP_DBT_SANDBOX": dbt_sandbox, "CP_SANDBOX_KIND": kind, "PYTHONPATH": str(Path(__file__).parents[1])}
    if worker_kw.get("dbt_slots") is not None:
        env["CP_SANDBOX_DBT_SLOTS"] = str(worker_kw["dbt_slots"])
    if worker_kw.get("analytics_slots_n"):
        env["CP_ANALYTICS_MAX_RUNNERS"] = str(worker_kw["analytics_slots_n"])
    cmd = [sys.executable, "-m", "control_plane", "sandbox-worker"]
    log = open(tmp_path / f"sandbox-worker-{kind}-{port}.log", "wb")  # noqa: SIM115 - closed in stop()
    # nosemgrep: dangerous-subprocess-use-audit -- tests: this repository's own worker, argument list, no shell
    proc = subprocess.Popen(cmd, env=env, stdout=log, stderr=subprocess.STDOUT, cwd=str(tmp_path))
    url = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + 60
    while True:
        try:
            with urllib.request.urlopen(url + "/healthz", timeout=2) as r:  # nosemgrep: dynamic-urllib-use-detected -- a local test worker
                if r.status == 200:
                    break
        except OSError:
            pass
        if proc.poll() is not None or time.monotonic() > deadline:
            proc.kill()
            log.close()
            raise RuntimeError("the sandbox worker didn't start: " + (tmp_path / f"sandbox-worker-{kind}-{port}.log").read_text()[-3000:])
        time.sleep(0.2)

    def stop():
        proc.terminate()
        try:
            proc.wait(timeout=40)
        except subprocess.TimeoutExpired:
            proc.kill()
        log.close()

    return Running(url, token, stop)


def follow(request, tmp_path: Path, monkeypatch, **settings) -> Running | None:
    """For a test whose app runs with other settings than the default (dbt's isolation mode): with
    CP_TEST_SANDBOX set, a dbt worker with the same settings, and the app's dbt runs pointed at it."""
    if not MODE or request.node.get_closest_marker("local_sandbox"):
        return None
    w = start(tmp_path, request.getfixturevalue("tmp_path_factory").getbasetemp(), MODE, kind="dbt", **settings)
    monkeypatch.setenv("CP_SANDBOX_DBT_URL", w.url)
    monkeypatch.setenv("CP_SANDBOX_DBT_TOKEN", w.token)
    request.addfinalizer(w.stop)
    return w
