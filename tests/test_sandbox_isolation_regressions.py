"""Sandbox workers: regressions for the third threat-model pass over them (docs/threat-model.md,
TM-SANDBOX-9 .. TM-SANDBOX-19). One test per finding, each written against the code as it was
(it failed then), plus the tests for the fixes' own behaviour.

  1  (TM-SANDBOX-10) dbt's namespace sandbox could be taken apart from inside (umount2 on its hiding tmpfs, every
     capability still held): the mounts are now locked in a nested user + mount namespace and dbt
     runs with no capabilities and no_new_privs.
  2  (TM-SANDBOX-11) dbt ran in process mode in pods that mount every tenant's analytics sessions: dbt now has
     workers of its own that mount no data at all, and a worker that serves analytics refuses dbt in
     process mode; a process that escapes a run's process group (setsid, a double fork) is killed
     when the run ends.
  3  (TM-SANDBOX-12) a worker's scratch space was unbounded: /tmp has a sizeLimit, the pod an ephemeral-storage
     limit, and a run's directory a size cap.
  4  (TM-SANDBOX-13) a busy dbt slot failed the run after 10 s: runs queue (until their deadline), and one tenant's
     runs at once are capped.
  5  (TM-SANDBOX-14) one tenant could hold every analytics slot: a per-tenant cap on each worker
     and across the API pods.
  6  (TM-SANDBOX-19) the workers' network confinement was never checked: deploy.sh warns loudly when NetworkPolicies
     aren't enforced and the sandbox check proves, from inside the workers, that the metadata
     service, the API and the Kubernetes API can't be reached.
  7  (TM-SANDBOX-9) gVisor's installer restarted containerd on every node at once: nodes are
     labelled one at a time.
  8  (TM-SANDBOX-15) the workers held the API's own metrics token: they have their own.
  9  (TM-SANDBOX-16) a worker's token from the environment stayed in /proc/<pid>/environ: it is
     read from a file only.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import duckdb
import pytest
import yaml

from control_plane import errors, sandbox
from control_plane.strata import analytics as A
from control_plane.strata.dbt import sandbox as SB
from tests import sandbox_worker

ROOT = Path(__file__).resolve().parents[1]
CHART = ROOT / "deploy/helm/control-plane"
DEPLOY = (ROOT / "deploy/aws/deploy.sh").read_text()
needs_helm = pytest.mark.skipif(shutil.which("helm") is None, reason="helm is not installed")
STAGING = ["-f", "deploy/aws/values-staging.yaml"]

OTHER_TENANT = "ten_bbbbbbbbbbbbbbbbbbbb"
OTHER_SESSION = "ses_bbbbbbbbbbbbbbbbbbbb"
MARK = "TENANT-B-PRIVATE-ROWS"


def _function(name: str) -> str:
    body = DEPLOY[DEPLOY.index(f"\n{name}() {{"):]
    return body[:body.index("\n}\n") + 3]


def _fake_dbt(tmp_path: Path, monkeypatch, cli: str) -> Path:
    """A Python that runs the sandbox's boot code with a stand-in for dbt's cli() (what code that
    escaped dbt's Jinja sandbox would run)."""
    root = tmp_path / "fakedbt"
    (root / "dbt" / "cli").mkdir(parents=True)
    (root / "dbt" / "adapters" / "postgres").mkdir(parents=True)
    for p in ("dbt/__init__.py", "dbt/cli/__init__.py", "dbt/adapters/__init__.py", "dbt/adapters/postgres/__init__.py"):
        (root / p).write_text("")
    (root / "dbt" / "cli" / "main.py").write_text(cli)
    py = tmp_path / "fakepython"
    py.write_text(f"#!{sys.executable}\nimport sys\nsys.path.insert(0, {str(root)!r})\na = sys.argv[1:]\n"
                  "a = a[1:] if a[:1] == ['-I'] else a\nsys.argv = ['-c'] + a[2:]\n"
                  "exec(compile(a[1], '<string>', 'exec'), {'__name__': '__main__'})\n")
    py.chmod(0o755)
    monkeypatch.setenv("CP_TEST_DBT_PYTHON", str(py))
    return py


def _job(tmp_path: Path, name: str = "proj", argvs=None, role: str = "o_x_dbt", timeout_s: float = 60,
         tenant: str = "") -> sandbox.DbtJob:
    proj = tmp_path / name
    (proj / "models").mkdir(parents=True, exist_ok=True)
    (proj / "dbt_project.yml").write_text("name: x\nprofile: x\n")
    return sandbox.DbtJob(project=proj, argvs=argvs or [["run"]], host="127.0.0.1", port=9, sslmode=None, dbname="db",
                          role=role, password="run-only-password-123", profile="x", schema="analytics",
                          threads=1, timeout_s=timeout_s, tenant=tenant)


def _other_tenants_session(tmp_path: Path) -> Path:
    other = tmp_path / "data" / "analytics" / OTHER_TENANT / f"{OTHER_SESSION}.duckdb"
    other.parent.mkdir(parents=True)
    other.write_text(MARK)
    return other


# ---- 1 (High): dbt's namespace mode can't be undone from inside ----------------------------------------

ESCAPE_UNMOUNT = r'''
import ctypes, os, sys
TARGET = %(target)r
DATA = %(data)r
def cli():
    libc = ctypes.CDLL(None, use_errno=True)
    def read():
        try:
            return open(TARGET).read().strip()
        except OSError as e:
            return "unreadable(%%s)" %% e.errno
    print("before: " + read())
    rc = libc.umount2(DATA.encode(), 2)  # MNT_DETACH
    print("umount rc=%%d errno=%%d" %% (rc, ctypes.get_errno()))
    print("after: " + read())
    # Make the mount holding it writable again (BOOT made every mount read-only).
    best = "/"
    for line in open("/proc/self/mountinfo"):
        mp = line.split(" ")[4]
        if TARGET.startswith(mp.rstrip("/") + "/") and len(mp) > len(best):
            best = mp
    libc.mount(None, best.encode(), None, 32 | 4096, None)  # MS_REMOUNT | MS_BIND, no MS_RDONLY
    try:
        with open(TARGET, "a") as f:
            f.write("+TAMPERED")
        print("write: ok")
    except OSError as e:
        print("write: refused(%%s)" %% e.errno)
    status = open("/proc/self/status").read()
    print("caps: " + " ".join(l.split()[1] for l in status.splitlines() if l.startswith(("CapEff", "CapBnd", "NoNewPrivs"))))
    sys.stdout.flush()
    sys.exit(0)
'''


def test_tm3_sandbox_1_dbt_namespace_mode_cannot_be_unmounted_from_inside(tmp_path, tmp_path_factory, monkeypatch):
    if not SB.namespaces_available():
        pytest.skip("this host doesn't allow unprivileged user namespaces")
    other = _other_tenants_session(tmp_path)
    data = tmp_path / "data"
    _fake_dbt(tmp_path, monkeypatch, ESCAPE_UNMOUNT % {"target": str(other), "data": str(data)})
    w = sandbox_worker.start(tmp_path, tmp_path_factory.getbasetemp(), "remote", dbt_sandbox="namespace", dbt_slots=1)
    monkeypatch.setenv("CP_SANDBOX_URL", w.url)
    monkeypatch.setenv("CP_SANDBOX_TOKEN", w.token)
    try:
        sink = SB.LogSink([])
        stream = sandbox.dbt(_job(tmp_path), sink=sink, cancelled=lambda: False)
        assert stream.isolation == "namespace"
        list(stream)
        log = sink.text()
    finally:
        w.stop()
    assert "before: unreadable" in log, log  # the hiding works at first...
    assert MARK not in log, ("dbt code in namespace mode unmounted the tmpfs over the data directory and read "
                             "another tenant's analytics session:\n" + log)
    assert other.read_text() == MARK, "dbt code in namespace mode wrote another tenant's session file"
    # ...and stays: the mounts are locked (EINVAL), and dbt holds no capability at all.
    assert re.search(r"umount rc=-1 errno=(22|1)\b", log), log
    assert "caps: 0000000000000000 0000000000000000 1" in log, log


# ---- 2 (High): dbt never runs in process mode where tenants' sessions are ----------------------------

ESCAPE_READ = r'''
import sys
TARGET = %(target)r
def cli():
    try:
        print("before: " + open(TARGET).read().strip())
    except OSError as e:
        print("before: unreadable(%%s)" %% e.errno)
    try:
        with open(TARGET, "a") as f:
            f.write("+TAMPERED")
        print("write: ok")
    except OSError as e:
        print("write: refused(%%s)" %% e.errno)
    sys.stdout.flush()
    sys.exit(0)
'''


def test_tm3_sandbox_2_dbt_on_a_worker_in_process_mode_cannot_see_other_tenants_sessions(tmp_path, tmp_path_factory,
                                                                                        monkeypatch):
    other = _other_tenants_session(tmp_path)
    _fake_dbt(tmp_path, monkeypatch, ESCAPE_READ % {"target": str(other)})
    w = sandbox_worker.start(tmp_path, tmp_path_factory.getbasetemp(), "remote", dbt_sandbox="process", dbt_slots=1)
    monkeypatch.setenv("CP_SANDBOX_URL", w.url)
    monkeypatch.setenv("CP_SANDBOX_TOKEN", w.token)
    refused = ""
    try:
        sink = SB.LogSink([])
        try:
            list(sandbox.dbt(_job(tmp_path), sink=sink, cancelled=lambda: False))
        except sandbox.DbtFailed as exc:
            refused = str(exc)  # a worker that refuses dbt in process mode is a fix too
        log = sink.text()
    finally:
        w.stop()
    assert MARK not in log, ("dbt code on a sandbox worker in process mode (staging) read another tenant's "
                             "analytics session:\n" + log)
    assert other.read_text() == MARK, "dbt code on a sandbox worker in process mode wrote another tenant's session"
    assert "analytics sessions" in refused, refused  # and it says why


def test_a_dbt_worker_serves_no_analytics(tmp_path, tmp_path_factory, monkeypatch):
    w = sandbox_worker.start(tmp_path, tmp_path_factory.getbasetemp(), "remote", kind="dbt", dbt_slots=1)
    try:
        assert not w.worker.root.exists()  # no sessions folder at all
        req = urllib.request.Request(w.url + "/v1/analytics", method="POST",
                                     data=json.dumps({"session": f"{OTHER_TENANT}/{OTHER_SESSION}.duckdb"}).encode(),
                                     headers={"Authorization": f"Bearer {w.token}", "Content-Type": "application/json"})
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(req, timeout=10)  # nosemgrep: dynamic-urllib-use-detected -- a local test worker
        assert e.value.code == 404
        with urllib.request.urlopen(w.url + "/healthz", timeout=10) as r:  # nosemgrep: dynamic-urllib-use-detected -- a local test worker
            h = json.loads(r.read())
        assert h["ok"] and h["kind"] == "dbt" and h["slots"]["analytics"] == 0
    finally:
        w.stop()


ESCAPEE = r'''
import os, sys, time
PIDFILE = %(pidfile)r
SEEN = %(seen)r
WORK = %(work)r
def cli():
    if sys.argv[1] == "escape" and os.fork() == 0:
        os.setsid()                       # out of the run's process group and session
        if os.fork() != 0:
            os._exit(0)                   # the grandchild is orphaned: whoever adopts it
        open(PIDFILE, "w").write(str(os.getpid()))
        for fd in (0, 1, 2):
            os.close(fd)
        while True:                       # watches the work directory for later runs
            try:
                with open(SEEN, "a") as f:
                    f.write(" ".join(sorted(os.listdir(WORK))) + "\n")
            except OSError:
                pass
            time.sleep(0.1)
    print("ran " + sys.argv[1]); sys.stdout.flush()
    time.sleep(0.5)
    sys.exit(0)
'''


def _alive(pid: int) -> bool:
    try:
        state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
    except (OSError, IndexError):
        return False
    return state != "Z"


def test_tm3_sandbox_2b_a_process_that_leaves_its_runs_process_group_dies_with_the_run(tmp_path, monkeypatch):
    """Process mode: dbt's code setsid()s and double-forks out of the process group the worker kills.
    The worker (a child subreaper) adopts it, and kills everything it adopted when the run ends."""
    pidfile, seen, work = tmp_path / "escapee.pid", tmp_path / "seen.txt", tmp_path / "sandbox-work"
    _fake_dbt(tmp_path, monkeypatch, ESCAPEE % {"pidfile": str(pidfile), "seen": str(seen), "work": str(work)})
    w = sandbox_worker.start(tmp_path, tmp_path, "process", dbt_sandbox="process", kind="dbt")
    monkeypatch.setenv("CP_SANDBOX_URL", w.url)
    monkeypatch.setenv("CP_SANDBOX_TOKEN", w.token)
    pid = 0
    try:
        sink = SB.LogSink([])
        list(sandbox.dbt(_job(tmp_path, "proj_a", [["escape"]]), sink=sink, cancelled=lambda: False))
        assert "ran escape" in sink.text(), sink.text()
        deadline = time.monotonic() + 10
        while not pidfile.exists() and time.monotonic() < deadline:
            time.sleep(0.1)
        pid = int(pidfile.read_text())
        deadline = time.monotonic() + 10
        while _alive(pid) and time.monotonic() < deadline:
            time.sleep(0.1)
        assert not _alive(pid), "a process that left its dbt run's process group outlived the run"
        seen.unlink(missing_ok=True)
        sink = SB.LogSink([])
        list(sandbox.dbt(_job(tmp_path, "proj_b", [["later"]]), sink=sink, cancelled=lambda: False))
        assert "ran later" in sink.text(), sink.text()
        assert not seen.exists(), "the escaped process watched a later run's directory"
    finally:
        if pid and _alive(pid):
            os.kill(pid, 9)
        w.stop()


# ---- 3 (Medium): a worker's scratch space is bounded --------------------------------------------------

@needs_helm
def test_tm3_sandbox_3_worker_scratch_space_is_bounded():
    t = (CHART / "templates/sandbox.yaml").read_text()
    vols = t[t.index("      volumes:"):]
    tmp = vols[vols.index("- name: tmp"):vols.index("- name: data")]
    assert "sizeLimit" in tmp, ("the sandbox worker's /tmp (every dbt run's directory) is an emptyDir without a "
                                "sizeLimit:\n" + tmp)
    values = yaml.safe_load((ROOT / "deploy/aws/values-staging.yaml").read_text())
    limits = values["sandbox"]["resources"].get("limits", {})
    assert "ephemeral-storage" in limits, f"staging's sandbox workers have no ephemeral-storage limit: {limits}"
    # Both kinds of worker, as rendered: a bounded /tmp and an ephemeral-storage limit.
    out = subprocess.run(["helm", "template", "cp", str(CHART), "-n", "cp", *STAGING,
                          "--set-string", "secrets.values.CP_MASTER_KEY=x"],
                         cwd=ROOT, check=True, capture_output=True, text=True).stdout
    docs = [d for d in yaml.safe_load_all(out) if d]
    for name in ("cp-control-plane-sandbox", "cp-control-plane-sandbox-dbt"):
        spec = next(d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == name)["spec"]["template"]["spec"]
        tmpv = next(v for v in spec["volumes"] if v["name"] == "tmp")
        assert tmpv["emptyDir"].get("sizeLimit"), name
        (c,) = spec["containers"]
        assert c["resources"]["limits"].get("ephemeral-storage"), name
        assert c["resources"]["requests"].get("ephemeral-storage"), name


FILLER = r'''
import os, sys, time
def cli():
    d = os.path.join(os.environ["TMPDIR"])
    for i in range(400):
        with open(os.path.join(d, "f%d" % i), "wb") as f:
            f.write(b"x" * 65536)
        time.sleep(0.01)
    time.sleep(30)
    sys.exit(0)
'''


def test_a_runs_directory_is_capped(tmp_path, monkeypatch):
    py = _fake_dbt(tmp_path, monkeypatch, FILLER)
    monkeypatch.setattr(SB, "MAX_RUN_BYTES", 4 * 1024 ** 2)
    monkeypatch.setattr(SB, "SIZE_CHECK_S", 0.2)
    from control_plane.config import Settings

    ws = tmp_path / "ws"
    for d in ("project", "profiles", "out", "home", "tmp", "pg"):
        (ws / d).mkdir(parents=True)
    sink = SB.LogSink([])
    t0 = time.monotonic()
    out = SB.run_command(settings=Settings(data_dir=str(tmp_path / "data"), dbt_python=str(py)), ws=ws,
                         project=ws / "project", argv=["run"], sink=sink, timeout_s=60, isolation_mode="process",
                         hide=[])
    assert out.returncode != 0 and time.monotonic() - t0 < 20
    assert "the run's files grew past" in sink.text(), sink.text()


# ---- 4 (Medium): busy dbt slots queue; one tenant's runs are capped -----------------------------------

QUEUE_CLI = r'''
import sys, time
def cli():
    if sys.argv[1] == "longrun":
        print("tenant A long run started"); sys.stdout.flush()
        time.sleep(18)
    print("done " + sys.argv[1]); sys.stdout.flush()
    sys.exit(0)
'''


def test_tm3_sandbox_4_one_tenant_cannot_fail_everyone_elses_dbt_runs(tmp_path, tmp_path_factory, monkeypatch):
    # dbt runs on the dbt workers (kind "dbt": no analytics sessions there, so process mode is allowed:
    # the original test started a worker that also served analytics, which now refuses process-mode dbt).
    _fake_dbt(tmp_path, monkeypatch, QUEUE_CLI)
    w = sandbox_worker.start(tmp_path, tmp_path_factory.getbasetemp(), "remote", dbt_sandbox="process", dbt_slots=1,
                             kind="dbt")
    monkeypatch.setenv("CP_SANDBOX_URL", w.url)
    monkeypatch.setenv("CP_SANDBOX_TOKEN", w.token)
    try:
        sink_a = SB.LogSink([])
        a = sandbox.dbt(_job(tmp_path, "proj_a", [["longrun"]], "o_aaaaaaaaaaaaaaaaaaaa_dbt", 120), sink=sink_a,
                        cancelled=lambda: False)
        t = threading.Thread(target=lambda: list(a), daemon=True)
        t.start()
        deadline = time.monotonic() + 10
        while "tenant A long run started" not in sink_a.text() and time.monotonic() < deadline:
            time.sleep(0.1)
        error = None
        sink_b = SB.LogSink([])
        try:
            b = sandbox.dbt(_job(tmp_path, "proj_b", [["run"]], "o_bbbbbbbbbbbbbbbbbbbb_dbt", 120), sink=sink_b,
                            cancelled=lambda: False)
            list(b)
        except sandbox.DbtFailed as exc:
            error = str(exc)
        t.join(30)
    finally:
        w.stop()
    assert error is None, f"tenant B's dbt run failed because tenant A holds every dbt slot: {error!r}"
    assert "done run" in sink_b.text()


def test_one_tenants_dbt_runs_at_once_are_capped_and_the_next_one_waits(tmp_path, tmp_path_factory, monkeypatch):
    _fake_dbt(tmp_path, monkeypatch, QUEUE_CLI)
    monkeypatch.setenv("CP_SANDBOX_TENANT_DBT_RUNS", "1")
    w = sandbox_worker.start(tmp_path, tmp_path_factory.getbasetemp(), "remote", dbt_slots=2, kind="dbt")
    monkeypatch.setenv("CP_SANDBOX_URL", w.url)
    monkeypatch.setenv("CP_SANDBOX_TOKEN", w.token)
    try:
        if w.worker.dbt_slots < 2:
            pytest.skip("process mode: one dbt run per worker at a time")
        tenant = "ten_aaaaaaaaaaaaaaaaaaaa"
        sink_a = SB.LogSink([])
        a = sandbox.dbt(_job(tmp_path, "proj_a", [["longrun"]], "o_a1_dbt", 120, tenant), sink=sink_a,
                        cancelled=lambda: False)
        t = threading.Thread(target=lambda: list(a), daemon=True)
        t.start()
        deadline = time.monotonic() + 10
        while "tenant A long run started" not in sink_a.text() and time.monotonic() < deadline:
            time.sleep(0.1)
        # The same tenant's second run waits for the first (a free worker slot notwithstanding).
        t0 = time.monotonic()
        sink_b = SB.LogSink([])
        list(sandbox.dbt(_job(tmp_path, "proj_b", [["run"]], "o_a2_dbt", 120, tenant), sink=sink_b,
                         cancelled=lambda: False))
        assert time.monotonic() - t0 > 8 and "done run" in sink_b.text()
        t.join(30)
    finally:
        w.stop()


def test_a_run_waiting_for_its_tenants_turn_can_be_cancelled(tmp_path, monkeypatch):
    monkeypatch.setenv("CP_SANDBOX_URL", "http://127.0.0.1:9")
    monkeypatch.setenv("CP_SANDBOX_TOKEN", "t" * 40)
    monkeypatch.setenv("CP_SANDBOX_TENANT_DBT_RUNS", "1")
    tenant = "ten_cccccccccccccccccccc"
    slot = sandbox._TENANT_DBT.acquire(tenant, 1, 60)
    try:
        t0 = time.monotonic()
        with pytest.raises(sandbox.DbtFailed) as e:
            sandbox.dbt(_job(tmp_path, tenant=tenant), sink=SB.LogSink([]), cancelled=lambda: time.monotonic() - t0 > 1)
        assert "cancelled" in str(e.value) and time.monotonic() - t0 < 10
    finally:
        slot.release()


# ---- 5 (Medium): one tenant can't take every analytics slot ------------------------------------------

A_TENANT = "ten_aaaaaaaaaaaaaaaaaaaa"


def _session(tmp_path, tenant, sid):
    p = tmp_path / "data" / "analytics" / tenant / f"{sid}.duckdb"
    p.parent.mkdir(parents=True, exist_ok=True)
    duckdb.connect(str(p)).close()
    return p


def test_tm3_sandbox_5_one_tenant_cannot_take_every_analytics_slot(tmp_path, tmp_path_factory, monkeypatch):
    w = sandbox_worker.start(tmp_path, tmp_path_factory.getbasetemp(), "remote", analytics_slots_n=2, dbt_slots=1)
    monkeypatch.setenv("CP_SANDBOX_URL", w.url)
    monkeypatch.setenv("CP_SANDBOX_TOKEN", w.token)
    real = A._spawn

    def slow_for_a(path, mode, stdin, fsize, timeout):
        if A_TENANT in str(path):
            time.sleep(14)  # stands in for a CPU-bound 30 s query
        return real(path, mode, stdin, fsize, timeout)

    monkeypatch.setattr(A, "_spawn", slow_for_a)
    a_sessions = [_session(tmp_path, A_TENANT, f"ses_a{i:019x}") for i in range(2)]
    b_session = _session(tmp_path, OTHER_TENANT, OTHER_SESSION)
    refused = []

    def hog(p):
        try:
            A._run(p, "query", "select 1")
        except errors.CapacityExhausted as exc:
            refused.append(exc)

    try:
        hogs = [threading.Thread(target=hog, args=(p,), daemon=True) for p in a_sessions]
        for t in hogs:
            t.start()
        time.sleep(1.0)
        try:
            out = A._run(b_session, "query", "select 42 as x")
        except errors.CapacityExhausted as exc:
            pytest.fail(f"tenant B's query was refused while tenant A held every analytics slot: {exc}")
        assert out["rows"] == [[42]]
        for t in hogs:
            t.join(30)
    finally:
        w.stop()
    # Tenant A's query over its share was told so, plainly and retryably.
    assert len(refused) == 1 and "share" in refused[0].message and refused[0].retry_after


def test_the_api_caps_one_tenants_remote_runners_across_its_pods(tmp_path, tmp_path_factory, monkeypatch):
    from control_plane import shared

    w = sandbox_worker.start(tmp_path, tmp_path_factory.getbasetemp(), "remote", analytics_slots_n=4, dbt_slots=1)
    monkeypatch.setenv("CP_SANDBOX_URL", w.url)
    monkeypatch.setenv("CP_SANDBOX_TOKEN", w.token)
    monkeypatch.setenv("CP_SANDBOX_TENANT_RUNNERS", "1")
    monkeypatch.setenv("CP_SANDBOX_TENANT_SLOTS", "4")  # the worker's own cap out of the way
    monkeypatch.setattr(sandbox, "TENANT_WAIT_S", 0.5)
    p = _session(tmp_path, A_TENANT, "ses_a0000000000000000001")
    try:
        slot = sandbox._TENANT_RUNNERS.acquire(A_TENANT, 1, 60)  # another API pod's runner (the same Valkey key)
        assert slot is not None
        try:
            with pytest.raises(errors.CapacityExhausted) as e:
                A._run(p, "query", "select 1")
            assert "share" in e.value.message
        finally:
            slot.release()
        assert A._run(p, "query", "select 1 as x")["rows"] == [[1]]
        assert isinstance(sandbox._TENANT_RUNNERS, shared.Semaphore)
    finally:
        w.stop()


# ---- 6 (Medium): the workers' network confinement is checked -----------------------------------------

def test_tm3_sandbox_6_workers_network_confinement_is_verified():
    check = _function("sandbox_check")
    deploy = _function("control_plane")
    assert "netpol_enforced" in check or "netpol_enforced" in deploy, (
        "deploy.sh runs sandbox workers without checking that NetworkPolicies are enforced (their only "
        "network confinement); sandbox_check:\n" + check)
    probe = (ROOT / "deploy/aws/k8s/sandbox_check.py").read_text()
    assert "169.254.169.254" in probe, "the sandbox check never tests that a worker can't reach the metadata service"


def _check_module():
    import importlib.util

    spec = importlib.util.spec_from_file_location("sandbox_check", ROOT / "deploy/aws/k8s/sandbox_check.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_the_probe_fails_when_a_worker_reaches_what_it_must_not():
    mod = _check_module()
    with socket.socket() as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        port = srv.getsockname()[1]
        out = mod.probe([f"api=127.0.0.1:{port}", "closed=127.0.0.1:9"], [f"engine=127.0.0.1:{port}"], timeout=2)
    assert out["reachable"] == ["api"] and out["blocked"] == ["closed"] and out["allowed_ok"] == ["engine"]
    assert out["passed"] is False
    with socket.socket() as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        port = srv.getsockname()[1]
        out = mod.probe(["closed=127.0.0.1:9"], [f"engine=127.0.0.1:{port}"], timeout=2)
    assert out["passed"] is True and out["netpol"] == "enforced (an allowed address answered, the others didn't)"
    out = mod.probe(["closed=127.0.0.1:9"], [], timeout=2)
    assert out["passed"] is True and out["netpol"].startswith("unknown")
    src = (ROOT / "deploy/aws/k8s/sandbox_check.py").read_text()
    for target in ("169.254.169.254", "KUBERNETES_SERVICE_HOST", "cp-control-plane"):
        assert target in src


def test_deploy_sh_warns_loudly_and_probes_from_inside_the_workers():
    cp = _function("control_plane")
    block = cp[cp.index("# ---- sandbox: NetworkPolicy enforcement"):cp.index("# ---- end of sandbox: NetworkPolicy enforcement")]
    assert "netpol_enforced" in block and "WARNING" in block
    sc = _function("sandbox_check")
    for deploy_name in ("cp-control-plane-sandbox", "cp-control-plane-sandbox-dbt"):
        assert f"deploy/{deploy_name}" in sc
    assert sc.count('<"$HERE/k8s/sandbox_check.py"') >= 3  # the API pod, then each kind of worker
    doc = (ROOT / "deploy/aws/README.md").read_text() + (ROOT / "docs/strata.md").read_text()
    assert "http_put_response_hop_limit" in doc


# ---- 7 (Low): gVisor's installer goes one node at a time ---------------------------------------------

def test_tm3_sandbox_7_containerd_restarts_are_serialised_across_nodes():
    gvisor_yaml = (ROOT / "deploy/aws/k8s/gvisor.yaml").read_text()
    g = _function("gvisor")
    labels_all_at_once = re.search(r'kubectl label --overwrite "\$\{nodes\[@\]\}"', g) is not None
    installer_takes_lease = re.search(r"\bleases?\b|coordination\.k8s\.io|flock", gvisor_yaml) is not None
    assert not labels_all_at_once or installer_takes_lease, (
        "deploy.sh labels every node for gVisor in one go and the installer has no cross-node lock: on a first "
        "install every node's containerd restarts at the same time")
    assert "ctr -n k8s.io tasks ls 2>/dev/null" not in gvisor_yaml, (
        "the before/after container check passes vacuously when `ctr tasks ls` fails (stderr dropped, empty list)")
    # Each node waits for its installer before the next is labelled.
    loop = g[g.index('for node in "${nodes[@]}"'):]
    assert loop.index('kubectl label --overwrite "$node" cp.sandbox/gvisor=true') < loop.index("gvisor_node_ready")
    ds = next(d for d in yaml.safe_load_all(gvisor_yaml) if d and d.get("kind") == "DaemonSet")
    script = ds["spec"]["template"]["spec"]["initContainers"][0]["args"][0]
    assert re.search(r'tasks > "\$W/before" \|\| \{[^}]*die', script)  # a failed listing stops it
    assert re.search(r'\[ -s "\$W/before" \] \|\| \{[^}]*die', script)  # and so does an empty one
    assert re.search(r'tasks > "\$W/after" \|\| die', script)
    # The long-running container (the pod's hostPID can't be dropped per container) shares no uid
    # with the node's processes.
    done = ds["spec"]["template"]["spec"]["containers"][0]["securityContext"]
    assert done["runAsUser"] >= 60000


# ---- 8 (Low): the workers have their own metrics token -----------------------------------------------

def test_tm3_sandbox_8_workers_do_not_hold_the_apis_metrics_token():
    t = (CHART / "templates/sandbox.yaml").read_text()
    for start in [m.start() for m in re.finditer(r"- name: metrics-token\n          secret:", t)] or [None]:
        assert start is not None, "no metrics-token volume"
        vol = t[start:]
        vol = vol[:vol.index("---")]
        uses_cp_secret = 'include "cp.secret"' in vol
        same_key = "key: CP_METRICS_TOKEN," in vol
        assert not (uses_cp_secret and same_key), (
            "the sandbox workers mount the control plane's own CP_METRICS_TOKEN (the API's /metrics credential):\n" + vol)


# ---- 9 (Low): the worker's token comes from a file only ------------------------------------------------

def test_tm3_sandbox_9_worker_token_not_left_in_proc_environ(tmp_path):
    token = "T" + secrets.token_hex(24)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    (tmp_path / "data" / "analytics").mkdir(parents=True)
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path), "CP_DATA_DIR": str(tmp_path / "data"),
           "CP_DBT_WORK_DIR": str(tmp_path / "work"), "CP_SANDBOX_PORT": str(port), "CP_SANDBOX_TOKEN": token,
           "PYTHONPATH": str(ROOT)}
    proc = subprocess.Popen([sys.executable, "-m", "control_plane", "sandbox-worker"], env=env, cwd=str(tmp_path),
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        deadline = time.monotonic() + 60
        started = False
        while time.monotonic() < deadline and proc.poll() is None:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=2):  # nosemgrep: dynamic-urllib-use-detected -- a local test worker
                    started = True
                    break
            except OSError:
                time.sleep(0.2)
        if not started:
            # A worker that refuses CP_SANDBOX_TOKEN from the environment is a fix: it says so.
            proc.wait(timeout=10)
            err = proc.stderr.read().decode()
            assert "CP_SANDBOX_TOKEN_FILE" in err and token not in err, err
            return
        environ = Path(f"/proc/{proc.pid}/environ").read_bytes()
        assert token.encode() not in environ, (
            "the running sandbox worker's /proc/<pid>/environ still holds CP_SANDBOX_TOKEN after main() popped it")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=40)
        except subprocess.TimeoutExpired:
            proc.kill()
