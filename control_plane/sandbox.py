"""The sandbox worker: customer code (analytics runners, dbt) in pods of its own.

    python -m control_plane sandbox-worker        # the worker (chart: Deployments <release>-control-plane-sandbox
                                                  # for analytics, <release>-control-plane-sandbox-dbt for dbt)

Strata runs customer-supplied code in two places: the analytics runner (a DuckDB query, import or
compaction on a session's file: control_plane/strata/analytics.py, which dashboards and notebooks
use too) and dbt (control_plane/strata/dbt). Both already run as separate processes under their own
limits and confinement (RLIMITs, DuckDB's lockdown and allowed_paths, statement vetting; dbt's
stripped environment, namespaces where the kernel allows them, its socket bridge and per-run role).

With CP_SANDBOX_URL set, the API and the controller send that work to the sandbox workers instead
of starting the processes themselves (dbt to CP_SANDBOX_DBT_URL when that is set). A worker runs the
very same process (the same RUNNER, the same dbt boot code) with the same protections, in a pod that
holds no platform secret and, with the chart's sandbox.runtimeClassName, runs under gVisor (runsc):
another kernel boundary around all of it (docs/strata.md, "Sandbox workers"). Unset, the processes
start locally, as before (tests, local development).

Two kinds of worker (CP_SANDBOX_KIND), so that dbt never runs where tenants' data is:
  analytics  mounts the analytics sessions (read-write) and the sample datasets (read-only), runs
             no dbt, and may reach nothing at all over the network;
  dbt        mounts no data whatever, runs no analytics job, and may reach only DNS and the engine's
             Postgres port (dbt's bridge). In process mode (no user namespaces: runc with its
             default seccomp profile) it runs one dbt run at a time and, as its processes' child
             subreaper, kills everything a run left behind (a process that left the run's process
             group with setsid() included) when the run ends (TM-SANDBOX-11);
  all        both (tests, local development). A worker that can see analytics sessions refuses dbt
             in process mode: nothing would hide the sessions from it (TM-SANDBOX-11).

Fair shares: one tenant holds at most half of a worker's analytics slots (CP_SANDBOX_TENANT_SLOTS)
and, across the API pods (shared limits: Valkey), CP_SANDBOX_TENANT_RUNNERS remote runners and
CP_SANDBOX_TENANT_DBT_RUNS dbt runs at once; a dbt run waits for a slot until its deadline instead
of failing (TM-SANDBOX-13, TM-SANDBOX-14).

The channel: plain HTTP inside the cluster, every job request authenticated with a shared secret
(Authorization: Bearer; CP_SANDBOX_TOKEN / CP_SANDBOX_DBT_TOKEN on the API and controller side,
CP_SANDBOX_TOKEN_FILE on the worker: a mounted file, never the environment, which dbt's namespace
sandbox hides), and reachable only from the API and controller pods (the chart's NetworkPolicies).
No TLS on that hop: an accepted risk while NetworkPolicies are enforced (TM-SANDBOX-17).

  POST /v1/analytics   one runner job: {session, mode, stdin, fsize, timeout}
                       -> {returncode, stdout, stderr} or {timed_out: true}; 429 when every slot is
                       busy ({"error": "busy"}) or the tenant holds its share ({"error": "tenant"})
  POST /v1/dbt         one dbt run (all its commands): the project as a gzipped tar, the target, the
                       commands -> a stream of JSON lines: hello, log, outcome (one per command), done
  GET  /healthz        readiness (no secret needed): the runtime (gvisor or runc), slots, dbt
  GET  /metrics        Prometheus text (the workers' own metrics token, CP_METRICS_TOKEN_FILE): jobs,
                       durations, failures, busy slots

A worker that is down is never silently replaced by a local process: with CP_SANDBOX_URL set, a job
that can't reach a worker is refused as retryable (503).
"""
from __future__ import annotations

import base64
import hmac
import http.client
import io
import json
import logging
import os
import re
import select
import shutil
import signal
import socket
import subprocess
import tarfile
import tempfile
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from . import errors, shared

log = logging.getLogger("control_plane.sandbox")

PORT = 8090
SLOT_WAIT_S = 3.0               # a job waits this long on a worker for a slot, then gets 429
BUSY_RETRY_S = 10.0             # the client retries a busy analytics answer (another worker, maybe) this long
TENANT_WAIT_S = 5.0             # an analytics job waits this long for its tenant's share (API side)
MAX_BODY = 80 * 1024 ** 2       # a dbt project (40 MB unpacked at most, source.py) base64'd in JSON
MAX_STDIN = 8 * 1024 ** 2       # a runner's input: the SQL (100 KB), dataset file lists, an import spec
MAX_STDERR = 4000
MAX_TIMEOUT_S = 3600
HEARTBEAT_S = 10.0
# What the worker process itself keeps beside its runners (and, under gVisor, the sandbox kernel's own
# memory): the rest of the pod's memory limit is shared out in runner budgets (analytics.RUNNER_BUDGET_BYTES).
WORKER_RESERVE_BYTES = 512 * 1024 ** 2

_SAFE_ID = re.compile(r"^[a-z]{3}_[0-9a-f]{20}$")
_IMPORT_CSV = re.compile(r"^[a-z]{3}_[0-9a-f]{20}\.duckdb\.import-[A-Za-z0-9_]{1,32}\.csv$")
_MODES = ("query", "read", "import", "compact")
KINDS = ("all", "analytics", "dbt")

# One tenant's share, across every API and controller pod of the region (shared limits: Valkey, or
# this process's own without it). Keyed by tenant ID.
_TENANT_RUNNERS = shared.Semaphore("sandbox.analytics")
_TENANT_DBT = shared.Semaphore("sandbox.dbt")


# ---- the API's side ------------------------------------------------------------------------------------

def url() -> str:
    """The workers' address (CP_SANDBOX_URL), "" when work runs locally."""
    return os.environ.get("CP_SANDBOX_URL", "").strip().rstrip("/")


def enabled() -> bool:
    return bool(url())


def dbt_url() -> str:
    """Where dbt runs go: CP_SANDBOX_DBT_URL (the dbt workers), else CP_SANDBOX_URL."""
    return os.environ.get("CP_SANDBOX_DBT_URL", "").strip().rstrip("/") or url()


def dbt_enabled() -> bool:
    return bool(dbt_url())


def _env_int(name: str, default: int) -> int:
    v = os.environ.get(name, "").strip()
    return int(v) if v.isdigit() else default


def tenant_runners() -> int:
    """Remote analytics runners one tenant may have at once, region-wide (0: no cap)."""
    return _env_int("CP_SANDBOX_TENANT_RUNNERS", 2)


def tenant_dbt_runs() -> int:
    """dbt runs one tenant may have on the workers at once, region-wide (0: no cap)."""
    return _env_int("CP_SANDBOX_TENANT_DBT_RUNS", 1)


def _read_token(value: str, path: str) -> str:
    if value:
        return value.strip()
    if path:
        try:
            return Path(path).read_text().strip()
        except OSError:
            return ""
    return ""


def client_token() -> str:
    return _read_token(os.environ.get("CP_SANDBOX_TOKEN", ""), os.environ.get("CP_SANDBOX_TOKEN_FILE", ""))


def dbt_token() -> str:
    """The dbt workers' token (CP_SANDBOX_DBT_TOKEN), else the analytics workers' one."""
    return _read_token(os.environ.get("CP_SANDBOX_DBT_TOKEN", ""), os.environ.get("CP_SANDBOX_DBT_TOKEN_FILE", "")) \
        or client_token()


def _down(what: str, why: str) -> errors.Unavailable:
    log.warning("sandbox worker unavailable for %s: %s", what, why)
    return errors.Unavailable(f"{what} can't run right now: the sandbox that runs it isn't reachable",
                              retry_after=5, scope="sandbox", next_step="Retry in a moment.")


def _connection(timeout: float, base: str | None = None) -> http.client.HTTPConnection:
    u = urlsplit(url() if base is None else base)
    if u.scheme != "http" or not u.hostname:
        raise ValueError("CP_SANDBOX_URL must be http://host:port")
    return http.client.HTTPConnection(u.hostname, u.port or PORT, timeout=timeout)


def _headers(token: str, kind: str = "application/json") -> dict:
    return {"Authorization": f"Bearer {token}", "Content-Type": kind, "Connection": "close"}


@dataclass
class Completed:
    """What subprocess.run returns, as far as analytics._run reads it."""
    returncode: int | None
    stdout: str
    stderr: str


def session_ref(path: Path) -> str:
    """A session's file as the worker names it: <tenant>/<session>.duckdb under its analytics root."""
    return f"{path.parent.name}/{path.name}"


def analytics(path: Path, mode: str, stdin: str, fsize: int, timeout: float) -> Completed:
    """One analytics runner job on a worker: the same process analytics._spawn starts locally.
    Raises subprocess.TimeoutExpired as _spawn does, CapacityExhausted when every worker stays busy,
    and Unavailable (503, retryable) when no worker answers."""
    what = "analytics"
    token = client_token()
    if not token:
        raise _down(what, "CP_SANDBOX_URL is set but CP_SANDBOX_TOKEN is not")
    if mode == "import":
        spec = json.loads(stdin)
        spec["csv"] = Path(spec["csv"]).name  # staged next to the session; the worker finds it there
        stdin = json.dumps(spec)
    body = json.dumps({"session": session_ref(path), "mode": mode, "stdin": stdin, "fsize": int(fsize),
                       "timeout": float(timeout)}).encode()
    # The tenant's share across the API pods (TM-SANDBOX-14): taken before a worker slot is.
    share = tenant_runners()
    slot = None
    if share:
        slot = _TENANT_RUNNERS.acquire(path.parent.name, share, timeout + SLOT_WAIT_S + BUSY_RETRY_S + 60,
                                       wait_s=TENANT_WAIT_S)
        if slot is None:
            raise _over_share(share)
    try:
        return _analytics_call(body, token, timeout)
    finally:
        if slot is not None:
            slot.release()


def _over_share(n: int | None) -> errors.CapacityExhausted:
    many = f"{n} analytics queries" if n else "its share of analytics queries"
    return errors.CapacityExhausted(
        f"your organization is already running {many} at once, its share of the shared analytics sandbox",
        retry_after=5, scope="analytics.tenant", next_step="Retry when one of them finishes.")


def _analytics_call(body: bytes, token: str, timeout: float) -> Completed:
    what = "analytics"
    deadline = time.monotonic() + BUSY_RETRY_S
    while True:
        try:
            conn = _connection(timeout + SLOT_WAIT_S + 30)
            try:
                conn.request("POST", "/v1/analytics", body=body, headers=_headers(token))
                r = conn.getresponse()
                data = r.read(MAX_STDIN + 2 * 1024 ** 2)
            finally:
                conn.close()
        except (OSError, http.client.HTTPException, ValueError) as exc:
            raise _down(what, f"{type(exc).__name__}: {exc}") from None
        if r.status == 429:
            if time.monotonic() < deadline:
                time.sleep(0.5)  # a new connection: the Service may pick another worker
                continue
            try:
                busy = json.loads(data)
            except ValueError:
                busy = {}
            if busy.get("error") == "tenant":
                raise _over_share(None)
            raise errors.CapacityExhausted("analytics is at capacity right now", retry_after=5,
                                           next_step="Retry in a few seconds.")
        if r.status == 404:
            # The worker doesn't see the file the API does: the data volume isn't shared with it.
            raise _down(what, "the worker can't see the session's file (is the data volume shared with it?)")
        if r.status != 200:
            raise _down(what, f"HTTP {r.status}" + (" (the worker refused the token)" if r.status in (401, 403) else ""))
        try:
            out = json.loads(data)
        except ValueError:
            raise _down(what, "an unreadable answer") from None
        if out.get("timed_out"):
            raise subprocess.TimeoutExpired("analytics runner", timeout)
        return Completed(out.get("returncode"), out.get("stdout") or "", out.get("stderr") or "")


@dataclass
class DbtJob:
    project: Path            # the fetched, checked project directory
    argvs: list[list[str]]   # dbt commands, in order (deps first when the project has local packages)
    host: str                # the engine, which the worker's bridge forwards to
    port: int
    sslmode: str | None
    dbname: str
    role: str
    password: str            # this run's only
    profile: str
    schema: str
    threads: int
    timeout_s: float
    tenant: str = ""         # whose run: one tenant's runs at once are capped (CP_SANDBOX_TENANT_DBT_RUNS)
    queue_s: float = 0.0     # how long it may wait for a slot (0: timeout_s), within the run's deadline


@dataclass
class DbtStream:
    """A dbt run on a worker: `isolation` and `runtime` once it started, then iterate (argv, Outcome)."""
    isolation: str
    runtime: str
    _resp: http.client.HTTPResponse
    _conn: http.client.HTTPConnection
    _sock: socket.socket | None
    _sink: object
    _stop: threading.Event = field(default_factory=threading.Event)
    finished: bool = False   # the worker said it was done (else it was cut off, or refused: `error`)
    error: str = ""
    _slot: object = None     # the tenant's share, held until the run is over

    def __iter__(self):
        from .strata.dbt.sandbox import Outcome

        try:
            while True:
                ev = _next_event(self._resp)
                if ev is None:
                    return
                if "log" in ev:
                    self._sink.add(str(ev["log"]))
                elif "outcome" in ev:
                    o = ev["outcome"]
                    yield list(o.get("argv") or []), Outcome(
                        returncode=int(o.get("returncode", 1)), timed_out=bool(o.get("timed_out")),
                        run_results=o.get("run_results"), manifest=o.get("manifest"),
                        elapsed_s=float(o.get("elapsed_s") or 0))
                elif "error" in ev:
                    self.error = str(ev["error"])
                    return
                elif ev.get("done"):
                    self.finished = True
                    return
        except (OSError, http.client.HTTPException, ValueError, AttributeError):
            return  # cut off: the caller tells a cancellation from a lost worker (finished stays False)
        finally:
            self.close()
            self._resp.close()
            self._conn.close()

    def close(self) -> None:
        """Stop the run: the worker sees the connection close and kills what is running."""
        self._stop.set()
        slot, self._slot = self._slot, None
        if slot is not None:
            slot.release()
        try:
            if self._sock is not None:  # the response holds it now: the connection let go of it
                self._sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


class DbtFailed(Exception):
    """The worker refused or couldn't start the run (the message is for the run's summary)."""


def _next_event(resp) -> dict | None:
    while True:
        line = resp.readline(64 * 1024 ** 2)
        if not line:
            return None
        line = line.strip()
        if not line:
            continue
        ev = json.loads(line)
        if ev.get("hb"):
            continue
        return ev


def dbt(job: DbtJob, *, sink, cancelled) -> DbtStream:
    """Start a dbt run on a worker. `sink` gets the run's (redacted) log lines; `cancelled()` is
    polled, and when it says so the connection is closed (the worker then kills the run).

    A run waits for its turn instead of failing (TM-SANDBOX-13): first for its tenant's share
    (CP_SANDBOX_TENANT_DBT_RUNS at once, region-wide), then for a worker's slot, until `queue_s`
    (else `timeout_s`) has passed; only then, or when cancelled while it waits, DbtFailed."""
    what = "dbt"
    token = dbt_token()
    if not token:
        raise _down(what, "CP_SANDBOX_URL is set but CP_SANDBOX_TOKEN is not")
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        tf.add(str(job.project), arcname=".", recursive=True)
    body = json.dumps({"project_tgz": base64.b64encode(buf.getvalue()).decode(), "argvs": job.argvs,
                       "host": job.host, "port": int(job.port), "sslmode": job.sslmode, "dbname": job.dbname,
                       "role": job.role, "password": job.password, "profile": job.profile, "schema": job.schema,
                       "threads": int(job.threads), "timeout_s": float(job.timeout_s)}).encode()
    deadline = time.monotonic() + max(BUSY_RETRY_S, float(job.queue_s or job.timeout_s))
    said = set()

    def waiting(why: str) -> None:
        if why not in said:
            said.add(why)
            sink.add(f"strata: queued: {why}")
        if cancelled():
            raise DbtFailed("the run was cancelled while it waited for a sandbox worker")
        if time.monotonic() >= deadline:
            raise DbtFailed(f"{why} for longer than the run may wait ({int(deadline - started)} s); "
                            "start the run again later")

    started = time.monotonic()
    share, slot = tenant_dbt_runs(), None
    if share:
        key = job.tenant or job.role
        runs = len(job.argvs) or 1
        ttl = max(BUSY_RETRY_S, float(job.queue_s or job.timeout_s)) + runs * float(job.timeout_s) + 300
        while slot is None:
            slot = _TENANT_DBT.acquire(key, share, ttl, wait_s=min(2.0, max(0.0, deadline - time.monotonic())))
            if slot is None:
                waiting(f"your organization's other dbt run{'s' if share != 1 else ''} ({share} at once) "
                        "must finish first")
    try:
        while True:
            conn = None
            try:
                conn = _connection(HEARTBEAT_S * 6, dbt_url())
                conn.request("POST", "/v1/dbt", body=body, headers=_headers(token))
                sock = conn.sock
                resp = conn.getresponse()
            except (OSError, http.client.HTTPException, ValueError) as exc:
                if conn is not None:
                    conn.close()
                raise _down(what, f"{type(exc).__name__}: {exc}") from None
            if resp.status == 429:
                conn.close()
                waiting("every sandbox worker is busy with other dbt runs")
                time.sleep(1)
                continue
            if resp.status != 200:
                conn.close()
                raise _down(what, f"HTTP {resp.status}")
            break
        try:
            hello = _next_event(resp)
        except (OSError, http.client.HTTPException, ValueError) as exc:
            conn.close()
            raise _down(what, f"{type(exc).__name__}: {exc}") from None
        if hello is None or "error" in hello:
            conn.close()
            if hello is not None:
                raise DbtFailed(str(hello["error"]))
            raise _down(what, "the worker closed the connection")
    except BaseException:
        if slot is not None:
            slot.release()
        raise
    info = hello.get("hello") or {}
    stream = DbtStream(isolation=str(info.get("isolation") or "?"), runtime=str(info.get("runtime") or "?"),
                       _resp=resp, _conn=conn, _sock=sock, _sink=sink, _slot=slot)

    def watch():
        while not stream._stop.wait(1.0):
            if cancelled():
                stream.close()
                return

    threading.Thread(target=watch, name="dbt-remote-cancel", daemon=True).start()
    return stream


# ---- the worker ----------------------------------------------------------------------------------------

def runtime() -> str:
    """gvisor when this process runs under gVisor (runsc), else runc (an ordinary container, or none)."""
    try:
        if "gvisor" in os.uname().release.lower():
            return "gvisor"
        if "gvisor" in Path("/proc/version").read_text().lower():
            return "gvisor"
    except OSError:
        pass
    return "runc"


def analytics_slots(limit: int | None = None, dbt_slots: int = 1) -> int:
    """Analytics runners one worker runs at once: CP_ANALYTICS_MAX_RUNNERS, else as many runner
    budgets as fit in the pod's memory beside the worker and its dbt slots, else by CPU."""
    from .strata import analytics as A

    env = os.environ.get("CP_ANALYTICS_MAX_RUNNERS", "")
    if env.isdigit() and int(env) > 0:
        return int(env)
    limit = A._cgroup_memory_limit() if limit is None else limit
    by_cpu = max(2, 2 * (os.cpu_count() or 1))
    if not limit:
        return by_cpu
    return max(1, min(by_cpu, (limit - WORKER_RESERVE_BYTES - dbt_slots * A.RUNNER_BUDGET_BYTES)
                      // A.RUNNER_BUDGET_BYTES))


class Metrics:
    def __init__(self):
        self.lock = threading.Lock()
        self.jobs: dict[tuple[str, str], int] = {}
        self.seconds: dict[str, float] = {}
        self.busy: dict[str, int] = {"analytics": 0, "dbt": 0}

    def done(self, kind: str, result: str, seconds: float) -> None:
        with self.lock:
            self.jobs[(kind, result)] = self.jobs.get((kind, result), 0) + 1
            if result not in ("busy", "refused", "tenant"):
                self.seconds[kind] = self.seconds.get(kind, 0.0) + seconds

    def enter(self, kind: str, d: int) -> None:
        with self.lock:
            self.busy[kind] += d

    def text(self, worker) -> str:
        out = ["# HELP cp_sandbox_jobs_total Jobs this sandbox worker answered, by kind and result.",
               "# TYPE cp_sandbox_jobs_total counter"]
        with self.lock:
            for (kind, result), n in sorted(self.jobs.items()):
                out.append(f'cp_sandbox_jobs_total{{kind="{kind}",result="{result}"}} {n}')
            out += ["# HELP cp_sandbox_job_seconds_total Time spent running jobs, by kind.",
                    "# TYPE cp_sandbox_job_seconds_total counter"]
            for kind, s in sorted(self.seconds.items()):
                out.append(f'cp_sandbox_job_seconds_total{{kind="{kind}"}} {s:.3f}')
            out += ["# HELP cp_sandbox_busy_slots Jobs running now, by kind.", "# TYPE cp_sandbox_busy_slots gauge"]
            for kind, n in sorted(self.busy.items()):
                out.append(f'cp_sandbox_busy_slots{{kind="{kind}"}} {n}')
        out += ["# HELP cp_sandbox_slots Jobs this worker runs at once, by kind.", "# TYPE cp_sandbox_slots gauge",
                f'cp_sandbox_slots{{kind="analytics"}} {worker.analytics_slots}',
                f'cp_sandbox_slots{{kind="dbt"}} {worker.dbt_slots}',
                "# HELP cp_sandbox_info The worker's runtime (gvisor or runc) and dbt isolation.",
                "# TYPE cp_sandbox_info gauge",
                f'cp_sandbox_info{{runtime="{worker.runtime}",dbt_isolation="{worker.dbt_isolation()}",'
                f'kind="{worker.kind}"}} 1']
        return "\n".join(out) + "\n"


class Worker:
    """What a worker serves, by its kind (KINDS): the analytics root (read-write) and the datasets
    (read-only) for analytics jobs; dbt runs."""

    def __init__(self, settings, token: str, *, analytics_root: Path | None = None,
                 datasets_roots: list[Path] | None = None, analytics_slots_n: int | None = None,
                 dbt_slots: int | None = None, metrics_token: str = "", kind: str | None = None):
        if len(token) < 32:
            raise SystemExit("the sandbox worker needs a token of at least 32 characters (CP_SANDBOX_TOKEN_FILE)")
        self.settings = settings
        self.token = token
        self.metrics_token = metrics_token
        self.kind = (kind or os.environ.get("CP_SANDBOX_KIND", "") or "all").strip().lower()
        if self.kind not in KINDS:
            raise SystemExit(f"CP_SANDBOX_KIND must be one of {', '.join(KINDS)}, not {self.kind!r}")
        self.root = (analytics_root or Path(settings.data_dir) / "analytics").resolve()
        ds = getattr(settings, "strata_datasets_dir", "") or str(Path(settings.data_dir) / "datasets")
        self.datasets = [p.resolve() for p in (datasets_roots or [Path(ds)])]
        self._isolation: str | None = None
        if self.kind == "analytics":
            self.dbt_slots = 0
        else:
            self.dbt_slots = dbt_slots if dbt_slots is not None else max(0, _env_int("CP_SANDBOX_DBT_SLOTS", 1))
            if self.dbt_slots > 1 and self.dbt_isolation() == "process":
                # Nothing hides one run's directory from another in process mode: one at a time.
                log.info("dbt in process mode: one run at a time on this worker (not %d)", self.dbt_slots)
                self.dbt_slots = 1
        if self.kind == "dbt":
            self.analytics_slots = 0
        else:
            self.analytics_slots = analytics_slots_n or analytics_slots(dbt_slots=self.dbt_slots)
        # One tenant's analytics jobs at once on this worker: half its slots (TM-SANDBOX-14).
        self.tenant_slots = _env_int("CP_SANDBOX_TENANT_SLOTS", 0) or max(1, self.analytics_slots // 2)
        self._a = threading.BoundedSemaphore(max(1, self.analytics_slots))
        self._d = threading.BoundedSemaphore(max(1, self.dbt_slots))
        self._tenants: dict[str, int] = {}
        self._tenant_cond = threading.Condition()
        self.runtime = runtime()
        self.metrics = Metrics()
        self.draining = threading.Event()
        self.inflight = 0
        self._lock = threading.Lock()
        self._runs: set[int] = set()  # the dbt commands running now (their first process)
        # The child subreaper of everything it starts (main()): what a dbt run leaves behind is then
        # adopted by this process, and `sweep` finds and kills it.
        self.reaper = False
        self._spawn_lock = threading.Lock()  # a command starting and being recorded, or a sweep

    def dbt_isolation(self) -> str:
        if self._isolation is None:
            from .strata.dbt import sandbox as SB

            try:
                self._isolation = SB.isolation(self.settings)
            except RuntimeError:
                self._isolation = "unavailable"
        return self._isolation

    def authorized(self, header: str | None) -> bool:
        given = (header or "").removeprefix("Bearer ").strip()
        return bool(given) and hmac.compare_digest(given.encode(), self.token.encode())

    def sees_sessions(self) -> bool:
        """Whether tenants' analytics sessions are within reach here (a dbt worker has none mounted)."""
        return self.kind != "dbt" or self.root.exists()

    def health(self) -> tuple[bool, dict]:
        if self.kind == "dbt":
            from .strata.dbt import sandbox as SB

            base = Path(SB.work_base(self.settings))
            ready = base.is_dir() and os.access(base, os.W_OK)
        else:
            ready = self.root.is_dir() and os.access(self.root, os.W_OK)
        ok = ready and not self.draining.is_set()
        return ok, {"ok": ok, "kind": self.kind, "runtime": self.runtime, "draining": self.draining.is_set(),
                    "slots": {"analytics": self.analytics_slots, "dbt": self.dbt_slots},
                    "busy": dict(self.metrics.busy), "dbt_isolation": self.dbt_isolation()}

    def sweep(self) -> int:
        """Kill every process below this worker that no running dbt command owns: what a finished
        run left behind, a process that left its process group with setsid() and was orphaned
        included (this worker adopted it). Only on a dbt worker that is its processes' subreaper
        (main()): there, nothing else runs below it. Returns how many were killed."""
        if not (self.reaper and self.kind == "dbt"):
            return 0
        from .strata.dbt import sandbox as SB

        me, killed = os.getpid(), 0
        for _ in range(200):  # a process that forks as fast as it is killed: until it has none left
            with self._spawn_lock:
                table = SB.process_table()
                with self._lock:
                    roots = set(self._runs)
                keep = set(roots)
                for r in roots:
                    keep |= SB.descendants(r, table)
                victims = [p for p in SB.descendants(me, table) if p not in keep]
                live = [p for p in victims if table[p][1] != "Z"]
                for pid in live:
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except OSError:
                        pass
                for pid in victims:
                    if table[pid][0] == me:  # adopted, now this process's to reap
                        try:
                            os.waitpid(pid, os.WNOHANG)
                        except ChildProcessError:
                            pass
            if not live:
                break
            killed += len(live)
            time.sleep(0.02)
        if killed:
            log.warning("dbt: killed %d process(es) a run left behind", killed)
        return killed

    # -- analytics -------------------------------------------------------------------------------------
    def session_path(self, ref: str) -> Path:
        tenant, _, name = str(ref).partition("/")
        if not (_SAFE_ID.match(tenant) and name.endswith(".duckdb") and _SAFE_ID.match(name[:-7])):
            raise ValueError("bad session reference")
        return self.root / tenant / name

    def _check_datasets(self, spec: dict) -> None:
        for tables in (spec.get("datasets") or {}).values():
            for files in tables.values():
                for f in files:
                    p = Path(f).resolve()
                    if not p.is_absolute() or not any(p.is_relative_to(r) for r in self.datasets):
                        raise ValueError("a dataset file outside the datasets")

    def _tenant_enter(self, tenant: str) -> bool:
        deadline = time.monotonic() + SLOT_WAIT_S
        with self._tenant_cond:
            while self._tenants.get(tenant, 0) >= self.tenant_slots:
                left = deadline - time.monotonic()
                if left <= 0:
                    return False
                self._tenant_cond.wait(left)
            self._tenants[tenant] = self._tenants.get(tenant, 0) + 1
            return True

    def _tenant_leave(self, tenant: str) -> None:
        with self._tenant_cond:
            n = self._tenants.get(tenant, 0) - 1
            if n > 0:
                self._tenants[tenant] = n
            else:
                self._tenants.pop(tenant, None)
            self._tenant_cond.notify_all()

    def analytics_job(self, job: dict) -> tuple[int, dict]:
        from .strata import analytics as A

        t0 = time.monotonic()
        try:
            path = self.session_path(job.get("session", ""))
            mode = job.get("mode")
            if mode not in _MODES:
                raise ValueError("bad mode")
            stdin = str(job.get("stdin", ""))
            fsize, timeout = int(job["fsize"]), float(job["timeout"])
            if len(stdin) > MAX_STDIN or fsize <= 0 or not 0 < timeout <= MAX_TIMEOUT_S:
                raise ValueError("bad limits")
            if mode == "import":
                spec = json.loads(stdin)
                if not _IMPORT_CSV.match(str(spec.get("csv", ""))) or not spec["csv"].startswith(path.name + "."):
                    raise ValueError("bad import file")
                spec["csv"] = str(path.parent / spec["csv"])
                stdin = json.dumps(spec)
            elif mode in ("query", "read"):
                self._check_datasets(json.loads(stdin))
        except (ValueError, KeyError, TypeError) as exc:
            self.metrics.done("analytics", "refused", 0)
            return 400, {"error": str(exc)[:200]}
        if not path.exists():
            self.metrics.done("analytics", "missing", 0)
            log.error("analytics job for a session file this worker can't see: is the data volume shared?")
            return 404, {"error": "no such session file here"}
        tenant = path.parent.name
        if not self._tenant_enter(tenant):
            self.metrics.done("analytics", "tenant", 0)
            return 429, {"error": "tenant", "limit": self.tenant_slots}
        try:
            if not self._a.acquire(timeout=SLOT_WAIT_S):
                self.metrics.done("analytics", "busy", 0)
                return 429, {"error": "busy"}
            self.metrics.enter("analytics", 1)
            try:
                try:
                    p = A._spawn(path, mode, stdin, fsize, timeout)
                except subprocess.TimeoutExpired:
                    self.metrics.done("analytics", "timeout", time.monotonic() - t0)
                    return 200, {"timed_out": True}
            finally:
                self.metrics.enter("analytics", -1)
                self._a.release()
        finally:
            self._tenant_leave(tenant)
        try:
            res = json.loads(p.stdout)
            result = "error" if res is None or "error" in res else "ok"
        except ValueError:
            result = "stopped"  # killed (memory, CPU time) or crashed: the API says which (_stopped)
        self.metrics.done("analytics", result, time.monotonic() - t0)
        log.info("analytics %s: %s in %.2fs (exit %s)", mode, result, time.monotonic() - t0, p.returncode)
        return 200, {"returncode": p.returncode, "stdout": p.stdout, "stderr": (p.stderr or "")[-MAX_STDERR:]}

    # -- dbt -------------------------------------------------------------------------------------------
    def dbt_job(self, job: dict, emit, gone: threading.Event, on_proc) -> None:
        """Runs a dbt run's commands, emitting events. The caller holds a dbt slot."""
        from .observability import redact
        from .strata.dbt import sandbox as SB

        try:
            mode = SB.isolation(self.settings)
        except RuntimeError as exc:
            emit({"error": str(exc)})
            return
        if mode == "process" and self.sees_sessions():
            # Process mode hides nothing (TM-SANDBOX-11): never where tenants' sessions are mounted.
            emit({"error": "this sandbox worker can see tenants' analytics sessions and can't hide them from dbt "
                           "(no user namespaces here: process mode); dbt runs on the dbt workers, which mount none"})
            return
        if not SB.dbt_available(self.settings):
            emit({"error": "dbt isn't installed on the sandbox worker (the control plane's `dbt` extra)"})
            return
        base = Path(SB.work_base(self.settings))
        base.mkdir(parents=True, exist_ok=True)
        ws = Path(tempfile.mkdtemp(prefix="sdbt-", dir=str(base)))
        os.chmod(ws, 0o700)
        bridge = None
        password = str(job["password"])
        try:
            for d in ("project", "profiles", "out", "home", "tmp", "pg"):
                (ws / d).mkdir(mode=0o700)
            _extract_project(base64.b64decode(job["project_tgz"]), ws / "project")
            emit({"hello": {"isolation": mode, "runtime": self.runtime}})

            class Sink:
                def add(self, line: str) -> None:
                    line = line.rstrip("\n")[:4000]
                    if len(password) >= 6:
                        line = line.replace(password, "[REDACTED]")
                    emit({"log": redact(line)})

            sink = Sink()
            bridge = SB.Bridge(ws / "pg", str(job["host"]), int(job["port"]), job.get("sslmode"))
            tgt = SB.Target(host=str(job["host"]), port=int(job["port"]), dbname=str(job["dbname"]),
                            role=str(job["role"]), password=password)
            (ws / "profiles" / "profiles.yml").write_text(
                SB.profiles_yml(str(job["profile"]), tgt, ws / "pg", str(job["schema"]), int(job["threads"])))
            hide = SB.hidden_paths(self.settings)
            timeout = min(float(job["timeout_s"]), MAX_TIMEOUT_S)
            for argv in job["argvs"]:
                if gone.is_set():
                    break
                argv = [str(a) for a in argv]
                sink.add("$ dbt " + " ".join(argv))
                out = SB.run_command(settings=self.settings, ws=ws, project=ws / "project", argv=argv, sink=sink,
                                     timeout_s=timeout, isolation_mode=mode, hide=hide, on_start=on_proc,
                                     spawn_lock=self._spawn_lock)
                emit({"outcome": {"argv": argv, "returncode": out.returncode, "timed_out": out.timed_out,
                                  "elapsed_s": out.elapsed_s, "run_results": out.run_results, "manifest": out.manifest}})
                if out.returncode != 0 or SB.python_models(out.manifest):
                    break
        finally:
            if bridge is not None:
                bridge.close()
            shutil.rmtree(ws, ignore_errors=True)
        emit({"done": True})  # after the run's directory (its password, its socket) is gone


def _extract_project(data: bytes, dest: Path) -> None:
    """The project the API fetched and checked, unpacked with tarfile's data filter (no links out,
    no devices, no absolute paths) and the same size caps as an upload."""
    from .strata.dbt import source

    total = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        members = tf.getmembers()
        if len(members) > source.MAX_FILES * 4:
            raise ValueError("too many files")
        for m in members:
            total += max(0, m.size)
            if total > source.MAX_TOTAL_BYTES * 2:
                raise ValueError("the project is too large")
        tf.extractall(dest, members=members, filter="data")


class _Handler(BaseHTTPRequestHandler):
    server_version = "cp-sandbox"
    sys_version = ""
    protocol_version = "HTTP/1.0"  # one job per connection; a closed connection is a cancelled job
    worker: Worker

    def log_message(self, fmt, *args):  # no request log: nothing tenant-identifying in it anyway
        return

    def _send(self, status: int, obj: dict | str, kind: str = "application/json") -> None:
        data = (obj if isinstance(obj, str) else json.dumps(obj, default=str)).encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N802
        w = self.worker
        if self.path == "/healthz":
            ok, body = w.health()
            return self._send(200 if ok else 503, body)
        if self.path == "/metrics":
            given = (self.headers.get("Authorization") or "").removeprefix("Bearer ").strip()
            if not (w.metrics_token and given and hmac.compare_digest(given.encode(), w.metrics_token.encode())):
                return self._send(404, {"error": "not found"})
            return self._send(200, w.metrics.text(w), "text/plain; version=0.0.4")
        self._send(404, {"error": "not found"})

    def _body(self) -> dict | None:
        try:
            n = int(self.headers.get("Content-Length") or -1)
        except ValueError:
            n = -1
        if not 0 <= n <= MAX_BODY:
            self._send(413, {"error": "body too large or without a length"})
            return None
        try:
            return json.loads(self.rfile.read(n))
        except ValueError:
            self._send(400, {"error": "not JSON"})
            return None

    def do_POST(self):  # noqa: N802
        w = self.worker
        if self.path not in ("/v1/analytics", "/v1/dbt"):
            return self._send(404, {"error": "not found"})
        if not w.authorized(self.headers.get("Authorization")):
            w.metrics.done("auth", "refused", 0)
            return self._send(401, {"error": "unauthorized"})
        if (self.path == "/v1/analytics" and not w.analytics_slots) or (self.path == "/v1/dbt" and not w.dbt_slots):
            return self._send(404, {"error": f"this sandbox worker ({w.kind}) doesn't run that"})
        if w.draining.is_set():
            return self._send(503, {"error": "shutting down"})
        job = self._body()
        if job is None:
            return
        with w._lock:
            w.inflight += 1
        try:
            if self.path == "/v1/analytics":
                status, out = w.analytics_job(job)
                return self._send(status, out)
            return self._dbt(job)
        finally:
            with w._lock:
                w.inflight -= 1

    def _dbt(self, job: dict) -> None:
        w = self.worker
        t0 = time.monotonic()
        if not w._d.acquire(timeout=SLOT_WAIT_S):
            w.metrics.done("dbt", "busy", 0)
            return self._send(429, {"error": "busy"})
        w.metrics.enter("dbt", 1)
        gone = threading.Event()
        lock = threading.Lock()
        procs: list = []
        result = "error"
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson")
        self.end_headers()

        def kill():
            from .strata.dbt import sandbox as SB

            for p in procs:
                SB._kill(p)

        def started(p) -> None:
            procs.append(p)
            with w._lock:
                w._runs.add(p.pid)

        def emit(ev: dict) -> None:
            if gone.is_set():
                raise BrokenPipeError("the client went away")
            data = (json.dumps(ev, default=str) + "\n").encode()
            try:
                with lock:
                    self.wfile.write(data)
                    self.wfile.flush()
            except OSError:
                gone.set()
                kill()
                raise

        def watch():
            # The request was read in full: anything readable now is the client closing (a cancel).
            sock = self.connection
            while not gone.is_set():
                try:
                    r, _, _ = select.select([sock], [], [], 1.0)
                    if r and not sock.recv(1, socket.MSG_PEEK):
                        gone.set()
                        kill()
                        return
                except (OSError, ValueError):
                    gone.set()
                    kill()
                    return

        def beat():
            while not gone.wait(HEARTBEAT_S):
                try:
                    emit({"hb": 1})
                except OSError:
                    return

        watcher = threading.Thread(target=watch, daemon=True, name="dbt-client-watch")
        beater = threading.Thread(target=beat, daemon=True, name="dbt-heartbeat")
        watcher.start()
        beater.start()
        try:
            w.sweep()  # nothing an earlier run left behind sees this one
            w.dbt_job(job, emit, gone, started)
            result = "cancelled" if gone.is_set() else "ok"
        except (OSError, ValueError, KeyError, TypeError, tarfile.TarError) as exc:
            result = "cancelled" if gone.is_set() else "error"
            if not gone.is_set():
                log.warning("dbt run failed on the worker: %s", type(exc).__name__, exc_info=True)
                try:
                    emit({"error": f"the sandbox worker couldn't run dbt ({type(exc).__name__})"})
                except OSError:
                    pass
        finally:
            gone.set()
            kill()
            with w._lock:
                w._runs.difference_update(p.pid for p in procs)
            w.sweep()
            w.metrics.enter("dbt", -1)
            w._d.release()
            w.metrics.done("dbt", result, time.monotonic() - t0)
            log.info("dbt run: %s in %.1fs", result, time.monotonic() - t0)


def make_server(worker: Worker, host: str = "0.0.0.0", port: int = PORT) -> ThreadingHTTPServer:  # nosec B104 - a pod's port, reachable per its NetworkPolicy
    handler = type("Handler", (_Handler,), {"worker": worker})
    srv = ThreadingHTTPServer((host, port), handler)
    srv.daemon_threads = True
    return srv


def worker_token() -> str:
    """The worker's token, from its file (CP_SANDBOX_TOKEN_FILE) only. A token in the environment
    would stay readable in /proc/<pid>/environ for the worker's whole life, to every process it
    starts (same user), whatever this process does with os.environ (TM-SANDBOX-16): refused."""
    if "CP_SANDBOX_TOKEN" in os.environ:
        raise SystemExit("the sandbox worker takes its token from a file only (CP_SANDBOX_TOKEN_FILE), never from "
                         "the environment: CP_SANDBOX_TOKEN is set, so it won't start")
    return _read_token("", os.environ.get("CP_SANDBOX_TOKEN_FILE", ""))


def _become_subreaper() -> bool:
    import ctypes

    try:
        return ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0) == 0  # PR_SET_CHILD_SUBREAPER
    except (OSError, AttributeError):
        return False


def main(settings) -> None:
    """`python -m control_plane sandbox-worker`: serve until SIGTERM, then drain."""
    logging.basicConfig(level=logging.INFO)
    token = worker_token()
    # Runners and dbt get environments built from nothing, and dbt's namespace sandbox hides the
    # folder the token's file is mounted in.
    metrics_token = _read_token("", os.environ.get("CP_METRICS_TOKEN_FILE", ""))
    extra = [Path(p) for p in os.environ.get("CP_SANDBOX_DATASETS_DIRS", "").split(",") if p.strip()]
    worker = Worker(settings, token, datasets_roots=extra or None, metrics_token=metrics_token)
    if worker.kind != "dbt":
        worker.root.mkdir(parents=True, exist_ok=True)
    if worker.dbt_slots:
        from .strata.dbt import sandbox as SB

        Path(SB.work_base(settings)).mkdir(parents=True, exist_ok=True)
        SB.dbt_available(settings)  # its probe now, before anything is swept
    if worker.dbt_slots and worker.kind == "dbt":  # only there does it sweep (and so reap) what it adopts
        worker.reaper = _become_subreaper()
        if not worker.reaper:
            log.warning("dbt: this worker can't be its processes' subreaper; a process a run leaves behind "
                        "outside its process group isn't killed with it")
    port = int(os.environ.get("CP_SANDBOX_PORT", str(PORT)) or PORT)
    srv = make_server(worker, "0.0.0.0", port)  # nosec B104 - a pod's port, reachable per its NetworkPolicy
    grace = float(os.environ.get("CP_SANDBOX_DRAIN_S", "30") or 30)

    def stop(*_):
        worker.draining.set()

        def drain():
            end = time.monotonic() + grace
            while worker.inflight and time.monotonic() < end:
                time.sleep(0.2)
            srv.shutdown()

        threading.Thread(target=drain, daemon=True).start()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    ok, info = worker.health()
    log.info("sandbox worker (%s) on :%d: runtime %s, %d analytics slot(s), %d dbt slot(s), dbt isolation %s",
             worker.kind, port, info["runtime"], worker.analytics_slots, worker.dbt_slots, info["dbt_isolation"])
    srv.serve_forever()
    srv.server_close()
