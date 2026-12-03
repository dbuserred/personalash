"""Running dbt on untrusted project code (TM-DBT-1 .. TM-DBT-5).

A dbt project is code: Jinja macros that build arbitrary SQL, `run_query`, `env_var()`, hooks,
and Python expressions in Jinja (dbt's Jinja environment is jinja2's SandboxedEnvironment, but
that is one layer, not the boundary). So dbt never runs in the control plane's process. Each
command is a separate process:

  * Its environment is built from nothing: PATH, HOME and TMPDIR inside the run's temporary
    directory, the DBT_* settings Strata chooses, and nothing else. `env_var()` sees no platform
    secret because there is none to see (TM-DBT-2).
  * Resource limits (setrlimit, set in the process before dbt is imported): address space, CPU
    seconds, the size of any file it writes, open files, no core dumps; and a wall-clock limit
    enforced from outside (the whole process group, and every process below it, is killed)
    (TM-DBT-4); the run's directory as a whole is capped too (MAX_RUN_BYTES, MAX_RUN_FILES:
    TM-SANDBOX-12).
  * Isolation ("namespace", when the kernel allows unprivileged user namespaces, which `auto`
    detects once): new user, network, mount and PID namespaces (util-linux `unshare`). In the
    network namespace there is no interface but a downed loopback: no egress at all (TM-DBT-3).
    In the mount namespace every mount is remounted read-only except the run's directory, and
    the data directory, home directories, the work directory (the other runs' directories) and
    /dev/shm are covered by empty tmpfs, the run's own directory bound back in; the PID
    namespace has its own /proc, so the control plane's processes (and their environments)
    aren't visible. Then a nested user + mount namespace locks all of those mounts (none can be
    unmounted or made writable again from inside), and every capability is dropped with
    no_new_privs set before dbt is imported (TM-SANDBOX-10).
    The project's database is reached through a Unix socket in the run's
    directory, which Strata's side forwards to the database host and port only: the bridge is
    the one way out of the sandbox, and it only goes to Postgres.
    Without namespaces ("process": the kernel or container refuses them) the same limits and
    stripped environment apply, the socket bridge is still the only database address dbt is
    given, and the residual risk is documented (docs/dbt.md): code that escaped dbt's Jinja
    sandbox would run as the control plane's OS user, with its network and files.
  * The database credential is the project's `<owner>_dbt` role, given a fresh random password
    for this run only (VALID UNTIL the run's deadline), set back to NOLOGIN with no password and
    its sessions ended when the run finishes (TM-DBT-2, TM-DBT-5).
  * The run's directory (project, profiles.yml, artifacts, logs) is deleted afterwards.

Logs are captured from the process's output, redacted like every log (plus the run's password)
and capped; run_results.json and manifest.json are read back with size caps.
"""
from __future__ import annotations

import contextlib
import json
import os
import shutil
import signal
import socket
import ssl
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

MAX_LOG_BYTES = 256 * 1024
MAX_ARTIFACT_BYTES = 20 * 1024 ** 2
MEMORY_BYTES = 2 * 1024 ** 3
FILE_BYTES = 512 * 1024 ** 2
OPEN_FILES = 1024
MAX_BRIDGE_CONNECTIONS = 32
# A run's directory (project, target/, logs, seeds, TMPDIR): RLIMIT_FSIZE caps one file, this caps
# them all; checked every SIZE_CHECK_S, and the run is stopped past it (TM-SANDBOX-12).
MAX_RUN_BYTES = 2 * 1024 ** 3
MAX_RUN_FILES = 200_000
SIZE_CHECK_S = 5.0

_probe: dict[str, bool] = {}
_probe_lock = threading.Lock()

UNSHARE = ["--user", "--map-root-user", "--net", "--mount", "--pid", "--fork", "--mount-proc", "--kill-child"]


def namespaces_available() -> bool:
    """Whether this host lets an unprivileged process make user, network, mount and PID
    namespaces (checked once per process)."""
    with _probe_lock:
        if "ns" not in _probe:
            exe = shutil.which("unshare")
            ok = False
            if exe:
                try:
                    # nosemgrep: dangerous-subprocess-use-audit -- argument list, no shell: unshare with constant flags
                    ok = subprocess.run([exe, *UNSHARE, "true"], capture_output=True, timeout=10,
                                        env={"PATH": "/usr/bin:/bin"}).returncode == 0
                except (OSError, subprocess.TimeoutExpired):
                    ok = False
            _probe["ns"] = ok
        return _probe["ns"]


def isolation(settings) -> str:
    """namespace | process, as configured (CP_DBT_SANDBOX) and possible. "namespace" when it is
    required but impossible raises."""
    mode = (getattr(settings, "dbt_sandbox", "auto") or "auto").lower()
    if mode == "process":
        return "process"
    if namespaces_available():
        return "namespace"
    if mode == "namespace":
        raise RuntimeError("CP_DBT_SANDBOX=namespace but this host doesn't allow user namespaces")
    return "process"


def dbt_python(settings) -> str:
    import sys

    return getattr(settings, "dbt_python", "") or sys.executable


def dbt_available(settings) -> bool:
    """Whether the configured Python can import dbt (checked with a short subprocess, cached)."""
    py = dbt_python(settings)
    key = "dbt:" + py
    with _probe_lock:
        if key not in _probe:
            try:
                # nosemgrep: dangerous-subprocess-use-audit -- argument list, no shell: the configured Python importing dbt
                _probe[key] = subprocess.run(
                    [py, "-I", "-c", "import dbt.cli.main, dbt.adapters.postgres"], capture_output=True,
                    timeout=60, env={"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/nonexistent"}).returncode == 0
            except (OSError, subprocess.TimeoutExpired):
                _probe[key] = False
        return _probe[key]


# The sandboxed process: limits, then (namespace mode) the filesystem made read-only but for the
# run's directory, then dbt. Arguments: one JSON object.
BOOT = r"""
import ctypes, json, os, resource, signal, sys
spec = json.loads(sys.argv[1])
ws = spec["ws"]
if spec["ns"]:
    libc = ctypes.CDLL(None, use_errno=True)
    RDONLY, NOSUID, NODEV, NOEXEC, REMOUNT, NOATIME, NODIRATIME, BIND, REC, PRIVATE, RELATIME, STRICTATIME = \
        1, 2, 4, 8, 32, 1024, 2048, 4096, 16384, 1 << 18, 1 << 21, 1 << 24
    def mnt(src, tgt, fs, flags):
        if libc.mount(src, tgt.encode(), fs, flags, None) != 0:
            raise OSError(ctypes.get_errno(), "mount " + tgt)
    mnt(None, "/", None, REC | PRIVATE)
    mnt(ws.encode(), ws, None, BIND)
    kept = []
    def unesc(s):
        return s.replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\")
    for line in open("/proc/self/mountinfo").read().splitlines():
        f = line.split(" ")
        mp, opts = unesc(f[4]), f[5].split(",")
        if mp == ws or mp.startswith(ws + "/") or mp == "/proc" or mp.startswith(("/proc/", "/sys", "/dev")):
            continue
        flags = REMOUNT | BIND | RDONLY
        for o, bit in (("nosuid", NOSUID), ("nodev", NODEV), ("noexec", NOEXEC), ("noatime", NOATIME),
                       ("nodiratime", NODIRATIME), ("relatime", RELATIME)):
            if o in opts:
                flags |= bit
        try:
            mnt(None, mp, None, flags)
        except OSError:
            kept.append(mp)
    # The run's own directory, held open: a hidden folder that contains it (the work directory,
    # where the other runs' directories are) is covered with an empty tmpfs, and this run's
    # directory alone is bound back in at its path (TM-DBT-9).
    wsfd = os.open(ws, os.O_RDONLY | os.O_DIRECTORY)
    for d in spec["hide"] + ["/dev/shm"]:
        try:
            if not os.path.isdir(d) or ws == d.rstrip("/"):
                continue
            if ws.startswith(d.rstrip("/") + "/"):
                mnt(b"none", d, b"tmpfs", NOSUID | NODEV | NOEXEC)
                os.makedirs(ws, mode=0o700, exist_ok=True)
                mnt(("/proc/self/fd/%d" % wsfd).encode(), ws, None, BIND | REC)
                mnt(None, d, None, REMOUNT | RDONLY | NOSUID | NODEV | NOEXEC)
            else:
                mnt(b"none", d, b"tmpfs", NOSUID | NODEV | NOEXEC)
        except OSError:
            kept.append(d)
    os.close(wsfd)
    if kept:
        sys.stderr.write("strata sandbox: could not make read-only: " + ", ".join(kept[:5]) + "\n")
    # Lock it (TM-SANDBOX-10): the mounts above were made in this namespace, so its root could undo
    # them (umount2 the tmpfs, remount read-write). In a nested user + mount namespace every mount
    # comes over as one locked unit: none can be unmounted (EINVAL) or made writable again.
    uid, gid = os.getuid(), os.getgid()
    if libc.unshare(0x10000000 | 0x00020000) == 0:  # CLONE_NEWUSER | CLONE_NEWNS
        for name, line in (("setgroups", "deny"), ("uid_map", "%d %d 1" % (uid, uid)), ("gid_map", "%d %d 1" % (gid, gid))):
            with open("/proc/self/" + name, "w") as fh:
                fh.write(line)
    else:  # the capabilities dropped below keep the mounts as they are all the same
        sys.stderr.write("strata sandbox: no nested user namespace (errno %d)\n" % ctypes.get_errno())
# No capability at all, none to regain (bounding set, securebits, no_new_privs): dbt needs none.
libc = ctypes.CDLL(None, use_errno=True)
for cap in range(64):
    if libc.prctl(24, cap, 0, 0, 0) != 0 and ctypes.get_errno() == 22:  # PR_CAPBSET_DROP; EINVAL: past the last
        break
libc.prctl(47, 4, 0, 0, 0)  # PR_CAP_AMBIENT_CLEAR_ALL
libc.prctl(28, 0xEF, 0, 0, 0)  # PR_SET_SECUREBITS: NOROOT, NO_SETUID_FIXUP, NO_CAP_AMBIENT_RAISE, all locked
hdr, caps = (ctypes.c_uint32 * 2)(0x20080522, 0), (ctypes.c_uint32 * 6)()
if libc.capset(hdr, caps) != 0 or libc.prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
    sys.stderr.write("strata sandbox: could not drop capabilities (errno %d)\n" % ctypes.get_errno())
    sys.exit(126)
status = dict(l.split(":", 1) for l in open("/proc/self/status").read().splitlines() if ":" in l)
if int(status.get("CapEff", "1").strip(), 16) or int(status.get("CapPrm", "1").strip(), 16):
    sys.stderr.write("strata sandbox: capabilities still held\n")
    sys.exit(126)
lim = spec["limits"]
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
resource.setrlimit(resource.RLIMIT_AS, (lim["memory"], lim["memory"]))
resource.setrlimit(resource.RLIMIT_CPU, (lim["cpu"], lim["cpu"]))
resource.setrlimit(resource.RLIMIT_FSIZE, (lim["fsize"], lim["fsize"]))
resource.setrlimit(resource.RLIMIT_NOFILE, (lim["nofile"], lim["nofile"]))
signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
os.chdir(spec["cwd"])
os.umask(0o077)
sys.argv = ["dbt"] + spec["argv"]
from dbt.cli.main import cli
cli()
"""


@dataclass
class Target:
    host: str
    port: int
    dbname: str
    role: str
    password: str
    sslmode: str | None = None


@dataclass
class Outcome:
    returncode: int
    timed_out: bool = False
    log: str = ""
    run_results: dict | None = None
    manifest: dict | None = None
    elapsed_s: float = 0.0
    errors: list = field(default_factory=list)


class Bridge:
    """A Unix socket in the run's directory that forwards each connection to the database host
    and port, and nowhere else. With TLS required (CP_MERCURY_REQUIRE_TLS), the bridge does
    Postgres's SSLRequest itself, so the hop to the database is encrypted like any other."""

    def __init__(self, sock_dir: Path, host: str, port: int, sslmode: str | None):
        self.dir = sock_dir
        self.host, self.port, self.sslmode = host, port, sslmode
        self.path = sock_dir / ".s.PGSQL.5432"
        self.lsock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.lsock.bind(str(self.path))
        os.chmod(self.path, 0o600)
        self.lsock.listen(16)
        self.closed = False
        self.conns: list[socket.socket] = []
        self.lock = threading.Lock()
        self.thread = threading.Thread(target=self._accept, name="dbt-bridge", daemon=True)
        self.thread.start()

    def _upstream(self) -> socket.socket:
        up = socket.create_connection((self.host, self.port), timeout=10)
        up.settimeout(None)
        if self.sslmode in ("require", "verify-ca", "verify-full"):
            up.sendall((8).to_bytes(4, "big") + (80877103).to_bytes(4, "big"))
            if up.recv(1) != b"S":
                up.close()
                raise OSError("the database refused TLS")
            ctx = ssl.create_default_context()
            if self.sslmode == "require":  # libpq's meaning: encrypted, not verified
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            up = ctx.wrap_socket(up, server_hostname=self.host)
        return up

    def _accept(self) -> None:
        while not self.closed:
            try:
                c, _ = self.lsock.accept()
            except OSError:
                return
            with self.lock:
                live = [s for s in self.conns if s.fileno() != -1]
                self.conns = live
                if len(live) >= 2 * MAX_BRIDGE_CONNECTIONS:
                    c.close()
                    continue
            try:
                up = self._upstream()
            except OSError:
                c.close()
                continue
            with self.lock:
                self.conns += [c, up]
            for a, b in ((c, up), (up, c)):
                threading.Thread(target=self._pump, args=(a, b), daemon=True, name="dbt-bridge-pump").start()

    @staticmethod
    def _pump(src: socket.socket, dst: socket.socket) -> None:
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            for s in (src, dst):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def close(self) -> None:
        self.closed = True
        try:
            self.lsock.close()
        except OSError:
            pass
        with self.lock:
            for s in self.conns:
                try:
                    s.close()
                except OSError:
                    pass
            self.conns = []


def profiles_yml(profile: str, target: Target, sock_dir: Path, schema: str, threads: int) -> str:
    """profiles.yml (JSON is YAML): the one target `strata`, through the bridge's socket."""
    return json.dumps({profile: {"target": "strata", "outputs": {"strata": {
        "type": "postgres", "host": str(sock_dir), "port": 5432, "user": target.role, "password": target.password,
        "dbname": target.dbname, "schema": schema, "threads": int(threads), "connect_timeout": 10,
        "retries": 1, "sslmode": "disable"}}}}, indent=2)


def environment(ws: Path) -> dict:
    """The process's whole environment: nothing inherited (TM-DBT-2)."""
    return {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(ws / "home"), "TMPDIR": str(ws / "tmp"),
            "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONHASHSEED": "0",
            "DBT_PROFILES_DIR": str(ws / "profiles"), "DBT_TARGET_PATH": str(ws / "out" / "target"),
            "DBT_LOG_PATH": str(ws / "out" / "logs"), "DBT_SEND_ANONYMOUS_USAGE_STATS": "false",
            "DO_NOT_TRACK": "1", "DBT_USE_COLORS": "false", "DBT_USE_COLORS_FILE": "false",
            "DBT_PARTIAL_PARSE": "false", "DBT_VERSION_CHECK": "false", "DBT_PRINTER_WIDTH": "100",
            "DBT_LOG_FORMAT": "text", "DBT_WRITE_JSON": "true", "DBT_INVOCATION_ENV": "strata",
            "DBT_STATIC_PARSER": "true", "DBT_CACHE_SELECTED_ONLY": "false",
            # The environment wins over a project's `flags:`: the "v2 parser" is a program dbt runs.
            "DBT_ENGINE_USE_V2_PARSER": "false", "DBT_ENGINE_V2_PARSER": "dbt-core-experimental-parser parse"}


# Folders where a pod's own credentials are mounted (Kubernetes service account tokens, EKS's web
# identity token for the API pods' AWS role, Docker/Compose secrets): hidden in the sandbox too.
CREDENTIAL_DIRS = ("/run/secrets", "/var/run/secrets")


def work_base(settings) -> str:
    """Where runs make their directories (CP_DBT_WORK_DIR, else the system's temporary directory)."""
    import tempfile

    return str(Path(getattr(settings, "dbt_work_dir", "") or tempfile.gettempdir()).resolve())


def hidden_paths(settings) -> list[str]:
    """What the sandbox covers with empty tmpfs (namespace mode): the data directory, home
    directories, the pod's credential folders, and the work directory, where every concurrent
    run keeps its directory (profiles.yml with that run's password, its database socket): only
    the run's own directory is bound back in (TM-DBT-9)."""
    return sorted({p for p in (getattr(settings, "data_dir", None), os.path.expanduser("~"), "/root", "/home",
                               *CREDENTIAL_DIRS, work_base(settings)) if p})


def _read_json(path: Path) -> dict | None:
    try:
        if not path.is_file() or path.stat().st_size > MAX_ARTIFACT_BYTES:
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None


class LogSink:
    """The run's output: redacted line by line (the run's password, DSNs, tokens), capped at
    MAX_LOG_BYTES (the end is kept: that is where dbt's summary is)."""

    def __init__(self, secrets: list[str], on_line=None):
        self.secrets = [s for s in secrets if s and len(s) >= 6]
        self.lines: list[str] = []
        self.size = 0
        self.dropped = 0
        self.on_line = on_line
        self.lock = threading.Lock()

    def add(self, line: str) -> None:
        from ...observability import redact

        line = line.rstrip("\n")[:4000]
        for s in self.secrets:
            line = line.replace(s, "[REDACTED]")
        line = redact(line)
        with self.lock:
            self.lines.append(line)
            self.size += len(line) + 1
            while self.size > MAX_LOG_BYTES and len(self.lines) > 1:
                gone = self.lines.pop(0)
                self.size -= len(gone) + 1
                self.dropped += 1
        if self.on_line:
            self.on_line()

    def text(self) -> str:
        with self.lock:
            head = [f"… {self.dropped} earlier line(s) not kept"] if self.dropped else []
            return "\n".join(head + self.lines)


def run_command(*, settings, ws: Path, project: Path, argv: list[str], sink: LogSink, timeout_s: float,
                isolation_mode: str, hide: list[str], cpu_s: int | None = None, on_start=None,
                spawn_lock=None) -> Outcome:
    """One dbt command in the sandbox. Never raises for what dbt does; the outcome says.
    `on_start(proc)`, when given, is told the process (a sandbox worker kills its group when the
    client that asked for the run goes away: control_plane/sandbox.py); `spawn_lock`, when given,
    is held from starting the process until `on_start` has been told (the worker's sweep holds it)."""
    py = dbt_python(settings)
    spec = {"ws": str(ws), "cwd": str(project), "argv": argv, "ns": isolation_mode == "namespace",
            "hide": hide, "limits": {"memory": MEMORY_BYTES, "cpu": int(cpu_s or max(60, int(timeout_s))),
                                     "fsize": FILE_BYTES, "nofile": OPEN_FILES}}
    cmd = [py, "-I", "-c", BOOT, json.dumps(spec)]
    if isolation_mode == "namespace":
        cmd = [shutil.which("unshare") or "unshare", *UNSHARE, "--", *cmd]
    started = time.monotonic()
    with spawn_lock or contextlib.nullcontext():
        try:
            # nosemgrep: dangerous-subprocess-use-audit -- argument list, no shell: the dbt sandbox's own boot code, in namespaces where available; running dbt is its purpose
            proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    env=environment(ws), cwd=str(project), start_new_session=True, text=True,
                                    errors="replace")
        except OSError as exc:
            sink.add(f"strata: dbt could not be started ({exc.strerror or exc})")
            return Outcome(returncode=127)
        if on_start is not None:
            on_start(proc)
    timer = threading.Timer(timeout_s, _kill, args=(proc,))
    timer.daemon = True
    timer.start()
    done = threading.Event()
    too_big: list[str] = []

    def watch_size():
        while not done.wait(SIZE_CHECK_S):
            over = run_too_big(ws)
            if over:
                too_big.append(over)
                _kill(proc)
                return

    threading.Thread(target=watch_size, daemon=True, name="dbt-run-size").start()
    try:
        for line in proc.stdout:
            sink.add(line)
        rc = proc.wait()
    finally:
        done.set()
        timer.cancel()
        _kill(proc)
    if too_big:
        sink.add(f"strata: the command was stopped: the run's files grew past {too_big[0]}")
    elapsed = time.monotonic() - started
    timed_out = elapsed >= timeout_s - 0.5 and rc != 0
    if timed_out:
        sink.add(f"strata: the command was stopped after {int(timeout_s)} s (the run's time limit)")
    out = ws / "out" / "target"
    return Outcome(returncode=rc, timed_out=timed_out, run_results=_read_json(out / "run_results.json"),
                   manifest=_read_json(out / "manifest.json"), elapsed_s=elapsed)


def python_models(manifest: dict | None) -> bool:
    """Whether a run's manifest has Python models (dbt-postgres builds SQL models only)."""
    return any(isinstance(n, dict) and n.get("language") == "python"
               for n in ((manifest or {}).get("nodes") or {}).values())


def run_too_big(ws: Path) -> str:
    """"" while the run's directory is within MAX_RUN_BYTES and MAX_RUN_FILES, else which one it
    passed (the walk stops as soon as it knows)."""
    total, files, stack = 0, 0, [str(ws)]
    while stack:
        try:
            with os.scandir(stack.pop()) as it:
                for e in it:
                    files += 1
                    try:
                        if e.is_dir(follow_symlinks=False):
                            stack.append(e.path)
                        else:
                            total += e.stat(follow_symlinks=False).st_blocks * 512
                    except OSError:
                        continue
                    if total > MAX_RUN_BYTES:
                        return f"{MAX_RUN_BYTES // 1024 ** 2} MB"
                    if files > MAX_RUN_FILES:
                        return f"{MAX_RUN_FILES} files"
        except OSError:
            continue
    return ""


def process_table() -> dict[int, tuple[int, str]]:
    """Every process this one can see: pid -> (parent pid, state)."""
    out = {}
    for d in os.listdir("/proc"):
        if d.isdigit():
            try:
                stat = Path(f"/proc/{d}/stat").read_text()
                fields = stat.rsplit(")", 1)[1].split()
                out[int(d)] = (int(fields[1]), fields[0])
            except (OSError, IndexError, ValueError):
                continue
    return out


def descendants(root: int, table: dict[int, tuple[int, str]] | None = None) -> set[int]:
    """The processes below `root` (not `root` itself)."""
    table = process_table() if table is None else table
    kids: dict[int, list[int]] = {}
    for pid, (ppid, _) in table.items():
        kids.setdefault(ppid, []).append(pid)
    out, todo = set(), [root]
    while todo:
        for k in kids.get(todo.pop(), []):
            if k not in out:
                out.add(k)
                todo.append(k)
    return out


def _kill(proc: subprocess.Popen) -> None:
    """The command's process group, and every process still below it (one that left the group with
    setsid() is still its descendant until it is orphaned; an orphan is the sandbox worker's to
    find: control_plane/sandbox.py, Worker.sweep)."""
    try:
        below = descendants(proc.pid) if proc.poll() is None else set()
    except OSError:
        below = set()
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        pass
    for pid in below:
        try:
            os.kill(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass


# ---- the database side: the run's role ---------------------------------------------------------------

PROTECTED = ("auth", "storage", "strata", "information_schema", "extensions", "graphql", "realtime", "vault",
             "supabase_functions", "net", "cron", "pgsodium")


def dbt_role(owner: str) -> str:
    return f"{owner}_dbt"


def guard_sql(role: str, target: str) -> str:
    """The event trigger that keeps the dbt role to its own schemas: it may create (or rename to)
    only `<target>` and `<target>_*`, and never an extension, publication, subscription, server or
    language. Run by the superuser in the branch database; the function is SECURITY INVOKER with a
    pinned search_path and only reads its own literals and pg_event_trigger_ddl_commands()."""
    lit = "'" + role.replace("'", "''") + "'"
    tgt = "'" + target.replace("'", "''") + "'"
    like = "'" + target.replace("\\", "\\\\").replace("_", "\\_").replace("%", "\\%").replace("'", "''") + "\\_%'"
    return f"""
DO $do$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_namespace n JOIN pg_catalog.pg_roles r ON r.oid = n.nspowner
             WHERE n.nspname = '_cp_dbt' AND NOT r.rolsuper) THEN
    EXECUTE pg_catalog.format('ALTER SCHEMA _cp_dbt RENAME TO %I', '_cp_dbt_moved_' || pg_catalog.md5(pg_catalog.clock_timestamp()::text));
  END IF;
END $do$;
CREATE SCHEMA IF NOT EXISTS _cp_dbt;
REVOKE ALL ON SCHEMA _cp_dbt FROM PUBLIC;
CREATE OR REPLACE FUNCTION _cp_dbt.guard() RETURNS event_trigger LANGUAGE plpgsql SECURITY INVOKER
  SET search_path = pg_catalog, pg_temp AS $f$
DECLARE r record;
BEGIN
  IF current_user OPERATOR(pg_catalog.<>) {lit} AND session_user OPERATOR(pg_catalog.<>) {lit} THEN
    RETURN;
  END IF;
  FOR r IN SELECT * FROM pg_catalog.pg_event_trigger_ddl_commands() LOOP
    IF r.object_type OPERATOR(pg_catalog.=) 'schema'
       AND NOT (r.object_identity OPERATOR(pg_catalog.=) {tgt} OR r.object_identity OPERATOR(pg_catalog.~~) {like}) THEN
      RAISE EXCEPTION 'dbt may only create schemas named % or %_*: % refused', {tgt}, {tgt}, r.object_identity
        USING ERRCODE = '42501';
    END IF;
    IF r.command_tag OPERATOR(pg_catalog.=) ANY (ARRAY['CREATE EXTENSION', 'ALTER EXTENSION', 'CREATE PUBLICATION',
       'CREATE SUBSCRIPTION', 'CREATE FOREIGN DATA WRAPPER', 'CREATE SERVER', 'CREATE USER MAPPING',
       'CREATE LANGUAGE', 'CREATE EVENT TRIGGER']) THEN
      RAISE EXCEPTION '% is not allowed in a dbt run', r.command_tag USING ERRCODE = '42501';
    END IF;
  END LOOP;
END $f$;
REVOKE ALL ON FUNCTION _cp_dbt.guard() FROM PUBLIC;
DO $do$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_event_trigger WHERE evtname = '_cp_dbt_guard') THEN
    CREATE EVENT TRIGGER _cp_dbt_guard ON ddl_command_end EXECUTE FUNCTION _cp_dbt.guard();
  END IF;
END $do$;
"""


def prepare_role(backend, *, database: str, owner: str, readonly: str, target: str, sources: list[str],
                 password: str, valid_s: int, threads: int, statement_timeout_s: int) -> str:
    """The `<owner>_dbt` role, ready for one run in `database`: no superuser, no BYPASSRLS, no
    membership in anything; CONNECT, TEMPORARY and CREATE (schemas, which the guard keeps to
    `<target>` and `<target>_*`) on this database; USAGE and SELECT on the chosen source schemas;
    nothing on auth, storage, strata or the platform's _cp_* schemas. Returns the role's name."""
    from psycopg import sql

    role = dbt_role(owner)
    backend._run(f"""DO $$ BEGIN
        IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = '{role}') THEN
          CREATE ROLE "{role}" NOLOGIN NOINHERIT;
        END IF; END $$""")
    backend._run(f'ALTER ROLE "{role}" NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT '
                 f'CONNECTION LIMIT {int(threads) + 4}')
    # The owner (the SQL editor, the API's service_role) can read, change and drop what dbt builds.
    backend._run(f'GRANT "{role}" TO "{owner}"')
    backend._run(sql.SQL("ALTER ROLE {} SET statement_timeout = {}").format(
        sql.Identifier(role), sql.Literal(f"{int(statement_timeout_s)}s")))
    backend._run(guard_sql(role, target), dbname=database)
    backend._run(f'GRANT CONNECT, TEMPORARY, CREATE ON DATABASE "{database}" TO "{role}"')
    from ..auth_schema import GRANT_SET_CONFIG  # set_config isn't PUBLIC's there (TM-DATAPLANE-11)

    backend._run(GRANT_SET_CONFIG.format(role=role), dbname=database)
    rows = backend._run(
        "SELECT n.nspname, pg_catalog.pg_get_userbyid(n.nspowner) FROM pg_catalog.pg_namespace n "
        "WHERE n.nspname NOT LIKE 'pg\\_%' AND n.nspname <> 'information_schema'", dbname=database, fetch=True)
    owners = {name: who for name, who in rows}
    if target in owners:
        if owners[target] != role:
            backend._run(sql.SQL("GRANT USAGE, CREATE ON SCHEMA {} TO {}").format(
                sql.Identifier(target), sql.Identifier(role)), dbname=database)
    else:
        backend._run(sql.SQL("CREATE SCHEMA {} AUTHORIZATION {}").format(sql.Identifier(target), sql.Identifier(role)),
                     dbname=database)
    for name, who in owners.items():
        if who == role or name == target:
            continue
        if name in sources and not _protected(name):
            backend._run(sql.SQL("GRANT USAGE ON SCHEMA {s} TO {r}; GRANT SELECT ON ALL TABLES IN SCHEMA {s} TO {r}")
                         .format(s=sql.Identifier(name), r=sql.Identifier(role)), dbname=database)
        else:
            backend._run(sql.SQL("REVOKE ALL ON ALL TABLES IN SCHEMA {s} FROM {r}; REVOKE ALL ON SCHEMA {s} FROM {r}")
                         .format(s=sql.Identifier(name), r=sql.Identifier(role)), dbname=database)
    # What dbt builds is readable by the read-only role (dashboards, the AI tools).
    backend._run(sql.SQL("ALTER DEFAULT PRIVILEGES FOR ROLE {r} GRANT SELECT ON TABLES TO {ro}; "
                         "ALTER DEFAULT PRIVILEGES FOR ROLE {r} GRANT USAGE ON SCHEMAS TO {ro}").format(
        r=sql.Identifier(role), ro=sql.Identifier(readonly)), dbname=database)
    for name, who in owners.items():
        if who == role or name == target:
            backend._run(sql.SQL("GRANT USAGE ON SCHEMA {s} TO {ro}; GRANT SELECT ON ALL TABLES IN SCHEMA {s} TO {ro}")
                         .format(s=sql.Identifier(name), ro=sql.Identifier(readonly)), dbname=database)
    backend._run(sql.SQL("ALTER ROLE {} LOGIN PASSWORD {} VALID UNTIL {}").format(
        sql.Identifier(role), sql.Literal(password),
        sql.Literal(time.strftime("%Y-%m-%d %H:%M:%S+00", time.gmtime(time.time() + valid_s)))))
    return role


def release_role(backend, *, database: str, owner: str) -> None:
    """After the run: no login, no password, its sessions ended, no CONNECT. Best effort, every step."""
    role = dbt_role(owner)
    steps = [(f'ALTER ROLE "{role}" NOLOGIN PASSWORD NULL', None),
             ("SELECT pg_catalog.pg_terminate_backend(pid) FROM pg_catalog.pg_stat_activity WHERE usename = %s", (role,)),
             (f'REVOKE CONNECT, TEMPORARY, CREATE ON DATABASE "{database}" FROM "{role}"', None)]
    for q, params in steps:
        try:
            backend._run(q, params)
        except Exception:  # noqa: BLE001 - the next step still runs; NOLOGIN went first
            pass


def _protected(name: str) -> bool:
    return name in PROTECTED or name.startswith(("_cp_", "pg_", "_cp"))
