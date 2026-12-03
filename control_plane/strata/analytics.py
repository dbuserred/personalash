"""Analytics for a Strata project: DuckDB sessions (the control plane's analytics engine) with
tables imported from the project's Postgres, and SQL run against them.

A session is a control-plane resource (service `analytics`, kind `session`): created, metered,
parked when idle and expired by the control plane. Strata adds two things:
  * import: copy a table (or a SELECT) from the project's Postgres into the session;
  * query: run analytical SQL on the session.

Tenant SQL never runs inside the control plane's process (the engine's rule). Each query runs in a
separate Python process that opens only that session's file, turns off DuckDB's access to
anything outside it (files, network, extensions, ATTACH) and locks that setting, under memory,
thread, CPU-time, file-size and wall-clock limits, and a process-wide cap on runners at once.
Imports copy rows from Postgres as CSV next to the session, load them into a fresh in-memory
database (where no tenant-defined macro exists), and only then ATTACH the session, with external
access off and locked, to copy the table in (TM-SANDBOX-2). The CSV is removed afterwards.
A query that names a shared sample dataset (tpch, tpcds, nyc_taxi) can also read exactly that
dataset's data files, read-only, and nothing else (TM-SANDBOX-7, control_plane/strata/datasets.py).

With sandbox workers (CP_SANDBOX_URL; control_plane/sandbox.py) the runner process starts in a
worker pod instead of here: the same RUNNER with the same limits, on the same session file (the data
volume is shared), optionally under gVisor. Locking, the size cap, compaction and the messages a
failure gets stay here, so both paths answer alike.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

from .. import clock, errors
from ..api.deps import CTX, DB
from ..models import Resource

router = APIRouter(prefix="/strata/v1", tags=["strata"])

QUERY_TIMEOUT_S = 30
COMPACT_TIMEOUT_S = 30
MEMORY = "512MB"
THREADS = 2
ROW_LIMIT = 1000
IMPORT_ROWS = 1_000_000
DEFAULT_SESSION_BYTES = 1024 ** 3  # when the plan declares no max_session_bytes
# Memory one runner may use in all: DuckDB's memory_limit plus the interpreter, the Parquet readers'
# buffers and the result (measured: about 100 MB for an aggregate over the 41-million-row taxi table).
RUNNER_BUDGET_BYTES = 768 * 1024 ** 2
# What the API process itself keeps (both API workers of a pod, about 130 MB each at rest, more busy).
API_RESERVE_BYTES = 512 * 1024 ** 2


def _cgroup_memory_limit() -> int | None:
    """The container's memory limit (cgroup v2, then v1), or None when there is none."""
    for f in ("/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"):
        try:
            raw = Path(f).read_text().strip()
        except OSError:
            continue
        if raw.isdigit() and int(raw) < 1 << 60:  # v1 reports "no limit" as a huge number
            return int(raw)
    return None


def max_runners(limit: int | None = None, workers: int | None = None, cpus: int | None = None) -> int:
    """Runner processes this API process lets run at once. Without a container memory limit, by CPU
    (as before). With one, as many as fit beside the API in the pod's memory, shared by its workers
    (CP_WORKERS): every worker runs its own runners, so a pod's runners never add up past its limit
    and the kernel's out-of-memory killer stays out of it (it killed a query on a 1 GiB pod).
    CP_ANALYTICS_MAX_RUNNERS overrides it."""
    env = os.environ.get("CP_ANALYTICS_MAX_RUNNERS", "")
    if env.isdigit() and int(env) > 0:
        return int(env)
    by_cpu = max(4, 2 * ((cpus if cpus is not None else os.cpu_count()) or 2))
    limit = _cgroup_memory_limit() if limit is None else limit
    if not limit:
        return by_cpu
    w = workers if workers is not None else max(1, int(os.environ.get("CP_WORKERS", "1") or 1))
    return max(1, min(by_cpu, (limit - API_RESERVE_BYTES) // (RUNNER_BUDGET_BYTES * w)))


# Runner processes across every tenant at once: beyond this a request waits RUNNER_WAIT_S for a
# slot, then is refused as retryable.
MAX_RUNNERS = max_runners()
RUNNER_WAIT_S = 10.0
_RUNNERS = threading.BoundedSemaphore(MAX_RUNNERS)
# Statements that only give space back still run on a session that is over its cap.
_FREES_SPACE = re.compile(r"^\s*(drop\s+(table|view|macro|schema|index|sequence)\b[^;]*|checkpoint|force\s+checkpoint)\s*;?\s*$",
                          re.IGNORECASE)

# Runs in a separate process, in the session's directory:
#   python -I -c RUNNER <db file name> <mode> <threads> <memory> <row limit> <file size cap>
# SQL / import spec on stdin. Modes:
#   query   - tenant SQL on the session, with external access off and the configuration locked first.
#             stdin is {"sql": ..., "datasets": {dataset: {table: [data files]}}}: the sample datasets the
#             SQL names, readable (exact paths only, through allowed_paths) and nothing else.
#   import  - load the staged CSV into a fresh in-memory database (no tenant objects exist there, so
#             nothing the tenant defined can run while files are reachable), then ATTACH the session,
#             turn external access off, lock the configuration, and only then copy the table in.
#   compact - give back space a stopped or failed statement left at the end of the file.
#   read    - like query, on a read-only connection and without the checkpoint (dashboards).
# Every file the process writes (session, WAL, spill) is capped by RLIMIT_FSIZE; SIGXFSZ is ignored so
# a write past the cap fails (EFBIG) and DuckDB rolls the statement back instead of the process dying.
RUNNER = r"""
import json, resource, signal, sys
db, mode, threads, memory, row_limit, cap = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4], int(sys.argv[5]), int(sys.argv[6])
resource.setrlimit(resource.RLIMIT_AS, (2 * 1024 ** 3, 2 * 1024 ** 3))
# Under memory pressure in the pod, the kernel stops this query, never an API process.
try:
    with open("/proc/self/oom_score_adj", "w") as f:
        f.write("1000")
except OSError:
    pass
resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
resource.setrlimit(resource.RLIMIT_FSIZE, (cap, cap))
import duckdb
config = {"threads": threads, "memory_limit": memory, "autoinstall_known_extensions": False,
          "autoload_known_extensions": False, "temp_directory": db + ".tmp",
          "max_temp_directory_size": str(cap) + "B"}
def lock(con):
    con.execute("SET enable_external_access = false")
    con.execute("SET lock_configuration = true")
def lit(v):
    return "'" + v.replace("'", "''") + "'"
# allowed_paths lets DuckDB write the paths it names too (COPY ... (USE_TMP_FILE false)): statements
# that write or attach files are refused before any tenant SQL runs, wrapped or not (TM-SANDBOX-7).
import re
WRITES = {"COPY", "COPY_DATABASE", "EXPORT", "ATTACH", "DETACH", "LOAD", "EXTENSION"}
WRAPPED = re.compile(r"\b(copy|export|attach|detach|load|install)\b", re.IGNORECASE)
def vet(con, sql):
    for st in con.extract_statements(sql):
        kind = st.type.name
        if kind in WRITES or (kind in ("PREPARE", "EXPLAIN") and WRAPPED.search(st.query)):
            raise duckdb.PermissionException("Permission Error: " + kind + " is turned off in analytics sessions")
def mount(con, datasets):
    # The shared sample datasets (control_plane/strata/datasets.py): an in-memory catalog per dataset,
    # each table a view over exactly its snapshot's data files, the only files allowed_paths names.
    for ds, tables in datasets.items():
        con.execute('ATTACH \':memory:\' AS "' + ds + '"')
        for t, files in tables.items():
            con.execute('CREATE VIEW "' + ds + '".main."' + t + '" AS SELECT * FROM system.main.read_parquet(['
                        + ", ".join(lit(f) for f in files) + "])")
def out(obj):
    sys.stdout.write(json.dumps(obj, default=str)); sys.stdout.flush()
from decimal import Decimal
def cell(v):
    # DECIMAL keeps its exact text, and so does an integer beyond what a browser holds exactly (2^53).
    # NaN and +/-Infinity, which JSON has no numbers for, become "NaN", "Infinity" and "-Infinity".
    if isinstance(v, Decimal) or (type(v) is int and abs(v) > 2 ** 53 - 1):
        return str(v)
    if type(v) is float and v - v != 0:
        return "NaN" if v != v else ("Infinity" if v > 0 else "-Infinity")
    if isinstance(v, (list, tuple)):
        return [cell(x) for x in v]
    if isinstance(v, dict):
        return {k: cell(x) for k, x in v.items()}
    return v
# read: a dashboard widget's query, on a read-only connection (nothing it runs can change the session).
con = duckdb.connect(":memory:" if mode == "import" else db, read_only=mode == "read", config=config)
# DuckDB prints a progress bar to stdout for a statement past progress_bar_time (2 s): stdout is this
# runner's result channel, so a slow query's answer came back unreadable ("stopped without a result
# (exit 0)"). Off before any statement runs, and kept off by the configuration lock.
con.execute("SET enable_progress_bar = false")
con.execute("SET enable_progress_bar_print = false")
try:
    if mode == "import":
        spec = json.loads(sys.stdin.read())
        # Every column gets the DuckDB type its Postgres type maps to (nothing is guessed from the
        # contents, so text stays text and an empty table keeps its types), and only an unquoted empty
        # field is NULL: Postgres's CSV writes NULL as nothing and an empty string as "".
        cols, limit = [list(c) for c in spec["columns"]], int(spec["limit"])
        # Dates and timestamps are read as text first: DuckDB's CSV reader would take Postgres's
        # "0044-03-15 BC" as the year 44 AD. Each is cast below, unless a value can't be (a BC date).
        when = {k: t for k, t in cols if t in ("DATE", "TIMESTAMP", "TIMESTAMPTZ")}
        for c in cols:
            if c[0] in when:
                c[1] = "VARCHAR"
        for _ in range(len(cols) + 1):
            spec_cols = ", ".join("'" + k.replace("'", "''") + "': '" + t + "'" for k, t in cols)
            try:
                n = con.execute('CREATE OR REPLACE TABLE memory.main._cp_import AS SELECT * FROM system.main.read_csv(?, '
                                "header=true, auto_detect=false, delim=',', quote='\"', escape='\"', "
                                "allow_quoted_nulls=false, columns={" + spec_cols + "}) LIMIT " + str(limit + 1),
                                [spec["csv"]]).fetchone()[0]
                break
            except duckdb.ConversionException as e:
                # A value the DuckDB type can't hold (numeric NaN in a DECIMAL, say): that column
                # comes in as text.
                m = re.search(r'converting column "(.+?)"\.', str(e))
                bad = [c for c in cols if m and c[0] == m.group(1) and c[1] != "VARCHAR"]
                if not bad:
                    raise
                bad[0][1] = "VARCHAR"
        def ident(k):
            return '"' + k.replace('"', '""') + '"'
        if when:
            # NULL where every value casts (and none is BC), else the count of those that don't.
            bad = con.execute("SELECT " + ", ".join(
                f"count(*) FILTER (WHERE {ident(k)} IS NOT NULL AND (ends_with({ident(k)}, ' BC') "
                f"OR TRY_CAST({ident(k)} AS {t}) IS NULL))" for k, t in when.items())
                + " FROM memory.main._cp_import").fetchone()
            when = {k: t for (k, t), b in zip(when.items(), bad) if not b}
        select = ", ".join(f"CAST({ident(k)} AS {when[k]}) AS {ident(k)}" if k in when else ident(k) for k, _ in cols)
        con.execute("ATTACH '" + db.replace("'", "''") + "' AS session")
        lock(con)
        con.execute(f'CREATE OR REPLACE TABLE session.main."{spec["table"]}" AS '
                    f'SELECT {select} FROM memory.main._cp_import LIMIT {limit}')
        con.execute("CHECKPOINT session")
        res = {"table": spec["table"], "rows": min(n, limit)}
        if n > limit:  # the source has more rows than an import copies: say so
            res.update(truncated=True, row_cap=limit)
        out(res)
    elif mode == "compact":
        lock(con)
        # A checkpoint that writes something truncates free blocks at the end of the file.
        con.execute("CREATE OR REPLACE TABLE main._cp_compact (a INTEGER)")
        con.execute("DROP TABLE main._cp_compact")
        con.execute("CHECKPOINT")
        out({})
    else:
        spec = json.loads(sys.stdin.read())
        sql, datasets = spec["sql"], spec.get("datasets") or {}
        files = sorted({f for tables in datasets.values() for fs in tables.values() for f in fs})
        if files:
            con.execute("SET allowed_paths = [" + ", ".join(lit(f) for f in files) + "]")
        lock(con)
        mount(con, datasets)
        vet(con, sql)
        params = spec.get("params")
        if params is not None:
            # A notebook cell's {{name}} placeholders, bound as $1, $2, ... (one statement only).
            if len(con.extract_statements(sql)) != 1:
                raise duckdb.InvalidInputException("Invalid Input Error: a cell with parameters runs one statement")
            cur = con.execute(sql, params)
        else:
            cur = con.execute(sql)
        if cur.description:
            rows = cur.fetchmany(row_limit + 1)
            out({"columns": [d[0] for d in cur.description], "types": [str(d[1]) for d in cur.description],
                 "rows": [[cell(v) for v in r] for r in rows[:row_limit]],
                 "truncated": len(rows) > row_limit})
        else:
            out({"columns": [], "rows": [], "truncated": False})
        if mode != "read":
            con.execute("CHECKPOINT")
except duckdb.Error as e:
    out({"error": str(e).splitlines()[0][:500]})
finally:
    con.close()
"""


def _session(request: Request, db, ctx, project_id: str, session_id: str, level: int):
    from ..api.projects import _project_for

    proj = _project_for(db, ctx, project_id, level, "project.read")
    from . import obs

    obs.note_dashboard(proj.id)  # the project's own console, for its log entry (strata/obs.py)
    from .dataplane import require_production_scope

    # Imports read the project's Postgres (main by default): an identity bound to a
    # non-production environment is refused, like the keys and the assistant (TM-AI-2).
    require_production_scope(db, ctx, proj, "project.read")
    res = db.get(Resource, session_id)
    if res is None or res.project_id != proj.id or res.service != "analytics" or res.kind != "session" \
            or res.deleted_at is not None:
        raise errors.NotFound("analytics session not found")
    from ..keys import require_key

    require_key(db, proj.tenant_id)  # CMP-02
    if res.state == "suspended":
        # Parked when idle: resume it (admitted against limits, like any resume), then retry.
        from ..api.projects import _compute_action

        _compute_action(project_id, res.id, request, db, ctx, None, "resume")
        raise errors.Unavailable("the session is waking up", retry_after=2, next_step="Retry in a moment.")
    if res.state not in ("ready", "updating"):
        raise errors.Unavailable(f"the session is {res.state}", retry_after=2, next_step="Retry in a moment.")
    path = _path(request.app.state.platform.registry.get("analytics"), res)
    if not path.exists():
        raise errors.Unavailable("the session's file isn't there yet", retry_after=2)
    res.last_activity_at = clock.now()
    db.commit()
    return proj, res, path


def _path(adapter, res: Resource) -> Path:
    import re

    if not (re.match(r"^[a-z]{3}_[0-9a-f]{20}$", res.tenant_id) and re.match(r"^[a-z]{3}_[0-9a-f]{20}$", res.id)):
        raise errors.NotFound("analytics session not found")
    return adapter.root / res.tenant_id / f"{res.id}.duckdb"


def max_session_bytes(request: Request, db, proj) -> int:
    """The plan's cap on one session's file (TM-SANDBOX-3), declared by the analytics adapter."""
    from ..metering import project_plan

    limits = request.app.state.platform.registry.get("analytics").manifest.limits
    return int(limits.get(project_plan(db, proj).name, {}).get("max_session_bytes") or DEFAULT_SESSION_BYTES)


def _size(path: Path) -> int:
    return sum(p.stat().st_size for p in (path, path.with_name(path.name + ".wal")) if p.exists())


def _human(n: int) -> str:
    for unit, f in (("GiB", 1024 ** 3), ("MiB", 1024 ** 2), ("KiB", 1024)):
        if n >= f:
            return f"{n / f:.1f} {unit}"
    return f"{n} bytes"


_PATHISH = re.compile(r"""(["'])/[^"']*\1""")


def public_error(msg: str, cap: int) -> str:
    """DuckDB's error text without host paths, the data directory layout or tenant ids in it."""
    if "File too large" in msg or "max_temp_directory_size" in msg or "temporary directory" in msg.lower():
        return f"the statement would take the session past its size limit ({_human(cap)}) and was rolled back"
    if "Cannot access" in msg or "disabled by configuration" in msg or msg.startswith("Permission Error"):
        return ("the session can only use its own tables and the read-only sample datasets (tpch, tpcds, "
                "nyc_taxi): files, the network, extensions, other databases and writing files are turned off")
    return _PATHISH.sub(lambda m: m.group(1) + "…" + m.group(1), msg)


def _exec(path: Path, mode: str, stdin: str, fsize: int, timeout: float):
    """A runner process: on a sandbox worker when CP_SANDBOX_URL is set (an unreachable worker is a
    retryable 503, never a local process instead), else here."""
    from .. import sandbox

    if sandbox.enabled():
        return sandbox.analytics(path, mode, stdin, fsize, timeout)
    return _spawn(path, mode, stdin, fsize, timeout)


def _spawn(path: Path, mode: str, stdin: str, fsize: int, timeout: float):
    # nosemgrep: dangerous-subprocess-use-audit -- argument list, no shell: this Python running the module's own RUNNER; the statement goes in on stdin
    return subprocess.run([sys.executable, "-I", "-c", RUNNER, path.name, mode, str(THREADS), MEMORY,
                           str(ROW_LIMIT), str(fsize)], input=stdin, capture_output=True, text=True,
                          timeout=timeout, env={"PATH": os.environ.get("PATH", ""), "HOME": "/nonexistent"},
                          cwd=str(path.parent))


def _stopped(p) -> errors.ControlPlaneError:
    """Why a runner ended without a result, said plainly and logged (without the query) so the
    operator can tell a server short of memory from the query's own limits."""
    import logging
    import signal

    rc = getattr(p, "returncode", None)
    err = (getattr(p, "stderr", "") or "")[-400:]
    logging.getLogger("control_plane.strata.analytics").warning(
        "analytics runner ended without a result: exit %s, stderr tail %r", rc, err)
    if rc == -signal.SIGXCPU or "CPU time limit" in err:
        return errors.InvalidRequest("the query used its 60 s of CPU time and was stopped",
                                     next_step="Narrow it, or aggregate.")
    if rc == -signal.SIGKILL:
        return errors.CapacityExhausted("the query was stopped because the server ran short of memory",
                                        retry_after=10, next_step="Try again in a moment; if it keeps "
                                        "happening, narrow the query or aggregate.")
    if "Out of Memory" in err or "MemoryError" in err or "bad_alloc" in err:
        return errors.InvalidRequest("the query ran out of memory (an analytics query may use 512 MB)",
                                     next_step="Narrow it, or aggregate.")
    return errors.InvalidRequest(f"the query stopped without a result (exit {rc})",
                                 next_step="Try again; if it keeps happening, narrow it or aggregate.")


def _compact(path: Path, fsize: int) -> None:
    """Give back the space a stopped or failed statement left at the end of the file."""
    try:
        _exec(path, "compact", "", fsize, COMPACT_TIMEOUT_S)
    except (subprocess.TimeoutExpired, errors.ControlPlaneError):
        pass  # best effort: the next statement's own compaction tries again


def _room(size: int, cap: int, frees_space: bool) -> int:
    """The file size cap for the runner: the plan's cap, or a full session refused (TM-SANDBOX-3).
    Statements that only give space back still run on a full session, with room for their checkpoint."""
    if size < cap:
        return cap
    if not frees_space:
        raise errors.InvalidRequest(
            f"the session is full: it holds {_human(size)} and its plan allows {_human(cap)}",
            scope="analytics.session", limit="max_session_bytes", used=size, max=cap,
            next_step="Drop tables you no longer need (DROP TABLE gives the space back), or start another session.")
    return size + 64 * 1024 ** 2


def _run(path: Path, mode: str, stdin: str, cap: int = DEFAULT_SESSION_BYTES, listing: bool = False,
         datasets: dict | None = None, params: list | None = None) -> dict:
    """`params`: values bound to $1, $2, ... in the SQL (query and read modes; one statement)."""
    lock = path.with_name(path.name + ".lock")
    import fcntl

    with open(lock, "w") as lf:
        fcntl.flock(lf, fcntl.LOCK_EX)  # one process at a time opens a DuckDB file
        size = _size(path)
        fsize = _room(size, cap, mode == "read" or (mode == "query" and (listing or bool(_FREES_SPACE.match(stdin)))))
        from .. import sandbox

        # On sandbox workers the slots are theirs (sized to their memory): a busy worker answers so.
        runners = None if sandbox.enabled() else _RUNNERS
        if runners is not None and not runners.acquire(timeout=RUNNER_WAIT_S):
            raise errors.CapacityExhausted("analytics is at capacity right now", retry_after=5,
                                           next_step="Retry in a few seconds.")
        try:
            payload = json.dumps({"sql": stdin, "datasets": datasets or {},
                                  **({"params": params} if params is not None else {})}) \
                if mode in ("query", "read") else stdin
            try:
                p = _exec(path, mode, payload, fsize, QUERY_TIMEOUT_S)
            except subprocess.TimeoutExpired:
                if _size(path) > size:
                    _compact(path, fsize)
                raise errors.InvalidRequest(f"the query took longer than {QUERY_TIMEOUT_S} s and was stopped",
                                            next_step="Narrow it, or aggregate.") from None
            try:
                out = json.loads(p.stdout)
            except (json.JSONDecodeError, ValueError):
                out = None
            if (out is None or "error" in out) and _size(path) > size:
                _compact(path, fsize)
        finally:
            if runners is not None:
                runners.release()
    if out is None:
        raise _stopped(p)
    if "error" in out:
        raise errors.InvalidRequest(public_error(out["error"], cap))
    return out


class QueryIn(BaseModel):
    query: str = Field(min_length=1, max_length=100_000)


@router.post("/projects/{project_id}/analytics/{session_id}/query")
def query(project_id: str, session_id: str, body: QueryIn, request: Request, db: DB, ctx: CTX):
    """Run DuckDB SQL on a session, in an isolated process."""
    from ..authz import EDITOR, audit

    proj, res, path = _session(request, db, ctx, project_id, session_id, EDITOR)
    import time

    t0 = time.perf_counter()
    from .datasets import views_for

    out = _run(path, "query", body.query, max_session_bytes(request, db, proj),
               datasets=views_for(request.app.state.platform.settings, body.query))
    audit(db, ctx, "analytics.query", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=res.id, result="ok")
    db.commit()
    return {**out, "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1)}


class ImportIn(BaseModel):
    table: str = Field(pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,62}$", description="A table in the project's public schema")
    as_name: str | None = Field(default=None, pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
    branch: str | None = None


_SIMPLE_TYPES = {"smallint": "SMALLINT", "integer": "INTEGER", "bigint": "BIGINT", "real": "FLOAT",
                 "double precision": "DOUBLE", "boolean": "BOOLEAN", "date": "DATE", "uuid": "UUID"}


def duckdb_type(pg: str) -> str:
    """The DuckDB type a Postgres column (its format_type) is imported as. numeric(p,s) is
    DECIMAL(p,s) up to 38 digits (DuckDB's most); wider or unconstrained numeric is DOUBLE;
    timestamps and times keep their kind; text, JSON, arrays, enums, intervals, money, time with
    time zone and every other type come in as their Postgres text (VARCHAR)."""
    t = " ".join(pg.lower().split())
    if t.endswith("]"):
        return "VARCHAR"
    if t in _SIMPLE_TYPES:
        return _SIMPLE_TYPES[t]
    m = re.fullmatch(r"numeric(?:\((\d+), ?(-?\d+)\)|\((\d+)\))?", t)
    if m:
        p, sc = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), "0")
        return f"DECIMAL({p},{sc})" if p and int(p) <= 38 and 0 <= int(sc) <= int(p) else "DOUBLE"
    m = re.fullmatch(r"(timestamp|time)(?:\(\d+\))? (with|without) time zone", t)
    if m:
        if m.group(1) == "timestamp":
            return "TIMESTAMPTZ" if m.group(2) == "with" else "TIMESTAMP"
        return "TIME" if m.group(2) == "without" else "VARCHAR"
    return "VARCHAR"


def duckdb_types(cols: dict[str, str]) -> dict[str, str]:
    """Each column's DuckDB type (duckdb_type), in the table's order."""
    return {name: duckdb_type(t) for name, t in cols.items()}


def duckdb_decimals(cols: dict[str, str]) -> dict[str, str]:
    """Postgres numeric(p,s) columns as DuckDB DECIMAL(p,s) (DuckDB holds up to 38 digits)."""
    return {name: t for name, t in duckdb_types(cols).items() if t.startswith("DECIMAL")}


@router.post("/projects/{project_id}/analytics/{session_id}/import")
def import_table(project_id: str, session_id: str, body: ImportIn, request: Request, db: DB, ctx: CTX):
    """Copy a table from the project's Postgres (main, or a branch) into the session."""
    from ..authz import EDITOR, audit
    from .dataplane import _columns, _q, project_db

    proj, res, path = _session(request, db, ctx, project_id, session_id, EDITOR)
    cap = max_session_bytes(request, db, proj)
    _room(_size(path), cap, False)  # a full session is refused before anything is copied out of Postgres
    pdb = project_db(request, db, proj.id, body.branch)
    from .tools import _run_owner

    # Staged next to the session under its name, so deleting the session removes a leftover one.
    fd, csv_path = tempfile.mkstemp(prefix=path.name + ".import-", suffix=".csv", dir=str(path.parent))
    types: dict[str, str] = {}
    try:
        with os.fdopen(fd, "wb") as f:
            def go(conn):
                cols = _columns(conn, body.table)  # 404 for a table that isn't there
                types.update(duckdb_types(cols))
                # The output settings and CSV options the runner reads it with, spelled out (a role's
                # own settings could change them): ISO dates (timestamptz with its offset), floats in
                # full, ',' and '"', and NULL as an unquoted empty field (an empty string is written "").
                conn.execute("SET LOCAL DateStyle = 'ISO, YMD'")
                conn.execute("SET LOCAL extra_float_digits = 1")
                # One row past the cap, so the runner can tell a table that was cut.
                with conn.cursor().copy(f"COPY (SELECT * FROM public.{_q(body.table)} LIMIT {IMPORT_ROWS + 1}) "
                                        f"TO STDOUT WITH (FORMAT csv, HEADER true, DELIMITER ',', QUOTE '\"', "
                                        f"ESCAPE '\"', NULL '')") as cp:
                    for chunk in cp:
                        f.write(chunk)

            _run_owner(pdb, go)
        name = body.as_name or body.table
        out = _run(path, "import", json.dumps({"table": name, "csv": csv_path, "columns": list(types.items()),
                                               "limit": IMPORT_ROWS}), cap)
    finally:
        Path(csv_path).unlink(missing_ok=True)
    audit(db, ctx, "analytics.import", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=res.id,
          result="ok", table=body.table, rows=out.get("rows"))
    db.commit()
    return out


@router.get("/projects/{project_id}/analytics/{session_id}/tables")
def session_tables(project_id: str, session_id: str, request: Request, db: DB, ctx: CTX):
    from ..authz import VIEWER

    proj, _, path = _session(request, db, ctx, project_id, session_id, VIEWER)
    # DuckDB's own duckdb_tables(), fully qualified: a tenant macro of that name can't stand in for it.
    out = _run(path, "query", "SELECT table_name, estimated_size AS rows, column_count FROM system.main.duckdb_tables() "
                              "WHERE table_name <> '_control_plane' ORDER BY table_name",
               max_session_bytes(request, db, proj), listing=True)
    return {"tables": [dict(zip(out["columns"], r)) for r in out["rows"]]}
