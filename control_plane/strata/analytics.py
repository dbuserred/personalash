"""Analytics for a Strata project: DuckDB sessions (the control plane's analytics engine) with
tables imported from the project's Postgres, and SQL run against them.

A session is a control-plane resource (service `analytics`, kind `session`): created, metered,
parked when idle and expired by the control plane. Strata adds two things:
  * import: copy a table (or a SELECT) from the project's Postgres into the session;
  * query: run analytical SQL on the session.

Tenant SQL never runs inside the control plane's process (the engine's rule). Each query runs in a
separate Python process that opens only that session's file, turns off DuckDB's access to
anything outside it (files, network, extensions, ATTACH) and locks that setting, under memory,
thread, CPU-time and wall-clock limits. Imports are trusted code: rows are copied from Postgres
as CSV into the session's own directory, loaded, and the file removed.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

from .. import clock, errors
from ..api.deps import CTX, DB
from ..models import Resource

router = APIRouter(prefix="/strata/v1", tags=["strata"])

QUERY_TIMEOUT_S = 30
MEMORY = "512MB"
THREADS = 2
ROW_LIMIT = 1000
IMPORT_ROWS = 1_000_000

# Runs in a separate process: python -I -c RUNNER <db file> <mode> ; SQL / import spec on stdin.
RUNNER = r"""
import json, resource, sys
mode = sys.argv[2]
resource.setrlimit(resource.RLIMIT_AS, (2 * 1024 ** 3, 2 * 1024 ** 3))
resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
import duckdb
con = duckdb.connect(sys.argv[1], config={"threads": int(sys.argv[3]), "memory_limit": sys.argv[4],
                                          "autoinstall_known_extensions": False,
                                          "autoload_known_extensions": False})
def out(obj):
    sys.stdout.write(json.dumps(obj, default=str)); sys.stdout.flush()
from decimal import Decimal
def cell(v):
    # DECIMAL keeps its exact text, and so does an integer beyond what a browser holds exactly (2^53).
    if isinstance(v, Decimal) or (type(v) is int and abs(v) > 2 ** 53 - 1):
        return str(v)
    return v
try:
    if mode == "import":
        spec = json.loads(sys.stdin.read())
        # numeric(p,s) columns stay DECIMAL(p,s) instead of being guessed as DOUBLE (which drops
        # trailing zeros and, past 15 digits, precision).
        types = ", ".join("'" + k.replace("'", "''") + "': '" + v + "'" for k, v in spec.get("types", {}).items())
        con.execute(f'CREATE OR REPLACE TABLE "{spec["table"]}" AS SELECT * FROM read_csv(?, header=true, '
                    f'auto_detect=true, sample_size=-1' + (f', types={{{types}}}' if types else '') + ')', [spec["csv"]])
        n = con.execute(f'SELECT count(*) FROM "{spec["table"]}"').fetchone()[0]
        con.execute("CHECKPOINT")
        out({"table": spec["table"], "rows": n})
    else:
        con.execute("SET enable_external_access = false")
        con.execute("SET lock_configuration = true")
        sql = sys.stdin.read()
        cur = con.execute(sql)
        if cur.description:
            rows = cur.fetchmany(int(sys.argv[5]) + 1)
            out({"columns": [d[0] for d in cur.description], "types": [str(d[1]) for d in cur.description],
                 "rows": [[cell(v) for v in r] for r in rows[:int(sys.argv[5])]],
                 "truncated": len(rows) > int(sys.argv[5])})
        else:
            out({"columns": [], "rows": [], "truncated": False})
        con.execute("CHECKPOINT")
except duckdb.Error as e:
    out({"error": str(e).splitlines()[0][:500]})
finally:
    con.close()
"""


def _session(request: Request, db, ctx, project_id: str, session_id: str, level: int):
    from ..api.projects import _project_for

    proj = _project_for(db, ctx, project_id, level, "project.read")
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


def _run(path: Path, mode: str, stdin: str) -> dict:
    lock = path.with_name(path.name + ".lock")
    import fcntl

    with open(lock, "w") as lf:
        fcntl.flock(lf, fcntl.LOCK_EX)  # one process at a time opens a DuckDB file
        try:
            p = subprocess.run([sys.executable, "-I", "-c", RUNNER, str(path), mode, str(THREADS), MEMORY,
                                str(ROW_LIMIT)], input=stdin, capture_output=True, text=True,
                               timeout=QUERY_TIMEOUT_S, env={"PATH": os.environ.get("PATH", ""), "HOME": "/nonexistent"},
                               cwd=str(path.parent))
        except subprocess.TimeoutExpired:
            raise errors.InvalidRequest(f"the query took longer than {QUERY_TIMEOUT_S} s and was stopped",
                                        next_step="Narrow it, or aggregate.") from None
    try:
        out = json.loads(p.stdout)
    except (json.JSONDecodeError, ValueError):
        raise errors.InvalidRequest("the query stopped without a result (it may have run out of memory)",
                                    next_step="Narrow it, or aggregate.") from None
    if "error" in out:
        raise errors.InvalidRequest(out["error"])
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
    out = _run(path, "query", body.query)
    audit(db, ctx, "analytics.query", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=res.id, result="ok")
    db.commit()
    return {**out, "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1)}


class ImportIn(BaseModel):
    table: str = Field(pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,62}$", description="A table in the project's public schema")
    as_name: str | None = Field(default=None, pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
    branch: str | None = None


def duckdb_decimals(cols: dict[str, str]) -> dict[str, str]:
    """Postgres numeric(p,s) columns as DuckDB DECIMAL(p,s) (DuckDB holds up to 38 digits).
    Unconstrained numeric has no fixed scale, so DuckDB's guess stands for it."""
    import re

    out = {}
    for name, t in cols.items():
        m = re.fullmatch(r"numeric\((\d+),(\d+)\)", t.replace(" ", ""))
        if m and int(m.group(1)) <= 38:
            out[name] = f"DECIMAL({m.group(1)},{m.group(2)})"
    return out


@router.post("/projects/{project_id}/analytics/{session_id}/import")
def import_table(project_id: str, session_id: str, body: ImportIn, request: Request, db: DB, ctx: CTX):
    """Copy a table from the project's Postgres (main, or a branch) into the session."""
    from ..authz import EDITOR, audit
    from .dataplane import _columns, _q, project_db

    proj, res, path = _session(request, db, ctx, project_id, session_id, EDITOR)
    pdb = project_db(request, db, proj.id, body.branch)
    from .tools import _run_owner

    fd, csv_path = tempfile.mkstemp(prefix="import-", suffix=".csv", dir=str(path.parent))
    types: dict[str, str] = {}
    try:
        with os.fdopen(fd, "wb") as f:
            def go(conn):
                cols = _columns(conn, body.table)  # 404 for a table that isn't there
                types.update(duckdb_decimals(cols))
                with conn.cursor().copy(f"COPY (SELECT * FROM public.{_q(body.table)} LIMIT {IMPORT_ROWS}) "
                                        f"TO STDOUT WITH (FORMAT csv, HEADER true)") as cp:
                    for chunk in cp:
                        f.write(chunk)

            _run_owner(pdb, go)
        name = body.as_name or body.table
        out = _run(path, "import", json.dumps({"table": name, "csv": csv_path, "types": types}))
    finally:
        Path(csv_path).unlink(missing_ok=True)
    audit(db, ctx, "analytics.import", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=res.id,
          result="ok", table=body.table, rows=out.get("rows"))
    db.commit()
    return out


@router.get("/projects/{project_id}/analytics/{session_id}/tables")
def session_tables(project_id: str, session_id: str, request: Request, db: DB, ctx: CTX):
    from ..authz import VIEWER

    _, _, path = _session(request, db, ctx, project_id, session_id, VIEWER)
    out = _run(path, "query", "SELECT table_name, estimated_size AS rows, column_count FROM duckdb_tables() "
                              "WHERE table_name <> '_control_plane' ORDER BY table_name")
    return {"tables": [dict(zip(out["columns"], r)) for r in out["rows"]]}
