"""Dashboards for a Strata project: widgets (SQL + a chart) over the project's main Postgres or one
of its analytics sessions, made by hand, from a query, or proposed from a table's profile, and
refreshed on demand or on a schedule.

Where things live. Definitions, schedules and each widget's latest result are control-plane rows
(StrataDashboard, StrataWidget), not tables in the project's database: resetting or restoring
`main` doesn't take the dashboards back in time or copy them into branches, the controller finds
due dashboards with one indexed query instead of connecting to every database, and the schedule
and lease aren't something the tenant's SQL can edit. Results are bounded: MAX_ROWS rows and
MAX_BYTES of JSON per widget (rows are dropped from the end and `truncated` set).

How widgets run. Like the AI tools' read-only SQL (tools.py, TM-AI-3): as the project's
`<owner>_readonly` role, in a READ ONLY transaction with a short lock_timeout, one statement (a
prepared statement: no `; COMMIT; ...` tail), under the data plane's statement timeout and
wall-clock deadline, rows streamed and capped (stream_result). A widget on an analytics session
runs in the session's sandboxed DuckDB runner on a read-only connection. A failing widget records
its error and the others still run.

Scheduled refresh (Controller._dashboards). Each pass claims at most PER_PASS due dashboards, each
with a lease (a conditional UPDATE: only one controller replica wins it, and a replica that dies
mid-refresh loses it after LEASE_S), runs their widgets CONCURRENCY at a time, and stops claiming
once the pass has spent PASS_BUDGET_S. A dashboard whose database is asleep (scaled to zero) or
whose analytics session is parked is not woken: it is marked paused and looked at again later,
so a Free project still sleeps when idle. Refreshes also don't count as activity, so a frequent
schedule doesn't keep a database awake. Every refresh, manual or scheduled, is a project log entry
(service strata-dashboard). Nothing here may fail a controller pass.
"""
from __future__ import annotations

import json
import logging
import re
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from typing import Literal

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import or_, select, update

from .. import clock, errors
from ..api.deps import CTX, DB
from ..models import Project, Resource, StrataDashboard, StrataWidget

router = APIRouter(prefix="/strata/v1", tags=["strata dashboards"])
log = logging.getLogger("control_plane.strata.dashboards")

SCHEDULES = {"off": 0, "5m": 300, "15m": 900, "hourly": 3600, "daily": 86400}
SCHEDULE_NAMES = {v: k for k, v in SCHEDULES.items()}
CHARTS = ("number", "line", "bar", "table")
MAX_ROWS = 2000              # rows a widget's result keeps
MAX_BYTES = 1024 ** 2        # bytes of JSON a widget's result keeps
MAX_WIDGETS = 40             # per dashboard
MAX_DASHBOARDS = 50          # per project
MAX_QUERY = 20_000           # characters of a widget's SQL
LEASE_S = 600                # a scheduled refresh's claim; longer than any refresh may take
MANUAL_LEASE_S = 180         # a manual refresh's claim
PER_PASS = 10                # dashboards one controller pass refreshes at most
CONCURRENCY = 4              # widgets run at once in a pass
PASS_BUDGET_S = 60.0         # a pass claims no more dashboards after this long
DASHBOARD_BUDGET_S = 90.0    # widgets not started by then are skipped (and say so)
PAUSED_RECHECK_S = 300       # a paused dashboard is looked at again this often
PROFILE_SAMPLE = 100_000     # rows a table's profile reads at most
PROFILE_COLUMNS = 40
EXACT_COUNT_BELOW = 2_000_000  # above this (by the planner's estimate) the row count is estimated
PAUSED_NOTE = "Paused while the database sleeps: refreshes resume when it wakes."
MAX_COLUMNS = 1_000           # columns a kept result has at most (rows are cut to match)
NAME_CHARS = 63               # a kept column name or type is clipped to Postgres' identifier length
IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
OPTION_KEYS = {"format", "wide", "histogram", "unit", "ai", "stack"}


class Paused(Exception):
    """The source is asleep: a scheduled refresh doesn't wake it."""


# ---- running widgets ------------------------------------------------------------------------------

def bound(out: dict, max_rows: int = MAX_ROWS, max_bytes: int = MAX_BYTES) -> dict:
    """A query's answer as a widget keeps it: at most MAX_ROWS rows and MAX_BYTES of JSON (a
    notebook's saved output passes its own, smaller caps). The header counts too: at most
    MAX_COLUMNS columns, names and types clipped to NAME_CHARS, and no rows when it alone fills the cap."""
    from .dataplane import json_safe

    rows = json_safe(list(out.get("rows") or []))
    columns, types = list(out.get("columns") or []), list(out.get("types") or [])
    res = {"columns": [str(c)[:NAME_CHARS] for c in columns[:MAX_COLUMNS]],
           "types": [str(t)[:NAME_CHARS] for t in types[:MAX_COLUMNS]],
           "rows": [], "truncated": bool(out.get("truncated") or out.get("cells_truncated"))}
    if len(columns) > MAX_COLUMNS or len(types) > MAX_COLUMNS:
        res["truncated"] = res["columns_truncated"] = True
        rows = [r[:MAX_COLUMNS] if isinstance(r, (list, tuple)) else r for r in rows]
    if len(rows) > max_rows:
        rows, res["truncated"] = rows[:max_rows], True
    if len(json.dumps(res, default=str)) + 16 > max_bytes:
        # The header alone is too big: keep no rows, and halve the columns until it fits the cap.
        res["truncated"] = True
        while (res["columns"] or res["types"]) and len(json.dumps(res, default=str)) + 16 > max_bytes:
            res["columns"], res["types"] = res["columns"][:len(res["columns"]) // 2], res["types"][:len(res["types"]) // 2]
            res["columns_truncated"] = True
        return res
    room = max_bytes - len(json.dumps(res, default=str)) - 16
    kept = []
    for r in rows:
        n = len(json.dumps(r, default=str)) + 1
        if n > room:
            res["truncated"] = True
            break
        room -= n
        kept.append(r)
    res["rows"] = kept
    return res


def _pg_runner(pdb):
    from .dataplane import stream_result
    from .tools import _run_read

    def run(query: str) -> dict:
        from .sqlguard import check_query

        check_query(query, what="a widget")  # one query, as the read-only role's own login (TM-DATAPLANE-13)
        return _run_read(pdb, lambda conn: stream_result(conn, query, single=True, max_rows=MAX_ROWS,
                                                         stop_early=True, max_bytes=MAX_BYTES))
    return run


def _analytics_runner(platform, db, proj: Project, session_id: str | None, *, wake_ok: bool):
    from ..metering import project_plan
    from . import analytics as A

    res = db.get(Resource, session_id) if session_id else None
    if res is None or res.project_id != proj.id or res.service != "analytics" or res.kind != "session" \
            or res.deleted_at is not None:
        raise errors.NotFound("the dashboard's analytics session no longer exists",
                              next_step="Point the dashboard at another session, or at the project's database.")
    if res.state == "suspended":
        if not wake_ok:
            raise Paused()
        raise errors.Unavailable("the analytics session is parked", retry_after=2,
                                 next_step="Open it on the Analytics page to wake it, then refresh.")
    if res.state not in ("ready", "updating"):
        raise errors.Unavailable(f"the analytics session is {res.state}", retry_after=2)
    path = A._path(platform.registry.get("analytics"), res)
    limits = platform.registry.get("analytics").manifest.limits
    cap = int(limits.get(project_plan(db, proj).name, {}).get("max_session_bytes") or A.DEFAULT_SESSION_BYTES)

    def run(query: str) -> dict:
        if not path.exists():
            raise errors.Unavailable("the session's file isn't there", retry_after=2)
        from .datasets import views_for

        # A widget may chart the shared sample datasets too (read-only, exact files: TM-SANDBOX-7).
        return A._run(path, "read", query, cap, datasets=views_for(platform.settings, query))
    return run


def _sleeping(db, proj: Project) -> bool:
    """The project's main database is scaled to zero (or on its way there or back)."""
    from ..states import ACTIVE_COMPUTE

    if proj.state in ("suspended", "suspending", "resuming"):
        return True
    from ..mainbranch import main_endpoint

    ep = main_endpoint(db, proj.id)
    return ep is None or ep.state not in ACTIVE_COMPUTE


def scheduled_runner(platform, db, proj: Project, dash: StrataDashboard, cache: dict, ready: set):
    """For the controller: never wakes anything (raises Paused instead)."""
    from .dataplane import _main_endpoint, live_project, reach

    try:
        if dash.source_kind == "analytics":
            live_project(db, proj.id)
            return _analytics_runner(platform, db, proj, dash.source_id, wake_ok=False)
        from .inactivity import refuse_if_paused

        refuse_if_paused(db, proj)  # paused for inactivity: skipped like a sleeping database, on any engine
        mercury = platform.registry.get("mercury")
        if not getattr(mercury, "real", False):
            raise errors.Unavailable("this server's Postgres engine is simulated")
        live_project(db, proj.id)
    except errors.ProjectPaused:
        raise Paused()
    if _sleeping(db, proj):
        raise Paused()
    ep = _main_endpoint(db, proj)
    return _pg_runner(reach(platform, mercury.backend, db, proj, ep, None, cache, ready))


def request_runner(request: Request, db, proj: Project, dash: StrataDashboard):
    """For a person's refresh: a sleeping database is woken (and waited for), like the assistant."""
    from .dataplane import project_db_waiting

    if dash.source_kind == "analytics":
        return _analytics_runner(request.app.state.platform, db, proj, dash.source_id, wake_ok=True)
    return _pg_runner(project_db_waiting(request, db, proj.id))


def _run_one(run, query: str, started: float) -> dict:
    """One widget: its bounded result, or its error. Never raises."""
    if time.monotonic() - started > DASHBOARD_BUDGET_S:
        return {"error": f"skipped: the refresh ran past {int(DASHBOARD_BUDGET_S)} s", "ms": 0.0}
    t0 = time.perf_counter()
    try:
        out = run(query)
        if "columns" not in out:
            raise errors.InvalidRequest("the widget's SQL returned no rows to show (use a SELECT)")
        return {"result": bound(out), "ms": round((time.perf_counter() - t0) * 1000, 1)}
    except errors.ControlPlaneError as exc:
        return {"error": exc.message[:500], "ms": round((time.perf_counter() - t0) * 1000, 1)}
    except Exception:  # noqa: BLE001 - one widget never breaks the refresh (or the controller pass)
        log.exception("dashboard widget refresh failed")
        return {"error": "the widget couldn't be refreshed (internal error)",
                "ms": round((time.perf_counter() - t0) * 1000, 1)}


def run_widgets(run, items: list[tuple[str, str]], concurrency: int = 1) -> dict[str, dict]:
    """{widget id: outcome} for [(widget id, SQL)], `concurrency` at a time."""
    started = time.monotonic()
    if concurrency <= 1 or len(items) <= 1:
        return {wid: _run_one(run, q, started) for wid, q in items}
    with ThreadPoolExecutor(max_workers=min(concurrency, len(items)), thread_name_prefix="dashboard") as pool:
        futs = {wid: pool.submit(_run_one, run, q, started) for wid, q in items}
        return {wid: f.result() for wid, f in futs.items()}


def store_results(db, dash: StrataDashboard, items: list[tuple[str, str]], outcomes: dict[str, dict], *,
                  owner: str | None, trigger: str, elapsed_ms: float) -> dict:
    """Write each widget's outcome (unless its SQL changed meanwhile), the dashboard's status and
    next refresh; release `owner`'s lease; log the refresh. Returns a summary."""
    db.refresh(dash)  # the lease was taken with a plain UPDATE: read what the row holds now
    now = clock.now()
    asked = dict(items)
    failed, first_error = 0, None
    for w in db.scalars(select(StrataWidget).where(StrataWidget.dashboard_id == dash.id)):
        o = outcomes.get(w.id)
        if o is None or w.query != asked.get(w.id):
            continue  # deleted, or edited while this refresh ran: the next refresh covers it
        w.refreshed_at, w.duration_ms = now, o["ms"]
        if "error" in o:
            w.error = o["error"]
            failed += 1
            first_error = first_error or o["error"]
        else:
            w.result, w.error = o["result"], None
    total = len(outcomes)
    dash.last_refreshed_at = now
    dash.last_status = "ok" if not failed else ("error" if failed == total else "partial")
    dash.last_note = None if not failed else f"{failed} of {total} widget{'s' if total != 1 else ''} failed"
    dash.next_refresh_at = now + timedelta(seconds=dash.refresh_every_s) if dash.refresh_every_s else None
    if owner is None or dash.lease_owner == owner:
        dash.lease_owner, dash.lease_until = None, None
    record_log(db, dash, trigger=trigger, widgets=total, failed=failed, error=first_error, elapsed_ms=elapsed_ms)
    return {"widgets": total, "failed": failed, "status": dash.last_status}


def record_log(db, dash: StrataDashboard, *, trigger: str, widgets: int = 0, failed: int = 0,
               error: str | None = None, elapsed_ms: float = 0.0, paused: bool = False) -> None:
    """A project log entry for one refresh (service strata-dashboard), redacted like every log."""
    from ..models import LogEntry
    from ..observability import _redact_obj, redact
    from .obs import log_error

    proj = db.get(Project, dash.project_id)
    if proj is None:
        return
    title = dash.title[:80]
    if paused:
        msg, level = f"Dashboard “{title}”: scheduled refresh paused while the database sleeps", "info"
    else:
        msg = f"Refreshed dashboard “{title}” ({widgets} widget{'s' if widgets != 1 else ''}" \
              + (f", {failed} failed" if failed else "") + ")"
        level = "info" if not failed else ("error" if failed == widgets else "warn")
    err = redact(log_error(error))[:300] if error else None
    attrs = {"source": "dashboard", "dashboard_id": dash.id, "trigger": trigger, "widgets": widgets,
             "failed": failed, "latency_ms": round(elapsed_ms, 1), "role": "schedule" if trigger == "schedule" else "dashboard",
             "error": err}
    db.add(LogEntry(tenant_id=proj.tenant_id, project_id=proj.id, region=proj.region, service="strata-dashboard",
                    level=level, message=redact(msg + (f": {err}" if err else "")),
                    attrs=_redact_obj({k: v for k, v in attrs.items() if v is not None})))


def _claim(db, dash_id: str, owner: str, seconds: int, *, due_only: bool) -> bool:
    """Take the dashboard's lease if nobody holds it (and, for a schedule, if it is still due).
    One conditional UPDATE: of two replicas racing for it, exactly one sees a row changed."""
    now = clock.now()
    cond = [StrataDashboard.id == dash_id,
            or_(StrataDashboard.lease_until.is_(None), StrataDashboard.lease_until < now)]
    if due_only:
        cond += [StrataDashboard.refresh_every_s > 0, StrataDashboard.next_refresh_at <= now]
    r = db.execute(update(StrataDashboard).where(*cond)
                   .values(lease_owner=owner, lease_until=now + timedelta(seconds=seconds))
                   .execution_options(synchronize_session=False))
    db.commit()
    return r.rowcount == 1


def scheduled_pass(platform, owner: str, mine, cache: dict, ready: set) -> int:
    """The controller's share of dashboard work: refresh the due ones (bounded). Returns how many
    were refreshed. Never raises."""
    started = time.monotonic()
    done = 0
    try:
        with platform.sessions() as db:
            now = clock.now()
            due = db.execute(select(StrataDashboard.id, StrataDashboard.tenant_id).where(
                StrataDashboard.refresh_every_s > 0, StrataDashboard.next_refresh_at <= now,
                or_(StrataDashboard.lease_until.is_(None), StrataDashboard.lease_until < now))
                .order_by(StrataDashboard.next_refresh_at).limit(PER_PASS * 3)).all()
            todo = [did for did, tid in due if mine(db, tid)]
    except Exception:  # noqa: BLE001
        log.exception("listing due dashboards failed")
        return 0
    for did in todo:
        if done >= PER_PASS or time.monotonic() - started > PASS_BUDGET_S:
            break
        try:
            done += _scheduled_one(platform, did, owner, cache, ready)
        except Exception:  # noqa: BLE001 - one dashboard never breaks the pass
            log.exception("scheduled refresh of dashboard %s failed", did)
            try:
                with platform.sessions() as db:
                    d = db.get(StrataDashboard, did)
                    if d is not None and d.lease_owner == owner:  # a fresh session: read from the store
                        d.lease_owner = d.lease_until = None
                        d.next_refresh_at = clock.now() + timedelta(seconds=max(60, min(d.refresh_every_s, PAUSED_RECHECK_S)))
                        db.commit()
            except Exception:  # noqa: BLE001
                log.exception("releasing dashboard %s failed", did)
    return done


def _scheduled_one(platform, did: str, owner: str, cache: dict, ready: set) -> int:
    with platform.sessions() as db:
        if not _claim(db, did, owner, LEASE_S, due_only=True):
            return 0  # another replica has it, or it was refreshed by hand meanwhile
        dash = db.get(StrataDashboard, did)
        proj = db.get(Project, dash.project_id)
        items = [(w.id, w.query) for w in db.scalars(select(StrataWidget).where(StrataWidget.dashboard_id == did)
                                                      .order_by(StrataWidget.position, StrataWidget.created_at))]
        try:
            if proj is None or proj.deleted_at is not None:
                raise errors.NotFound("project not found")
            run = scheduled_runner(platform, db, proj, dash, cache, ready)
        except Paused:
            from .inactivity import paused_note

            was_paused = dash.last_status == "paused"
            dash.last_status, dash.last_note = "paused", (paused_note(db, proj) if proj is not None else None) or PAUSED_NOTE
            dash.next_refresh_at = clock.now() + timedelta(seconds=min(dash.refresh_every_s, PAUSED_RECHECK_S))
            dash.lease_owner = dash.lease_until = None
            if not was_paused:
                record_log(db, dash, trigger="schedule", paused=True)
            db.commit()
            return 0
        except errors.ControlPlaneError as exc:
            outcomes = {wid: {"error": exc.message[:500], "ms": 0.0} for wid, _ in items}
            store_results(db, dash, items, outcomes, owner=owner, trigger="schedule", elapsed_ms=0.0)
            db.commit()
            return 1
        db.commit()  # nothing held open on the control plane's store while the widgets run
    t0 = time.perf_counter()
    outcomes = run_widgets(run, items, CONCURRENCY)
    with platform.sessions() as db:
        dash = db.get(StrataDashboard, did)
        if dash is None:
            return 0
        store_results(db, dash, items, outcomes, owner=owner, trigger="schedule",
                      elapsed_ms=(time.perf_counter() - t0) * 1000)
        db.commit()
    return 1


# ---- profiling a table and proposing widgets ------------------------------------------------------

def _kind(typname: str, category: str, name: str, is_pk: bool) -> str:
    if typname in ("uuid",) or is_pk or name == "id" or name.endswith("_id"):
        return "id"
    if category == "D" and typname not in ("time", "timetz"):
        return "time"
    if category == "N" and typname not in ("oid", "regclass", "regtype", "regproc"):
        return "number"
    if category == "B":
        return "bool"
    if category in ("S", "E"):
        return "text"
    return "other"


def profile_table(pdb, table: str) -> dict:
    """Column types, null rates, cardinality and min/max (from up to PROFILE_SAMPLE rows) and the
    row count, read as the read-only role."""
    from .dataplane import _q
    from .tools import _run_read

    if not IDENT.match(table or ""):
        raise errors.InvalidRequest("name a table in the public schema")

    def go(conn):
        cols = conn.execute("""SELECT a.attname, t.typname, t.typcategory, format_type(a.atttypid, a.atttypmod),
              coalesce((SELECT true FROM pg_index i WHERE i.indrelid = c.oid AND i.indisprimary
                        AND a.attnum = ANY(i.indkey)), false)
            FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace
            JOIN pg_type t ON t.oid = a.atttypid
            WHERE n.nspname = 'public' AND c.relname = %s AND c.relkind IN ('r','v','m','p','f')
              AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum""", (table,)).fetchall()
        if not cols:
            raise errors.NotFound(f"table public.{table} not found",
                                  next_step="Pick a table from the Table editor's list.")
        est = conn.execute("""SELECT c.reltuples FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public' AND c.relname = %s""", (table,)).fetchone()
        est = float(est[0]) if est and est[0] is not None else -1
        if est < EXACT_COUNT_BELOW:
            # nosemgrep: sqlalchemy-execute-raw-query, formatted-sql-query -- table name checked by _q (letters, digits, underscores) and quoted
            rows, estimated = int(conn.execute(f"SELECT count(*) FROM public.{_q(table)}").fetchone()[0]), False
        else:
            rows, estimated = int(est), True
        out = []
        sel = []
        for name, typname, cat, fmt, pk in cols[:PROFILE_COLUMNS]:
            k = _kind(typname, cat, name, bool(pk))
            q = _q(name) if IDENT.match(name) else None
            out.append({"name": name, "type": fmt, "kind": k if q else "other"})
            if not q:
                continue
            sel.append(f"count({q})")
            sel.append(f"count(DISTINCT {q})" if k in ("time", "number", "text", "bool", "id") else "NULL")
            sel += [f"min({q})::text", f"max({q})::text"] if k in ("time", "number") else ["NULL", "NULL"]
        stats = conn.execute(f"SELECT count(*), {', '.join(sel)} FROM (SELECT * FROM public.{_q(table)} "
                             f"LIMIT {PROFILE_SAMPLE}) s").fetchone() if sel else (0,)
        sampled = stats[0]
        i = 1
        for c in out:
            if c["kind"] == "other" and not IDENT.match(c["name"]):
                continue
            nonnull, distinct, lo, hi = stats[i:i + 4]
            i += 4
            c["nulls_pct"] = round(100 * (sampled - nonnull) / sampled, 1) if sampled else 0.0
            c["distinct"] = distinct
            if lo is not None:
                c["min"], c["max"] = lo, hi
        return {"table": table, "rows": rows, "rows_estimated": estimated, "sampled_rows": sampled,
                "sampled": sampled < rows, "columns": out}

    return _run_read(pdb, go)


def _label(name: str) -> str:
    return name.replace("_", " ").strip().capitalize() or name


def propose(profile: dict) -> list[dict]:
    """Widgets for a table: a row count; counts per day (or week) for each time column; the top 10
    of each low-cardinality text column; sum and average KPIs and a histogram for each numeric
    column; and a sample of rows."""
    from datetime import datetime

    from .dataplane import _q

    t = f"public.{_q(profile['table'])}"
    tl = _label(profile["table"])
    rows = profile["rows"]
    cols = profile["columns"]
    out = [{"title": f"{tl}: rows", "query": f"SELECT count(*) AS rows FROM {t}", "chart": "number", "y": "rows"}]
    for c in [c for c in cols if c["kind"] == "time"][:3]:
        q = _q(c["name"])
        unit = "day"
        try:
            lo = datetime.fromisoformat(str(c.get("min"))[:19].replace(" ", "T"))
            hi = datetime.fromisoformat(str(c.get("max"))[:19].replace(" ", "T"))
            if (hi - lo).days > 365:
                unit = "week"
        except (TypeError, ValueError):
            pass
        out.append({"title": f"{tl} per {unit}, by {_label(c['name']).lower()}",
                    "query": f"SELECT date_trunc('{unit}', {q}) AS {unit}, count(*) AS rows FROM {t} "
                             f"WHERE {q} IS NOT NULL GROUP BY 1 ORDER BY 1 DESC LIMIT {MAX_ROWS}",
                    "chart": "line", "x": unit, "y": "rows", "options": {"wide": True}})
    for c in [c for c in cols if c["kind"] in ("text", "bool")]:
        d = c.get("distinct") or 0
        if d < 2 or d > 50 or (rows > 20 and d > rows / 2):
            continue
        q = _q(c["name"])
        out.append({"title": f"Top {_label(c['name']).lower()}",
                    "query": f"SELECT coalesce({q}::text, '(empty)') AS {q}, count(*) AS rows FROM {t} "
                             f"GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 10",
                    "chart": "bar", "x": c["name"], "y": "rows"})
        if sum(1 for w in out if w["chart"] == "bar" and not w.get("options", {}).get("histogram")) >= 4:
            break
    for c in [c for c in cols if c["kind"] == "number"][:3]:
        q, lab = _q(c["name"]), _label(c["name"]).lower()
        out.append({"title": f"Total {lab}", "query": f"SELECT sum({q}) AS total FROM {t}", "chart": "number", "y": "total"})
        out.append({"title": f"Average {lab}", "query": f"SELECT round(avg({q}::numeric), 2) AS average FROM {t}",
                    "chart": "number", "y": "average"})
        if (c.get("distinct") or 0) > 1:
            out.append({"title": f"Distribution of {lab}",
                        # Through numeric: money (category N) has no cast to float8.
                        "query": (f"WITH b AS (SELECT min({q}::numeric)::float8 AS lo, "
                                  f"max({q}::numeric)::float8 AS hi FROM {t}) "
                                  f"SELECT round((b.lo + (least(width_bucket({q}::numeric::float8, b.lo, b.hi, 20), "
                                  f"20) - 1) "
                                  f"* (b.hi - b.lo) / 20)::numeric, 2) AS bucket, count(*) AS rows "
                                  f"FROM {t}, b WHERE {q} IS NOT NULL AND b.hi > b.lo GROUP BY 1 ORDER BY 1"),
                        "chart": "bar", "x": "bucket", "y": "rows", "options": {"histogram": True}})
    order = next((c["name"] for c in cols if c["kind"] == "time"), None)
    out.append({"title": f"Latest {tl.lower()}" if order else f"Sample of {tl.lower()}",
                "query": f"SELECT * FROM {t}" + (f" ORDER BY {_q(order)} DESC NULLS LAST" if order else "") + " LIMIT 20",
                "chart": "table", "options": {"wide": True}})
    return out


AI_SYSTEM = """You suggest extra widgets for an auto-generated dashboard over one Postgres table. \
You get the table's profile (column names, types, null rates, cardinality, numeric and time ranges) and \
the widgets already proposed. Suggest up to 3 more that would be genuinely useful and aren't duplicates: \
each one read-only SELECT on the table (schema public, quote identifiers), with a chart: number (one row, \
one numeric column), line (x a time column, y a number, optional group_by a low-cardinality column), bar \
(x a category, y a number, at most 20 rows) or table. Call propose_widgets once."""

AI_TOOL = {"name": "propose_widgets", "description": "Extra dashboard widgets.",
           "input_schema": {"type": "object", "additionalProperties": False, "required": ["widgets"], "properties": {
               "widgets": {"type": "array", "maxItems": 3, "items": {
                   "type": "object", "additionalProperties": False, "required": ["title", "query", "chart"],
                   "properties": {"title": {"type": "string"}, "query": {"type": "string"},
                                  "chart": {"type": "string", "enum": list(CHARTS)},
                                  "x": {"type": "string"}, "y": {"type": "string"},
                                  "group_by": {"type": "string"}}}}}}}


def ai_suggestions(request: Request, proj: Project, profile: dict, proposed: list[dict]) -> tuple[list[dict], str | None]:
    """Optional extras from the AI assistant, when it is set up. Any failure is a note, never an
    error: the proposals above stand on their own."""
    from . import assistant

    try:
        client = assistant._client(request)
    except errors.ControlPlaneError as exc:
        return [], exc.message
    if not assistant._limiter.take(proj.id):
        return [], "the assistant has answered a lot for this project in the last hour"
    # The profile without text values: types, null rates, cardinality and numeric/time ranges.
    brief = {"table": profile["table"], "rows": profile["rows"], "columns": profile["columns"],
             "proposed": [{"title": w["title"], "chart": w["chart"]} for w in proposed]}
    try:
        resp = client.beta.messages.create(
            model=request.app.state.platform.settings.strata_assistant_model, max_tokens=4000, system=AI_SYSTEM,
            tools=[AI_TOOL], tool_choice={"type": "tool", "name": "propose_widgets"},
            messages=[{"role": "user", "content": json.dumps(brief, default=str)}])
        block = next(b for b in resp.content if getattr(b, "type", "") == "tool_use")
        items = (block.input or {}).get("widgets") or []
    except Exception as exc:  # noqa: BLE001 - optional and off the critical path
        log.warning("dashboard AI suggestions failed: %s", type(exc).__name__)
        return [], "the AI assistant couldn't suggest widgets right now"
    out = []
    for it in items[:3]:
        try:
            w = WidgetIn(**{k: it.get(k) for k in ("title", "query", "chart", "x", "y", "group_by") if it.get(k)})
        except Exception:  # noqa: BLE001 - a malformed suggestion is dropped
            continue
        out.append({**w.model_dump(exclude_none=True), "options": {"ai": True}})
    return out, None


def _kind_of_type(t: str | None) -> str:
    t = (t or "").lower()
    if "timestamp" in t or t in ("date",):
        return "time"
    if t in ("int2", "int4", "int8", "numeric", "float4", "float8", "money") or re.match(
            r"^(tinyint|smallint|integer|bigint|hugeint|ubigint|uinteger|usmallint|utinyint|double|float|real|decimal)", t):
        return "number"
    return "text"


def infer_chart(result: dict) -> dict:
    """A chart for a result nobody picked one for: {chart, x, y, group_by}."""
    cols, types, rows = result.get("columns") or [], result.get("types") or [], result.get("rows") or []
    kinds = [_kind_of_type(types[i] if i < len(types) else None) for i in range(len(cols))]
    nums = [cols[i] for i, k in enumerate(kinds) if k == "number"]
    if len(rows) == 1 and nums and len(cols) <= 2:
        return {"chart": "number", "y": nums[0]}
    if len(cols) >= 2 and kinds[0] == "time" and len(nums) >= 1:
        rest = [cols[i] for i, k in enumerate(kinds) if i > 0 and k == "text"]
        return {"chart": "line", "x": cols[0], "y": nums[0], "group_by": rest[0] if rest else None}
    if len(cols) >= 2 and kinds[0] in ("text", "number") and kinds[1] == "number" and len(rows) <= 50:
        return {"chart": "bar", "x": cols[0], "y": cols[1]}
    return {"chart": "table"}


# ---- the API --------------------------------------------------------------------------------------

def _name(v: str | None) -> str | None:
    if v in (None, ""):
        return None
    if len(v) > 63:
        raise ValueError("column names are at most 63 characters")
    return v


def _options(v: dict | None) -> dict:
    v = {k: val for k, val in (v or {}).items() if k in OPTION_KEYS}
    if len(json.dumps(v, default=str)) > 1000:
        raise ValueError("options are too large")
    return v


class WidgetIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    query: str = Field(min_length=1, max_length=MAX_QUERY)
    chart: Literal["auto", "number", "line", "bar", "table"] = "auto"
    x: str | None = None
    y: str | None = None
    group_by: str | None = None
    options: dict = Field(default_factory=dict)
    position: int | None = Field(default=None, ge=0, le=10_000)

    @field_validator("x", "y", "group_by")
    @classmethod
    def _names(cls, v):
        return _name(v)

    @field_validator("options")
    @classmethod
    def _opts(cls, v):
        return _options(v)


class WidgetPatch(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=200)
    query: str | None = Field(default=None, min_length=1, max_length=MAX_QUERY)
    chart: Literal["auto", "number", "line", "bar", "table"] | None = None
    x: str | None = None
    y: str | None = None
    group_by: str | None = None
    options: dict | None = None
    position: int | None = Field(default=None, ge=0, le=10_000)

    @field_validator("x", "y", "group_by")
    @classmethod
    def _names(cls, v):
        return _name(v)

    @field_validator("options")
    @classmethod
    def _opts(cls, v):
        return None if v is None else _options(v)


Schedule = Literal["off", "5m", "15m", "hourly", "daily"]


class DashboardIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    source: Literal["postgres", "analytics"] = "postgres"
    session_id: str | None = Field(default=None, max_length=32)
    refresh: Schedule = "off"
    widgets: list[WidgetIn] = Field(default_factory=list, max_length=MAX_WIDGETS)


class DashboardPatch(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=200)
    refresh: Schedule | None = None
    source: Literal["postgres", "analytics"] | None = None
    session_id: str | None = Field(default=None, max_length=32)
    order: list[str] | None = Field(default=None, max_length=MAX_WIDGETS, description="Widget IDs, in order")


class FromTableIn(BaseModel):
    table: str = Field(pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
    title: str | None = Field(default=None, max_length=200)
    refresh: Schedule = "hourly"
    preview: bool = False
    ai: bool = False
    widgets: list[WidgetIn] | None = Field(default=None, max_length=MAX_WIDGETS,
                                           description="The proposals to keep (as previewed, possibly edited)")


class FromQueryIn(WidgetIn):
    title: str = Field(min_length=1, max_length=200)
    source: Literal["postgres", "analytics"] = "postgres"
    session_id: str | None = Field(default=None, max_length=32)
    refresh: Schedule = "off"


def _proj(db, ctx, project_id: str, write: bool) -> Project:
    from ..api.projects import _project_for
    from ..authz import EDITOR, VIEWER
    from .dataplane import require_production_scope

    action = "dashboard.write" if write else "project.read"
    proj = _project_for(db, ctx, project_id, EDITOR if write else VIEWER, action)
    # Widgets read the project's main branch, production's data (TM-AI-2).
    require_production_scope(db, ctx, proj, action)
    return proj


def _dash(db, proj: Project, dashboard_id: str) -> StrataDashboard:
    d = db.get(StrataDashboard, dashboard_id)
    if d is None or d.project_id != proj.id:
        raise errors.NotFound("dashboard not found")
    return d


def _widgets(db, dash_id: str) -> list[StrataWidget]:
    return list(db.scalars(select(StrataWidget).where(StrataWidget.dashboard_id == dash_id)
                           .order_by(StrataWidget.position, StrataWidget.created_at)))


def _iso(v):
    return v.isoformat() if v else None


def widget_view(w: StrataWidget, results: bool = True) -> dict:
    out = {"id": w.id, "title": w.title, "query": w.query, "chart": w.chart, "x": w.x, "y": w.y,
           "group_by": w.group_by, "position": w.position, "options": w.options or {},
           "refreshed_at": _iso(w.refreshed_at), "duration_ms": w.duration_ms, "error": w.error}
    if results:
        from .dataplane import json_safe

        out["result"] = json_safe(w.result)  # a result saved before NaN was kept as text can still hold one
    return out


def dashboard_view(db, d: StrataDashboard, results: bool = True) -> dict:
    now = clock.now()
    ws = _widgets(db, d.id)
    return {"id": d.id, "project_id": d.project_id, "title": d.title,
            "source": {"kind": d.source_kind, "session_id": d.source_id},
            "refresh": SCHEDULE_NAMES.get(d.refresh_every_s, "off"), "refresh_every_s": d.refresh_every_s,
            "next_refresh_at": _iso(d.next_refresh_at) if d.refresh_every_s else None,
            "last_refreshed_at": _iso(d.last_refreshed_at), "status": d.last_status, "note": d.last_note,
            "refreshing": bool(d.lease_until and d.lease_until > now), "widget_count": len(ws),
            "created_at": _iso(d.created_at), "updated_at": _iso(d.updated_at), "server_time": now.isoformat(),
            **({"widgets": [widget_view(w) for w in ws]} if results else {})}


def _check_source(db, proj: Project, kind: str, session_id: str | None) -> str | None:
    if kind == "postgres":
        return None
    res = db.get(Resource, session_id) if session_id else None
    if res is None or res.project_id != proj.id or res.service != "analytics" or res.kind != "session" \
            or res.deleted_at is not None:
        raise errors.InvalidRequest("name one of the project's analytics sessions as session_id",
                                    next_step="Start a session on the Analytics page.")
    return res.id


def _add_widget(db, proj: Project, d: StrataDashboard, w: WidgetIn, position: int) -> StrataWidget:
    row = StrataWidget(dashboard_id=d.id, tenant_id=proj.tenant_id, project_id=proj.id, title=w.title.strip(),
                       query=w.query, chart=w.chart, x=w.x, y=w.y, group_by=w.group_by,
                       position=w.position if w.position is not None else position, options=w.options or {})
    db.add(row)
    return row


def _new_dashboard(db, ctx, proj: Project, title: str, source: str, session_id: str | None, refresh: str,
                   widgets: list[WidgetIn]) -> StrataDashboard:
    from sqlalchemy import func

    n = db.scalar(select(func.count()).select_from(StrataDashboard).where(StrataDashboard.project_id == proj.id))
    if n >= MAX_DASHBOARDS:
        raise errors.InvalidRequest(f"a project can have at most {MAX_DASHBOARDS} dashboards",
                                    next_step="Delete one you no longer use.")
    d = StrataDashboard(tenant_id=proj.tenant_id, project_id=proj.id, title=title.strip(), source_kind=source,
                        source_id=_check_source(db, proj, source, session_id), refresh_every_s=SCHEDULES[refresh],
                        created_by=ctx.principal_id)
    d.next_refresh_at = clock.now() + timedelta(seconds=d.refresh_every_s) if d.refresh_every_s else None
    db.add(d)
    db.flush()
    for i, w in enumerate(widgets):
        _add_widget(db, proj, d, w, i)
    return d


def refresh_now(request: Request, db, ctx, proj: Project, d: StrataDashboard, only: str | None = None) -> None:
    """A person's refresh, of the whole dashboard or one widget, in this request. Takes the
    dashboard's lease so a scheduled refresh doesn't run it at the same time."""
    owner = f"api:{uuid.uuid4().hex[:12]}"
    if not _claim(db, d.id, owner, MANUAL_LEASE_S, due_only=False):
        raise errors.Conflict("this dashboard is being refreshed right now", retry_after=5,
                              next_step="Wait a few seconds; the results appear when it finishes.")
    try:
        ws = _widgets(db, d.id)
        items = [(w.id, w.query) for w in ws if only is None or w.id == only]
        run = request_runner(request, db, proj, d)
    except BaseException:
        db.rollback()
        d = db.get(StrataDashboard, d.id)
        if d is not None:
            db.refresh(d)
            if d.lease_owner == owner:
                d.lease_owner = d.lease_until = None
                db.commit()
        raise
    db.commit()
    t0 = time.perf_counter()
    outcomes = run_widgets(run, items, CONCURRENCY)
    d = db.get(StrataDashboard, d.id)
    if only is not None:
        # One widget: the dashboard's own schedule and status stay as they were.
        keep = (d.last_refreshed_at, d.last_status, d.last_note, d.next_refresh_at)
        store_results(db, d, items, outcomes, owner=owner, trigger="manual", elapsed_ms=(time.perf_counter() - t0) * 1000)
        d.last_refreshed_at, d.last_status, d.last_note, d.next_refresh_at = keep
    else:
        store_results(db, d, items, outcomes, owner=owner, trigger="manual", elapsed_ms=(time.perf_counter() - t0) * 1000)
    # Widgets nobody picked a chart for get one from their first result.
    for w in _widgets(db, d.id):
        if w.chart == "auto" and w.result:
            g = infer_chart(w.result)
            w.chart, w.x, w.y, w.group_by = g["chart"], g.get("x"), g.get("y"), g.get("group_by")
    from ..authz import audit

    audit(db, ctx, "dashboard.refresh", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=d.id, result="ok",
          widgets=len(items))
    db.commit()


@router.get("/projects/{project_id}/dashboards")
def list_dashboards(project_id: str, db: DB, ctx: CTX):
    proj = _proj(db, ctx, project_id, write=False)
    rows = db.scalars(select(StrataDashboard).where(StrataDashboard.project_id == proj.id)
                      .order_by(StrataDashboard.created_at))
    return {"items": [dashboard_view(db, d, results=False) for d in rows], "schedules": list(SCHEDULES)}


@router.post("/projects/{project_id}/dashboards", status_code=201)
def create_dashboard(project_id: str, body: DashboardIn, request: Request, db: DB, ctx: CTX):
    """A dashboard, empty or with widgets (refreshed at once when it has any)."""
    from ..authz import audit

    proj = _proj(db, ctx, project_id, write=True)
    d = _new_dashboard(db, ctx, proj, body.title, body.source, body.session_id, body.refresh, body.widgets)
    audit(db, ctx, "dashboard.create", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=d.id, result="ok")
    db.commit()
    if body.widgets:
        _refresh_quietly(request, db, ctx, proj, d)
    return dashboard_view(db, db.get(StrataDashboard, d.id))


def _refresh_quietly(request, db, ctx, proj, d) -> None:
    """Refresh a dashboard just created: if its source can't be reached now, it is still saved."""
    try:
        refresh_now(request, db, ctx, proj, d)
    except errors.ControlPlaneError as exc:
        db.rollback()
        d = db.get(StrataDashboard, d.id)
        d.last_status, d.last_note = "error", exc.message[:300]
        db.commit()


@router.get("/projects/{project_id}/dashboards/{dashboard_id}")
def get_dashboard(project_id: str, dashboard_id: str, db: DB, ctx: CTX):
    proj = _proj(db, ctx, project_id, write=False)
    return dashboard_view(db, _dash(db, proj, dashboard_id))


@router.patch("/projects/{project_id}/dashboards/{dashboard_id}")
def update_dashboard(project_id: str, dashboard_id: str, body: DashboardPatch, db: DB, ctx: CTX):
    from ..authz import audit

    proj = _proj(db, ctx, project_id, write=True)
    d = _dash(db, proj, dashboard_id)
    if body.title is not None:
        d.title = body.title.strip()
    if body.source is not None:
        d.source_kind, d.source_id = body.source, _check_source(db, proj, body.source, body.session_id)
    if body.refresh is not None and SCHEDULES[body.refresh] != d.refresh_every_s:
        d.refresh_every_s = SCHEDULES[body.refresh]
        d.next_refresh_at = clock.now() + timedelta(seconds=d.refresh_every_s) if d.refresh_every_s else None
        if not d.refresh_every_s and d.last_status == "paused":
            d.last_status, d.last_note = None, None
    if body.order is not None:
        ws = {w.id: w for w in _widgets(db, d.id)}
        if set(body.order) != set(ws) or len(body.order) != len(ws):
            raise errors.InvalidRequest("order must list every widget of the dashboard exactly once")
        for i, wid in enumerate(body.order):
            ws[wid].position = i
    audit(db, ctx, "dashboard.update", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=d.id, result="ok")
    db.commit()
    return dashboard_view(db, d)


@router.delete("/projects/{project_id}/dashboards/{dashboard_id}", status_code=204)
def delete_dashboard(project_id: str, dashboard_id: str, db: DB, ctx: CTX):
    from ..authz import audit

    proj = _proj(db, ctx, project_id, write=True)
    d = _dash(db, proj, dashboard_id)
    for w in _widgets(db, d.id):
        db.delete(w)
    db.delete(d)
    audit(db, ctx, "dashboard.delete", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=dashboard_id,
          result="ok")
    db.commit()


@router.post("/projects/{project_id}/dashboards/{dashboard_id}:refresh")
def refresh_dashboard(project_id: str, dashboard_id: str, request: Request, db: DB, ctx: CTX):
    """Refresh every widget now (wakes a sleeping database, like any request to it)."""
    proj = _proj(db, ctx, project_id, write=True)
    refresh_now(request, db, ctx, proj, _dash(db, proj, dashboard_id))
    return dashboard_view(db, _dash(db, proj, dashboard_id))


@router.post("/projects/{project_id}/dashboards/{dashboard_id}/widgets", status_code=201)
def add_widget(project_id: str, dashboard_id: str, body: WidgetIn, request: Request, db: DB, ctx: CTX):
    """Add a widget, and run it."""
    from ..authz import audit

    proj = _proj(db, ctx, project_id, write=True)
    d = _dash(db, proj, dashboard_id)
    ws = _widgets(db, d.id)
    if len(ws) >= MAX_WIDGETS:
        raise errors.InvalidRequest(f"a dashboard can have at most {MAX_WIDGETS} widgets")
    w = _add_widget(db, proj, d, body, (max([x.position for x in ws]) + 1) if ws else 0)
    db.flush()
    wid = w.id
    audit(db, ctx, "dashboard.widget.create", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=d.id,
          result="ok", widget_id=wid)
    db.commit()
    _refresh_one_quietly(request, db, ctx, proj, d, wid)
    return widget_view(db.get(StrataWidget, wid))


def _refresh_one_quietly(request, db, ctx, proj, d, wid) -> None:
    try:
        refresh_now(request, db, ctx, proj, d, only=wid)
    except errors.ControlPlaneError as exc:
        db.rollback()
        w = db.get(StrataWidget, wid)
        if w is not None:
            w.error = exc.message[:500]
            db.commit()


@router.patch("/projects/{project_id}/dashboards/{dashboard_id}/widgets/{widget_id}")
def update_widget(project_id: str, dashboard_id: str, widget_id: str, body: WidgetPatch, request: Request, db: DB,
                  ctx: CTX):
    """Change a widget; a changed query (or an "auto" chart) runs it again."""
    from ..authz import audit

    proj = _proj(db, ctx, project_id, write=True)
    d = _dash(db, proj, dashboard_id)
    w = db.get(StrataWidget, widget_id)
    if w is None or w.dashboard_id != d.id:
        raise errors.NotFound("widget not found")
    rerun = False
    for k, v in body.model_dump(exclude_unset=True).items():
        if k in ("x", "y", "group_by"):
            v = v or None
        if k == "title":
            v = v.strip()
        if k == "query" and v != w.query:
            rerun = True
        if k == "chart" and v == "auto":
            rerun = True
        if v is not None or k in ("x", "y", "group_by"):
            setattr(w, k, v)
    audit(db, ctx, "dashboard.widget.update", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=d.id,
          result="ok", widget_id=w.id)
    db.commit()
    if rerun:
        _refresh_one_quietly(request, db, ctx, proj, d, widget_id)
    return widget_view(db.get(StrataWidget, widget_id))


@router.delete("/projects/{project_id}/dashboards/{dashboard_id}/widgets/{widget_id}", status_code=204)
def delete_widget(project_id: str, dashboard_id: str, widget_id: str, db: DB, ctx: CTX):
    from ..authz import audit

    proj = _proj(db, ctx, project_id, write=True)
    d = _dash(db, proj, dashboard_id)
    w = db.get(StrataWidget, widget_id)
    if w is None or w.dashboard_id != d.id:
        raise errors.NotFound("widget not found")
    db.delete(w)
    audit(db, ctx, "dashboard.widget.delete", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=d.id,
          result="ok", widget_id=widget_id)
    db.commit()


@router.post("/projects/{project_id}/dashboards/{dashboard_id}/widgets/{widget_id}:refresh")
def refresh_widget(project_id: str, dashboard_id: str, widget_id: str, request: Request, db: DB, ctx: CTX):
    proj = _proj(db, ctx, project_id, write=True)
    d = _dash(db, proj, dashboard_id)
    w = db.get(StrataWidget, widget_id)
    if w is None or w.dashboard_id != d.id:
        raise errors.NotFound("widget not found")
    refresh_now(request, db, ctx, proj, d, only=widget_id)
    return widget_view(db.get(StrataWidget, widget_id))


@router.post("/projects/{project_id}/dashboards:from-table")
def from_table(project_id: str, body: FromTableIn, request: Request, db: DB, ctx: CTX):
    """Profile a table (as the read-only role) and propose widgets for it. `preview`: just the
    profile and the proposals; otherwise a dashboard with them (or with `widgets`, the ones kept)."""
    from ..authz import audit
    from .dataplane import project_db_waiting

    proj = _proj(db, ctx, project_id, write=True)
    profile = profile_table(project_db_waiting(request, db, proj.id), body.table)
    proposals = propose(profile)
    note = None
    if body.ai and body.widgets is None:
        extra, note = ai_suggestions(request, proj, profile, proposals)
        proposals += extra
    if body.preview:
        return {"profile": profile, "widgets": proposals, "ai_note": note,
                "title": body.title or f"{_label(body.table)} overview", "refresh": body.refresh}
    keep = body.widgets if body.widgets is not None else [WidgetIn(**w) for w in proposals]
    if not keep:
        raise errors.InvalidRequest("keep at least one widget")
    d = _new_dashboard(db, ctx, proj, body.title or f"{_label(body.table)} overview", "postgres", None, body.refresh,
                       keep[:MAX_WIDGETS])
    audit(db, ctx, "dashboard.create", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=d.id, result="ok",
          from_table=body.table, widgets=len(keep))
    db.commit()
    _refresh_quietly(request, db, ctx, proj, d)
    return JSONCreated(dashboard_view(db, db.get(StrataDashboard, d.id)))


@router.post("/projects/{project_id}/dashboards:from-query", status_code=201)
def from_query(project_id: str, body: FromQueryIn, request: Request, db: DB, ctx: CTX):
    """A dashboard with one widget, from a query (its chart picked from the result unless given)."""
    from ..authz import audit

    proj = _proj(db, ctx, project_id, write=True)
    w = WidgetIn(**body.model_dump(include={"title", "query", "chart", "x", "y", "group_by", "options"}))
    d = _new_dashboard(db, ctx, proj, body.title, body.source, body.session_id, body.refresh, [w])
    audit(db, ctx, "dashboard.create", tenant_id=proj.tenant_id, project_id=proj.id, resource_id=d.id, result="ok",
          from_query=True)
    db.commit()
    _refresh_quietly(request, db, ctx, proj, d)
    return dashboard_view(db, db.get(StrataDashboard, d.id))


def JSONCreated(body: dict):
    from fastapi.responses import JSONResponse

    return JSONResponse(body, status_code=201)


def purge(db, proj: Project) -> None:
    """A deleted project's dashboards go with it."""
    for w in db.scalars(select(StrataWidget).where(StrataWidget.project_id == proj.id)):
        db.delete(w)
    for d in db.scalars(select(StrataDashboard).where(StrataDashboard.project_id == proj.id)):
        db.delete(d)
