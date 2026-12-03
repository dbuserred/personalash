"""The worker that runs one dbt run, in a thread of the process that took its lease (jobs.py's
execute step starts it and polls). It gets the project, runs each command in the sandbox
(sandbox.py), heartbeats the run's lease and the project's dbt lease, streams the redacted log into
the run's record, and stores the results and lineage. Everything it creates is undone at the end:
the run directory is deleted, the database role loses its login, the socket bridge closes.
"""
from __future__ import annotations

import logging
import os
import secrets
import shutil
import socket
import tempfile
import threading
import uuid
from datetime import timedelta
from pathlib import Path

from ... import clock, errors
from ...models import Project, Resource, StrataDbtProject, StrataDbtRun

log = logging.getLogger("control_plane.strata.dbt")

WORKER = f"{socket.gethostname()}:{uuid.uuid4().hex[:8]}"[:64]
MAX_PARALLEL = max(2, (os.cpu_count() or 2) // 2)  # dbt runs at once in this process
HEARTBEAT_S = 2.0
MAX_THREADS = 8

_threads: dict[str, threading.Thread] = {}
_cancelled: set[str] = set()
_lock = threading.Lock()
_slots = threading.BoundedSemaphore(MAX_PARALLEL)


def alive(run_id: str) -> bool:
    with _lock:
        t = _threads.get(run_id)
        return t is not None and t.is_alive()


def cancel(run_id: str) -> None:
    with _lock:
        _cancelled.add(run_id)


def start(platform, run_id: str) -> None:
    with _lock:
        t = _threads.get(run_id)
        if t is not None and t.is_alive():
            return
        t = threading.Thread(target=_work, args=(platform, run_id), name=f"dbt-{run_id}", daemon=True)
        _threads[run_id] = t
        for k in [k for k, v in _threads.items() if not v.is_alive() and k != run_id]:
            _threads.pop(k, None)
    t.start()


def wait(run_id: str, timeout: float = 120) -> None:
    """Tests: until the run's worker has finished."""
    with _lock:
        t = _threads.get(run_id)
    if t is not None:
        t.join(timeout)


class _Fail(Exception):
    pass


def _work(platform, run_id: str) -> None:
    from . import jobs

    status, summary, extra = "failed", "the run stopped unexpectedly", {}
    acquired = _slots.acquire(timeout=600)
    try:
        if not acquired:
            raise _Fail("too many dbt runs on this server right now; start it again in a moment")
        status, summary, extra = _go(platform, run_id)
    except _Fail as exc:
        status, summary = "failed", str(exc)
    except Exception as exc:  # noqa: BLE001 - recorded as a failure, never left running
        log.exception("dbt run %s failed", run_id)
        status, summary = "failed", f"the run failed inside Strata (internal error: {type(exc).__name__})"
    finally:
        if acquired:
            _slots.release()
        try:
            with platform.sessions() as db:
                run = db.get(StrataDbtRun, run_id)
                if run is not None:
                    for k, v in extra.items():
                        setattr(run, k, {**(run.details or {}), **v} if k == "details" else v)
                    if run.status not in jobs.FINISHED:
                        if run_id in _cancelled:
                            status, summary = "cancelled", "the run was cancelled"
                        jobs.finish(run, status, summary)
                    run.lease_owner = run.lease_until = None
                    jobs.release_project(db, run.project_id, run.id)
                db.commit()
        except Exception:  # noqa: BLE001
            log.exception("recording dbt run %s failed", run_id)
        with _lock:
            _cancelled.discard(run_id)


def _heartbeat(platform, run_id: str, sink, stop: threading.Event) -> None:
    last = None
    while not stop.wait(HEARTBEAT_S):
        try:
            text = sink.text() if sink is not None else None
            with platform.sessions() as db:
                run = db.get(StrataDbtRun, run_id)
                if run is None:
                    return
                now = clock.now()
                run.lease_until = now + timedelta(seconds=60)
                if text is not None and text != last:
                    run.log, last = text, text
                cfg = db.get(StrataDbtProject, run.project_id)
                if cfg is not None and cfg.lease_owner == run.id:
                    cfg.lease_until = now + timedelta(seconds=60)
                db.commit()
        except Exception:  # noqa: BLE001 - the next beat tries again
            log.warning("dbt heartbeat failed", exc_info=True)


def _target(platform, db, proj: Project, run: StrataDbtRun):
    from ...adapters.mercury import owner_role
    from .. import dataplane

    branch = None if run.target == "main" else run.target
    ep = dataplane._main_endpoint(db, proj, branch)
    br = db.get(Resource, ep.parent_id)
    return ep.outputs["database"], owner_role(br.parent_id)


def _fetch(platform, db, proj: Project, cfg: StrataDbtProject, run: StrataDbtRun, dest: Path) -> dict:
    """The project's files into `dest`. Returns details (source, commit)."""
    from . import source

    if cfg.source in ("upload", "starter"):
        if not cfg.archive:
            raise _Fail("there is no uploaded dbt project; upload a .zip or generate the starter again")
        source.extract_zip(cfg.archive, dest)
        return {"source": cfg.source, "archive_sha256": cfg.archive_sha256}
    if cfg.source == "github":
        from ...models import StrataGithubConnection
        from sqlalchemy import select

        from . import github as dgh

        conn = db.scalars(select(StrataGithubConnection).where(StrataGithubConnection.project_id == proj.id)).first()
        if conn is None or conn.status != "active" or not conn.repository_id:
            raise _Fail("the project isn't connected to a GitHub repository (Settings, GitHub)")
        sha = run.head_sha or dgh.branch_head(platform.settings, conn)
        data = dgh.tarball(platform.settings, conn, sha)
        source.extract_tarball(data, dest, cfg.directory)
        return {"source": "github", "repository": conn.repository, "commit": sha, "directory": cfg.directory}
    raise _Fail("choose where the dbt project comes from first")


def _go(platform, run_id: str):
    from ... import sandbox as sandbox_workers
    from . import lineage, sandbox, source

    settings = platform.settings
    with platform.sessions() as db:
        run = db.get(StrataDbtRun, run_id)
        proj = db.get(Project, run.project_id)
        cfg = db.get(StrataDbtProject, run.project_id)
        if cfg is None or proj is None:
            raise _Fail("dbt isn't set up for this project any more")
        commands = list(run.commands)
        schema, threads = run.target_schema or cfg.target_schema, min(int(cfg.threads or 4), MAX_THREADS)
        sources = [s for s in (cfg.source_schemas or ["public"]) if isinstance(s, str)]
        database, owner = _target(platform, db, proj, run)
        tenant = proj.tenant_id
        # With sandbox workers (CP_SANDBOX_URL) dbt runs there: the worker checks dbt and its
        # isolation and says which it used (control_plane/sandbox.py). Never locally instead.
        remote = sandbox_workers.dbt_enabled()
        mode = "?"
        if not remote:
            if not sandbox.dbt_available(settings):
                raise _Fail("dbt isn't installed on this server (the control plane's `dbt` extra)")
            try:
                mode = sandbox.isolation(settings)
            except RuntimeError as exc:
                raise _Fail(str(exc)) from None
        base = Path(settings.dbt_work_dir or tempfile.gettempdir())
        base.mkdir(parents=True, exist_ok=True)
        ws = Path(tempfile.mkdtemp(prefix="sdbt-", dir=str(base)))
        os.chmod(ws, 0o700)
        try:
            for d in ("project", "profiles", "out", "home", "tmp", "pg"):
                (ws / d).mkdir(mode=0o700)
            try:
                details = _fetch(platform, db, proj, cfg, run, ws / "project")
            except source.SourceError as exc:
                raise _Fail(str(exc)) from None
            except errors.ControlPlaneError as exc:
                raise _Fail(exc.message) from None
        except Exception:
            shutil.rmtree(ws, ignore_errors=True)
            raise
        db.commit()
    backend = platform.registry.get("mercury").backend
    password = secrets.token_urlsafe(32)
    sink = sandbox.LogSink([password])
    stop = threading.Event()
    hb = threading.Thread(target=_heartbeat, args=(platform, run_id, sink, stop), daemon=True, name="dbt-heartbeat")
    hb.start()
    bridge = None
    role_ready = False
    timeout = max(30, int(settings.dbt_timeout_s or 900))
    results, manifest, counts, ok, summary = [], None, {}, True, ""
    try:
        try:
            info = source.check_project(ws / "project")
        except source.SourceError as exc:
            raise _Fail(str(exc)) from None
        sink.add(f"strata: dbt project {info['name']} from {details['source']}"
                 + (f" ({details.get('repository')} @ {str(details.get('commit'))[:7]}, {details.get('directory')}/)"
                    if details["source"] == "github" else ""))
        if not remote:
            sink.add(f"strata: isolation: {mode}; target {run.target}, schema {schema}")
        role_ready = True  # whatever prepare_role got through is undone
        _with_retries(lambda: sandbox.prepare_role(
            backend, database=database, owner=owner, readonly=f"{owner}_readonly", target=schema, sources=sources,
            # Every command's time, and as long again for a turn on a sandbox worker (it queues).
            password=password, valid_s=timeout * (len(commands) + 2) + 300, threads=threads,
            statement_timeout_s=timeout))
        argvs = ([["deps"]] if info["packages"] == "local" else []) + [_argv(c) for c in commands]
        if remote:
            # The worker runs every command (its own copy of the project, its own bridge to the
            # database, the same sandbox) and streams the log and each command's outcome back.
            try:
                stream = sandbox_workers.dbt(sandbox_workers.DbtJob(
                    project=ws / "project", argvs=argvs, host=backend.host, port=backend.port,
                    sslmode=getattr(backend, "sslmode", None), dbname=database, role=sandbox.dbt_role(owner),
                    password=password, profile=info["profile"], schema=schema, threads=threads, timeout_s=timeout,
                    tenant=tenant, queue_s=timeout),
                    sink=sink, cancelled=lambda: run_id in _cancelled)
            except sandbox_workers.DbtFailed as exc:
                raise _Fail(str(exc)) from None
            except errors.ControlPlaneError as exc:
                raise _Fail(f"{exc.message}; start the run again in a moment") from None
            mode = stream.isolation
            sink.add(f"strata: isolation: {mode}; target {run.target}, schema {schema}; "
                     f"on a sandbox worker (runtime {stream.runtime})")
            details = {**details, "runtime": stream.runtime}
            commands_out = stream
        else:
            bridge = sandbox.Bridge(ws / "pg", backend.host, backend.port, getattr(backend, "sslmode", None))
            tgt = sandbox.Target(host=backend.host, port=backend.port, dbname=database, role=sandbox.dbt_role(owner),
                                 password=password)
            (ws / "profiles" / "profiles.yml").write_text(
                sandbox.profiles_yml(info["profile"], tgt, ws / "pg", schema, threads))
            commands_out = _local_commands(settings, ws, argvs, sink, timeout, mode, sandbox.hidden_paths(settings),
                                           lambda: run_id in _cancelled)
        for argv, out in commands_out:
            if out.run_results is not None:
                results = lineage.results(out.run_results) + [r for r in results if r["unique_id"] not in
                                                               {x.get("unique_id") for x in
                                                                (out.run_results.get("results") or [])}]
            if out.manifest is not None:
                manifest = out.manifest
                if sandbox.python_models(manifest):
                    ok, summary = False, "Python models aren't supported (dbt-postgres builds SQL models only)"
                    break
            if out.returncode != 0:
                ok = False
                summary = (f"`dbt {' '.join(argv)[:80]}` stopped after {timeout} s" if out.timed_out
                           else f"`dbt {' '.join(argv)[:80]}` failed")
                break
        else:
            if run_id in _cancelled:
                ok, summary = False, "the run was cancelled"
            elif remote and not commands_out.finished:
                raise _Fail(commands_out.error or
                            "the sandbox worker running dbt stopped before the run finished; start the run again")
        if remote:
            commands_out.close()  # this side stopped first (a failure, Python models): the worker stops too
        counts = lineage.summary(results)
        if ok:
            bits = [f"{v} {k}" for k, v in counts.items() if v]
            summary = f"{len(argvs)} command{'s' if len(argvs) != 1 else ''} finished" + (f": {', '.join(bits)}" if bits else "")
        else:
            bad = [r for r in results if r.get("status") in ("error", "fail")]
            if bad:
                summary += f": {len(bad)} node{'s' if len(bad) != 1 else ''} failed (first: {bad[0]['unique_id']})"
    finally:
        stop.set()
        if bridge is not None:
            bridge.close()
        if role_ready:
            sandbox.release_role(backend, database=database, owner=owner)
        shutil.rmtree(ws, ignore_errors=True)
        hb.join(5)
    graph = lineage.build(manifest, results) if manifest else {}
    extra = {"log": sink.text(), "results": results, "details": {**details, "isolation": mode, "counts": counts,
                                                                    "dbt_project": info["name"]}}
    if graph:
        extra["lineage"] = graph
    return ("succeeded" if ok else "failed"), summary, extra


def _local_commands(settings, ws: Path, argvs: list[list[str]], sink, timeout: float, mode: str, hide: list[str],
                    cancelled):
    """Each command in this process's sandbox, in order, as (argv, Outcome); stops when cancelled."""
    from . import sandbox

    for argv in argvs:
        if cancelled():
            return
        sink.add("$ dbt " + " ".join(argv))
        yield argv, sandbox.run_command(settings=settings, ws=ws, project=ws / "project", argv=argv, sink=sink,
                                        timeout_s=timeout, isolation_mode=mode, hide=hide)


def _with_retries(fn, attempts: int = 3):
    """Catalog changes (GRANT, ALTER ROLE, ALTER DEFAULT PRIVILEGES) can collide with another
    session changing the same catalog rows ("tuple concurrently updated", a deadlock): the role
    set-up is idempotent, so it is run again."""
    import time

    import psycopg

    for i in range(attempts):
        try:
            return fn()
        except psycopg.Error as exc:
            state = getattr(exc, "sqlstate", None)
            if i + 1 >= attempts or state not in ("XX000", "40001", "40P01", "55P03", "23505"):
                raise
            log.warning("dbt role set-up collided (%s); retrying", state)
            time.sleep(0.5 * (i + 1))


def _argv(command: str) -> list[str]:
    from .jobs import parse_command

    try:
        return parse_command(command)
    except errors.ControlPlaneError as exc:
        raise _Fail(exc.message) from None
