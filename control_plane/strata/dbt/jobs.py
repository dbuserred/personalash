"""dbt jobs and runs: the commands a job may run, schedules, the `strata.dbt.run` operation, and the
controller's scheduled pass.

Commands. Each is `dbt <build|run|test|seed|snapshot|compile|docs generate>` with selection and a
few safe flags (--select, --exclude, --selector, --full-refresh, --fail-fast, --vars, --threads,
--empty, --indirect-selection, --resource-type). Flags that name paths, profiles or targets
(--project-dir, --profiles-dir, --target, --state, --target-path, --log-path ...) are refused:
Strata decides where dbt runs and as whom. `dbt deps` isn't a command: local packages are
installed offline before the first command, remote ones must be vendored (source.py).

Runs. A run is an operation with four steps, each safe to repeat:
  prepare   the run is still wanted (not cancelled, the project still has dbt set up)
  database  the target's endpoint: main, or the pull request's preview branch `pr-<n>`. A person's
            run wakes a sleeping database; a scheduled run never does (it is skipped, like a
            dashboard refresh: a Free project still sleeps when idle).
  execute   takes the project's dbt lease (one run at a time per project: a conditional UPDATE,
            so of two runs only one wins; the other waits), then runs dbt in a worker thread
            (runner.py) that heartbeats the run's lease. The step polls; a run whose worker died
            (its lease expired, no thread here) is failed as interrupted, never run twice at once.
  report    a project log entry (service strata-dbt), an alert when it failed, the job's last
            status, and for a pull request's build the GitHub check run.
"""
from __future__ import annotations

import logging
import re
import shlex
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, or_, select, update

from ... import clock, errors
from ...authz import SYSTEM
from ...models import Project, StrataDbtJob, StrataDbtProject, StrataDbtRun
from ...operations import Step, W, Wait, workflow

log = logging.getLogger("control_plane.strata.dbt")

TYPE = "strata.dbt.run"
SERVICE = "strata-dbt"
FINISHED = ("succeeded", "failed", "skipped", "cancelled")
LEASE_S = 60            # a run's heartbeat lease, renewed every few seconds while dbt runs
MAX_COMMANDS = 10
MAX_COMMAND_LEN = 2000
MAX_JOBS = 50
RUN_RETENTION = 200     # runs kept per project (older ones go)
MIN_INTERVAL_S = 15 * 60
CHECK_NAME = "Strata dbt build"
SUBCOMMANDS = {"build", "run", "test", "seed", "snapshot", "compile", "docs"}
VALUE_FLAGS = {"--select": "select", "-s": "select", "--models": "select", "-m": "select", "--exclude": "exclude",
               "--selector": "selector", "--vars": "vars", "--threads": "threads",
               "--indirect-selection": "indirect", "--resource-type": "rtype", "--resource-types": "rtype"}
BOOL_FLAGS = {"--full-refresh", "-f", "--fail-fast", "-x", "--empty", "--no-compile", "--empty-catalog",
              "--warn-error", "--no-fail-fast", "--static"}
SCHEDULE_NAMES = {"off": None, "hourly": "0 * * * *", "daily": "0 3 * * *"}
JOB_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}$")


# ---- commands ----------------------------------------------------------------------------------------

def parse_command(text: str) -> list[str]:
    """`dbt build --select tag:daily` -> ["build", "--select", "tag:daily"], or InvalidRequest."""
    if not isinstance(text, str) or not text.strip():
        raise errors.InvalidRequest("a command is empty")
    if len(text) > MAX_COMMAND_LEN or re.search(r"[\x00-\x08\x0a-\x1f\x7f]", text):
        raise errors.InvalidRequest("a command is too long or has control characters")
    try:
        words = shlex.split(text)
    except ValueError:
        raise errors.InvalidRequest(f"can't read the command {text[:80]!r} (an unclosed quote?)") from None
    if words and words[0] == "dbt":
        words = words[1:]
    if not words or words[0] not in SUBCOMMANDS:
        raise errors.InvalidRequest(
            f"{text[:80]!r}: commands are dbt build, run, test, seed, snapshot, compile or docs generate",
            next_step="For example: dbt build --select tag:daily")
    out = [words[0]]
    i = 1
    if words[0] == "docs":
        if len(words) < 2 or words[1] != "generate":
            raise errors.InvalidRequest("of the docs commands, only `dbt docs generate` runs here")
        out.append("generate")
        i = 2
    while i < len(words):
        w = words[i]
        flag, _, inline = w.partition("=") if w.startswith("--") else (w, "", "")
        if flag in BOOL_FLAGS:
            out.append(flag)
            i += 1
            continue
        if flag in VALUE_FLAGS:
            vals = [inline] if inline else []
            i += 1
            while not inline and i < len(words) and not words[i].startswith("-"):
                vals.append(words[i])
                i += 1
                if VALUE_FLAGS[flag] in ("vars", "threads", "selector", "indirect"):
                    break
            if not vals:
                raise errors.InvalidRequest(f"{flag} needs a value")
            kind = VALUE_FLAGS[flag]
            if kind == "threads" and not (len(vals) == 1 and vals[0].isdigit() and 1 <= int(vals[0]) <= 8):
                raise errors.InvalidRequest("--threads is 1 to 8")
            if kind == "vars" and len(vals[0]) > 4000:
                raise errors.InvalidRequest("--vars is limited to 4000 characters")
            if kind != "vars" and any(not re.fullmatch(r"[A-Za-z0-9_.:+*@/,=<>\[\]-]{1,300}", v) for v in vals):
                raise errors.InvalidRequest(f"{flag}: {' '.join(vals)[:80]!r} isn't a selector dbt accepts here")
            out += [flag, *vals]
            continue
        raise errors.InvalidRequest(
            f"{w[:60]!r} isn't allowed here. Flags: --select, --exclude, --selector, --full-refresh, --fail-fast, "
            "--vars, --threads, --empty, --indirect-selection, --resource-type",
            next_step="Strata chooses the project folder, profile and target itself.")
    return out


def check_commands(cmds) -> list[str]:
    if not isinstance(cmds, list) or not cmds:
        raise errors.InvalidRequest("give at least one command, like dbt build")
    if len(cmds) > MAX_COMMANDS:
        raise errors.InvalidRequest(f"a job runs at most {MAX_COMMANDS} commands")
    out = []
    for c in cmds:
        argv = parse_command(c)
        out.append("dbt " + " ".join(shlex.quote(a) for a in argv))
    return out


# ---- schedules -------------------------------------------------------------------------------------------

FIELDS = (("minute", 0, 59), ("hour", 0, 23), ("day of month", 1, 31), ("month", 1, 12), ("day of week", 0, 7))


def _field(text: str, name: str, lo: int, hi: int) -> set[int]:
    out: set[int] = set()
    for part in text.split(","):
        step = 1
        if "/" in part:
            part, s = part.split("/", 1)
            if not s.isdigit() or int(s) < 1:
                raise errors.InvalidRequest(f"cron {name}: bad step {s!r}")
            step = int(s)
        if part == "*":
            a, b = lo, hi
        elif "-" in part:
            a_, b_ = part.split("-", 1)
            if not (a_.isdigit() and b_.isdigit()):
                raise errors.InvalidRequest(f"cron {name}: bad range {part!r}")
            a, b = int(a_), int(b_)
        elif part.isdigit():
            a = b = int(part)
            if step > 1:
                b = hi
        else:
            raise errors.InvalidRequest(f"cron {name}: {part!r} isn't a number, range or *")
        if a < lo or b > hi or a > b:
            raise errors.InvalidRequest(f"cron {name}: {part!r} is outside {lo}-{hi}")
        out.update(range(a, b + 1, step))
    return out


def parse_cron(expr: str) -> tuple:
    words = expr.split()
    if len(words) != 5:
        raise errors.InvalidRequest("a cron schedule has five fields: minute hour day-of-month month day-of-week",
                                    next_step="For example: 30 6 * * 1-5 (06:30 UTC on weekdays)")
    sets = [_field(w, n, lo, hi) for w, (n, lo, hi) in zip(words, FIELDS)]
    if 7 in sets[4]:
        sets[4] = (sets[4] - {7}) | {0}
    return tuple(sets) + (words[2] != "*", words[4] != "*")


def cron_next(expr: str, after: datetime) -> datetime:
    """The first time strictly after `after` (UTC) that the expression matches."""
    mins, hours, doms, months, dows, dom_r, dow_r = parse_cron(expr)
    t = after.astimezone(timezone.utc).replace(second=0, microsecond=0) + timedelta(minutes=1)
    day = t.replace(hour=0, minute=0)
    for _ in range(366 * 5):
        if day.month in months:
            dow = (day.weekday() + 1) % 7
            ok = (day.day in doms or dow in dows) if (dom_r and dow_r) else (day.day in doms and dow in dows)
            if ok:
                for h in sorted(hours):
                    for m in sorted(mins):
                        cand = day.replace(hour=h, minute=m)
                        if cand >= t:
                            return cand
        day += timedelta(days=1)
    raise errors.InvalidRequest("that cron schedule never runs")


def check_schedule(schedule: str) -> str:
    """off | hourly | daily | a cron expression at most every MIN_INTERVAL_S."""
    s = " ".join(str(schedule or "off").split()).lower()
    if s in SCHEDULE_NAMES:
        return s
    expr = s[5:].strip() if s.startswith("cron:") else s
    parse_cron(expr)
    t = datetime(2026, 1, 5, tzinfo=timezone.utc)
    prev = cron_next(expr, t)
    for _ in range(50):
        nxt = cron_next(expr, prev)
        if (nxt - prev).total_seconds() < MIN_INTERVAL_S:
            raise errors.InvalidRequest(f"a schedule may run at most every {MIN_INTERVAL_S // 60} minutes",
                                        next_step="Use hourly, or a cron expression like 0,30 * * * *")
        prev = nxt
    return expr


def next_due(schedule: str, after: datetime) -> datetime | None:
    expr = SCHEDULE_NAMES.get(schedule, schedule)
    if not expr:
        return None
    return cron_next(expr, after)


# ---- runs ---------------------------------------------------------------------------------------------

def new_run(db, platform, proj: Project, cfg: StrataDbtProject, *, commands: list[str], trigger: str,
            job: StrataDbtJob | None = None, by: str | None = None, target: str = "main", pr: int | None = None,
            head_sha: str | None = None, key: str | None = None, ctx=None) -> StrataDbtRun:
    """Record a run and queue its operation."""
    from ...operations import submit

    run = StrataDbtRun(tenant_id=proj.tenant_id, project_id=proj.id, job_id=job.id if job else None, trigger=trigger,
                       commands=list(commands), target=target, pr_number=pr, head_sha=head_sha,
                       target_schema=(job.target_schema if job and job.target_schema else cfg.target_schema),
                       status="queued", requested_by=by, details={}, results=[], lineage={})
    db.add(run)
    db.flush()
    op = submit(db, ctx or SYSTEM, type=TYPE, tenant_id=proj.tenant_id, scope_id=proj.id, request={"run_id": run.id},
                ttl_hours=platform.settings.idempotency_ttl_hours, workspace_id=proj.workspace_id,
                project_id=proj.id, idempotency_key=(key or f"dbt-run:{run.id}")[:200],
                trigger="api" if trigger in ("manual", "assistant", "terminal") else "event")
    run.operation_id = op.id
    if job is not None:
        job.last_run_id, job.last_status = run.id, "queued"
    old = db.scalars(select(StrataDbtRun.id).where(StrataDbtRun.project_id == proj.id)
                     .order_by(StrataDbtRun.created_at.desc()).offset(RUN_RETENTION)).all()
    if old:
        db.execute(delete(StrataDbtRun).where(StrataDbtRun.id.in_(old)).execution_options(synchronize_session=False))
    return run


def _run(w: W) -> StrataDbtRun:
    run = w.db.get(StrataDbtRun, w.op.request.get("run_id"))
    if run is None:
        raise errors.PermanentStepError("the dbt run no longer exists", "not_found")
    return run


def finish(run: StrataDbtRun, status: str, summary: str) -> None:
    run.status, run.summary = status, (summary or "")[:500]
    run.finished_at = run.finished_at or clock.now()


def _prepare(w: W):
    run = _run(w)
    if run.status in FINISHED:
        return None
    cfg = w.db.get(StrataDbtProject, run.project_id)
    if cfg is None or cfg.source == "none":
        finish(run, "skipped", "dbt isn't set up for this project any more")
    return None


def _endpoint(w: W, proj: Project, run: StrataDbtRun):
    from .. import dataplane
    from ..github import sync

    if run.target == "main":
        return dataplane._main_endpoint(w.db, proj), None
    br = sync._branch(w, proj, run.target)
    ep = sync._rw_endpoint(w, br) if br is not None else None
    if ep is None:
        raise errors.PermanentStepError(f"the preview branch {run.target} is gone", "conflict")
    return ep, br.name


def _database(w: W):
    from ..dashboards import _sleeping
    from ..github import sync

    run, proj = _run(w), w.project()
    if run.status in FINISHED:
        return None
    if proj is None or proj.deleted_at is not None:
        finish(run, "skipped", "the project was deleted")
        return None
    if run.trigger == "schedule" and run.target == "main" and _sleeping(w.db, proj):
        finish(run, "skipped", "the database is asleep: scheduled runs don't wake it (run it by hand to wake it)")
        return None
    ep, branch = _endpoint(w, proj, run)
    out = sync._awake(w, ep)
    if out is not None:
        return out
    mercury = w.p.registry.get("mercury")
    if not getattr(mercury, "real", False):
        raise errors.PermanentStepError("this server's Postgres engine is simulated, so dbt can't run", "unsupported")
    from .. import dataplane

    dataplane.reach(w.p, mercury.backend, w.db, proj, ep, branch, {}, sync._READY)  # roles bootstrapped
    return None


def claim_project(db, project_id: str, run_id: str) -> bool:
    now = clock.now()
    r = db.execute(update(StrataDbtProject).where(
        StrataDbtProject.project_id == project_id,
        or_(StrataDbtProject.lease_until.is_(None), StrataDbtProject.lease_until < now,
            StrataDbtProject.lease_owner == run_id))
        .values(lease_owner=run_id, lease_until=now + timedelta(seconds=LEASE_S))
        .execution_options(synchronize_session=False))
    return r.rowcount == 1


def release_project(db, project_id: str, run_id: str) -> None:
    db.execute(update(StrataDbtProject).where(StrataDbtProject.project_id == project_id,
                                              StrataDbtProject.lease_owner == run_id)
               .values(lease_owner=None, lease_until=None).execution_options(synchronize_session=False))


def _execute(w: W):
    from . import runner

    run = _run(w)
    if run.status in FINISHED:
        return None
    now = clock.now()
    if run.status == "queued":
        if not claim_project(w.db, run.project_id, run.id):
            w.db.commit()
            return Wait(5, "another dbt run is in progress for this project")
        run.status, run.started_at = "running", now
        run.lease_owner, run.lease_until = runner.WORKER, now + timedelta(seconds=LEASE_S)
        w.db.commit()
        runner.start(w.p, run.id)
        return Wait(2, "dbt is running")
    if runner.alive(run.id) or (run.lease_until is not None and run.lease_until > now):
        return Wait(2, "dbt is running")
    finish(run, "failed", "the run was interrupted (the server running it stopped); start it again")
    release_project(w.db, run.project_id, run.id)
    return None


def _report_step(w: W):
    run = _run(w)
    if not run.details.get("reported"):
        report(w, run)
        run.details = {**run.details, "reported": True}
        return Wait(0, "reported")
    if run.status == "failed":
        raise errors.PermanentStepError(f"dbt run failed: {run.summary}", "dbt",
                                        next_step="Open Transformations for the log and each model's status.")
    return {"run_id": run.id, "status": run.status}


def report(w: W, run: StrataDbtRun) -> None:
    from ...observability import log as write_log
    from ...observability import raise_alert

    proj = w.db.get(Project, run.project_id)
    run.finished_at = run.finished_at or clock.now()
    if run.status not in FINISHED:
        finish(run, "failed", run.summary or "the run stopped before finishing")
    job = w.db.get(StrataDbtJob, run.job_id) if run.job_id else None
    if job is not None and job.last_run_id == run.id:
        job.last_status = run.status
    if proj is None:
        return
    what = f"job “{job.name}”" if job else "dbt run"
    where = "main" if run.target == "main" else f"preview branch {run.target}"
    level = "error" if run.status == "failed" else "info"
    counts = (run.details or {}).get("counts") or {}
    write_log(w.db, tenant_id=proj.tenant_id, project_id=proj.id, region=proj.region, service=SERVICE, level=level,
              message=f"dbt {what} on {where}: {run.status}: {run.summary or ''}"[:1000], operation_id=w.op.id,
              source="dbt", run_id=run.id, job_id=run.job_id, trigger=run.trigger, status=run.status,
              target=run.target, **{k: v for k, v in counts.items() if isinstance(v, int)})
    if run.status == "failed" and run.target == "main":
        raise_alert(w.db, tenant_id=proj.tenant_id, project_id=proj.id, kind="transformation_failed",
                    severity="error", reason=f"dbt {what} failed: {run.summary or ''}"[:500],
                    action_required="Open Transformations for the log and each model's status, fix the project, "
                                    "and run it again.", dedupe_key=f"dbt:{run.id}")
    if run.pr_number is not None:
        try:
            _report_check(w, proj, run)
        except errors.ControlPlaneError:
            raise
        except Exception:  # noqa: BLE001 - the check run is a courtesy; the run's own record stands
            log.warning("reporting a dbt build to GitHub failed", exc_info=True)


def _report_check(w: W, proj: Project, run: StrataDbtRun) -> None:
    from ...models import StrataGithubConnection
    from ..github import sync

    conn = w.db.scalars(select(StrataGithubConnection).where(StrataGithubConnection.project_id == proj.id)).first()
    if conn is None or conn.status != "active" or not conn.repository_id or not run.head_sha:
        return
    repo = sync._repo(w, conn)
    secrets = sync._secrets(w, proj)
    counts = (run.details or {}).get("counts") or {}
    conclusion = {"succeeded": "success", "failed": "failure", "skipped": "neutral", "cancelled": "cancelled"}[run.status]
    title = {"succeeded": "dbt build passed", "failed": "dbt build failed", "skipped": "Skipped",
             "cancelled": "Cancelled"}[run.status]
    lines = [sync._md(run.summary or title), ""]
    for r in (run.results or [])[:60]:
        if r.get("status") not in ("success", "pass"):
            lines.append(f"- `{sync._md(r.get('unique_id') or '')}`: {sync._md(r.get('status') or '')}")
    if counts:
        lines += ["", ", ".join(f"{k}: {v}" for k, v in counts.items() if v)]
    lines += ["", f"Target: preview branch `{run.target}`. Strata run `{run.id}`."]
    body = {"status": "completed", "conclusion": conclusion,
            "completed_at": clock.now().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "output": {"title": sync.scrub(title, secrets), "summary": sync.scrub("\n".join(lines)[:60_000], secrets)}}
    if run.check_run_id:
        sync._gh(repo.update_check, run.check_run_id, body)
    else:
        run.check_run_id = sync._gh(repo.create_check, {"name": CHECK_NAME, "head_sha": run.head_sha,
                                                        "external_id": run.id, **body})


def _on_fail(w: W, exc: Exception) -> None:
    from ...observability import public_error

    run = w.db.get(StrataDbtRun, w.op.request.get("run_id"))
    if run is None:
        return
    if run.status not in FINISHED or run.status == "succeeded":
        finish(run, "failed", public_error(exc))
    release_project(w.db, run.project_id, run.id)
    if not run.details.get("reported"):
        try:
            report(w, run)
        except Exception:  # noqa: BLE001
            log.warning("reporting a failed dbt run failed", exc_info=True)
        run.details = {**run.details, "reported": True}


def _on_cancel(w: W) -> None:
    from . import runner

    run = w.db.get(StrataDbtRun, w.op.request.get("run_id"))
    if run is None:
        return
    runner.cancel(run.id)
    if run.status not in FINISHED:
        finish(run, "cancelled", "the run was cancelled")
    release_project(w.db, run.project_id, run.id)
    job = w.db.get(StrataDbtJob, run.job_id) if run.job_id else None
    if job is not None and job.last_run_id == run.id:
        job.last_status = "cancelled"


workflow(TYPE,
         Step("prepare", _prepare),
         Step("database", _database, max_waits=600),
         Step("execute", _execute, max_waits=5000, cancellable=True),
         Step("report", _report_step),
         on_fail=_on_fail, on_cancel=_on_cancel)


# ---- pull requests (from the GitHub integration) ---------------------------------------------------------

def on_preview_ready(w: W, gh_run) -> None:
    """Called by the GitHub integration once a pull request's preview branch is ready: queue
    `dbt build` on it when the project asked for PR builds. Pull requests from forks don't get one
    unless the owner allowed them for dbt too (TM-DBT-7). Never raises."""
    try:
        cfg = w.db.get(StrataDbtProject, gh_run.project_id)
        if cfg is None or not cfg.pr_builds or cfg.source != "github" or gh_run.kind != "preview" \
                or gh_run.status != "succeeded" or gh_run.pr_number is None:
            return
        if (gh_run.details or {}).get("fork") and not cfg.pr_forks:
            return
        proj = w.db.get(Project, gh_run.project_id)
        if proj is None:
            return
        new_run(w.db, w.p, proj, cfg, commands=["dbt build"], trigger="pr", target=f"pr-{int(gh_run.pr_number)}",
                pr=int(gh_run.pr_number), head_sha=gh_run.head_sha, key=f"dbt-pr:{gh_run.id}")
    except Exception:  # noqa: BLE001 - the preview branch itself is ready either way
        log.warning("queueing a dbt build for a pull request failed", exc_info=True)


# ---- the controller's scheduled pass -------------------------------------------------------------------

PER_PASS = 20


def scheduled_pass(platform, mine) -> int:
    """Queue the runs of jobs that are due (each claimed by moving next_run_at with a conditional
    UPDATE, so of two replicas one queues it). A sleeping database isn't woken: the run is
    skipped (its record says so) and the schedule moves on. Never raises."""
    done = 0
    try:
        with platform.sessions() as db:
            now = clock.now()
            due = db.scalars(select(StrataDbtJob).where(StrataDbtJob.next_run_at.is_not(None),
                                                       StrataDbtJob.next_run_at <= now)
                             .order_by(StrataDbtJob.next_run_at).limit(PER_PASS)).all()
            for job in due:
                if not mine(db, job.tenant_id):
                    continue
                was = job.next_run_at
                try:
                    nxt = next_due(job.schedule, now)
                except errors.ControlPlaneError:
                    nxt = None
                r = db.execute(update(StrataDbtJob).where(StrataDbtJob.id == job.id, StrataDbtJob.next_run_at == was)
                               .values(next_run_at=nxt).execution_options(synchronize_session=False))
                if r.rowcount != 1:
                    db.rollback()
                    continue
                cfg = db.get(StrataDbtProject, job.project_id)
                proj = db.get(Project, job.project_id)
                if cfg is None or cfg.source == "none" or proj is None or proj.deleted_at is not None:
                    db.commit()
                    continue
                from ..inactivity import paused_row

                if paused_row(db, proj.id) is not None:
                    db.commit()  # paused for inactivity: no run; the schedule moves on
                    continue
                new_run(db, platform, proj, cfg, commands=list(job.commands), trigger="schedule", job=job,
                        key=f"dbt-schedule:{job.id}:{was.isoformat()}")
                db.commit()
                done += 1
    except Exception:  # noqa: BLE001
        log.exception("dbt scheduled pass failed")
    return done


def purge(db, project_id: str) -> None:
    from ...models import StrataDbtCloud

    for model in (StrataDbtRun, StrataDbtJob, StrataDbtProject, StrataDbtCloud):
        db.execute(delete(model).where(model.project_id == project_id))
