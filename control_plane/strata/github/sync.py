"""What a GitHub webhook asks for, done as a durable operation: `strata.github.sync`.

A run (StrataGithubRun) is one push to the production branch (`push`), one opened, reopened or
updated pull request (`preview`), or one closed pull request (`close`). Its operation has four
steps, each safe to repeat:

  prepare   decide from GitHub's API, not the payload: the branch's current head, or the pull
            request's state, head and whether it comes from a fork. A newer run for the same pull
            request (or push target) supersedes this one; an older one still going is waited for.
            The check run starts (in progress) and the PR comment says it is updating.
  database  push: the main database, woken if it sleeps. preview: the branch `pr-<number>` made
            fresh from main (an existing one is deleted and made again, so each run starts from
            main as it is), within the plan's branch limit and expiry. close: the branch deleted.
  migrate   `<dir>/migrations/*.sql` at the commit, in filename order, each in its own transaction
            as the project's owner role (the SQL editor's path: never a superuser), recorded in
            `strata.schema_migrations`; then `<dir>/seed.sql` on a preview branch.
  report    the check run completed, the one PR comment updated, a project log entry (service
            strata-github) and, when production migrations fail, an alert.

A failed migration fails the operation after it is reported; Retry (Operations page) runs the
migrations again from the first one not applied, then reports again.

What reaches GitHub (check runs, comments) is public when the repository is: no API key,
connection string, password or database value is ever put there. Postgres errors that would echo
a value become their SQLSTATE, every text is redacted like the logs, and the project's own secrets
are struck out of it before it leaves (TM-GITHUB-5).
"""
from __future__ import annotations

import hashlib
import logging
import re
from dataclasses import dataclass

from sqlalchemy import select

from ... import clock, errors
from ...authz import SYSTEM, audit
from ...models import (Project, Resource, StrataGithubConnection, StrataGithubPull, StrataGithubRun, Tenant)
from ...operations import Step, W, Wait, workflow
from . import client as gh

log = logging.getLogger("control_plane.strata.github")

TYPE = "strata.github.sync"
SERVICE = "strata-github"
CHECK_NAME = {"push": "Strata migrations", "preview": "Strata preview branch", "close": "Strata preview branch"}
MARKER = "<!-- strata:preview-branch -->"
FINISHED = ("succeeded", "failed", "skipped", "limited", "superseded")

MAX_FILES = 200
MAX_FILE_BYTES = 256 * 1024
MAX_TOTAL_BYTES = 2 * 1024 ** 2
MAX_SEED_BYTES = 1024 ** 2
FILENAME = re.compile(r"(\d{1,20})_([A-Za-z0-9_-]{1,100})\.sql")

HISTORY_SQL = """
CREATE SCHEMA IF NOT EXISTS strata;
CREATE TABLE IF NOT EXISTS strata.schema_migrations (
  version text PRIMARY KEY,
  name text NOT NULL,
  sha256 text NOT NULL,
  commit_sha text,
  applied_at timestamptz NOT NULL DEFAULT now()
)"""
# One runner at a time per database: two operations can't apply the same file at once.
LOCK_SQL = "SELECT pg_advisory_xact_lock(8211, hashtext('strata.schema_migrations'))"


def purge(db, project_id: str) -> None:
    """A deleted project's GitHub rows. Idempotent; the App stays installed on GitHub."""
    from sqlalchemy import delete

    from ...models import StrataGithubDelivery

    for model in (StrataGithubPull, StrataGithubRun, StrataGithubConnection, StrataGithubDelivery):
        db.execute(delete(model).where(model.project_id == project_id))


def submit_run(db, platform, run: StrataGithubRun, proj: Project, key: str):
    """Queue the run's operation (called by the webhook, which only records and queues)."""
    from ...operations import submit

    op = submit(db, SYSTEM, type=TYPE, tenant_id=run.tenant_id, scope_id=proj.id, request={"run_id": run.id},
                ttl_hours=platform.settings.idempotency_ttl_hours, workspace_id=proj.workspace_id,
                project_id=proj.id, idempotency_key=key[:200], trigger="event")
    run.operation_id = op.id
    return op


# ---- helpers ------------------------------------------------------------------------------------------

def _run(w: W) -> StrataGithubRun:
    run = w.db.get(StrataGithubRun, w.op.request.get("run_id"))
    if run is None:
        raise errors.PermanentStepError("the GitHub run no longer exists", "not_found")
    return run


def _conn(w: W, run: StrataGithubRun) -> StrataGithubConnection | None:
    c = w.db.get(StrataGithubConnection, run.connection_id)
    return c if c is not None and c.project_id == run.project_id else None


def _repo(w: W, conn: StrataGithubConnection) -> gh.Repo:
    return gh.Repo(w.p.settings, conn.installation_id, conn.repository_id, conn.repository)


def _gh(fn, *a, **kw):
    """A GitHub call inside a step: a transient failure waits and retries; anything else fails."""
    try:
        return fn(*a, **kw)
    except gh.GitHubError as exc:
        if exc.retryable:
            raise errors.Unavailable(str(exc), retry_after=10) from None
        raise errors.PermanentStepError(str(exc), "github",
                                        next_step="Check the GitHub App's installation and permissions, "
                                                  "then retry.") from None


def _finish(run: StrataGithubRun, status: str, summary: str) -> None:
    run.status, run.summary = status, summary[:500]


def _same_key(run: StrataGithubRun):
    q = [StrataGithubRun.connection_id == run.connection_id, StrataGithubRun.id != run.id]
    if run.pr_number is not None:
        q.append(StrataGithubRun.pr_number == run.pr_number)
    else:
        q += [StrataGithubRun.kind == "push", StrataGithubRun.ref == run.ref]
    return q


def _superseded(w: W, run: StrataGithubRun) -> bool:
    """A newer run for the same pull request (or the same push target) makes this one moot."""
    newer = w.db.scalars(select(StrataGithubRun).where(*_same_key(run),
                                                      StrataGithubRun.created_at >= run.created_at)).all()
    return any(r.created_at > run.created_at or r.id > run.id for r in newer)


def _branch_name(number: int) -> str:
    return f"pr-{int(number)}"


def _database(w: W, proj: Project) -> Resource | None:
    return w.db.scalars(select(Resource).where(Resource.project_id == proj.id, Resource.service == "mercury",
                                               Resource.kind == "database", Resource.deleted_at.is_(None))
                        .order_by(Resource.created_at)).first()


def _branch(w: W, proj: Project, name: str) -> Resource | None:
    db_ = _database(w, proj)
    if db_ is None:
        return None
    return w.db.scalars(select(Resource).where(Resource.parent_id == db_.id, Resource.kind == "branch",
                                               Resource.name == name, Resource.deleted_at.is_(None))).first()


def _rw_endpoint(w: W, br: Resource) -> Resource | None:
    return next((e for e in w.children(br) if e.kind == "endpoint" and
                 e.spec.get("mode", "read_write") == "read_write"), None)


def _awake(w: W, ep: Resource):
    """None once `ep` can take connections; otherwise it is resumed (as a connection would) and the
    step waits."""
    from ...states import ACTIVE_COMPUTE, transition

    if ep.state in ACTIVE_COMPUTE:
        ep.last_activity_at = clock.now()
        return None
    if ep.state == "suspended":
        from ...operations import submit
        from ...workflows import start_cu

        proj = w.db.get(Project, ep.project_id)
        w.p.admission.check(w.db, tenant=w.db.get(Tenant, ep.tenant_id), project=proj, region=ep.region,
                            need_cu_s=start_cu(ep.spec) * w.p.settings.admission_window_s, what="resume",
                            environment_id=ep.environment_id)
        transition(ep, "resuming")
        submit(w.db, SYSTEM, type="resource.resume", tenant_id=ep.tenant_id, scope_id=ep.project_id,
               request={"resource_id": ep.id, "trigger": "github"}, ttl_hours=w.p.settings.idempotency_ttl_hours,
               workspace_id=ep.workspace_id, project_id=ep.project_id, resource_id=ep.id,
               idempotency_key=f"github-wake:{ep.id}:{ep.state_changed_at.isoformat()}")
        return Wait(2, f"waking the database ({ep.name})")
    if ep.state in ("failed", "deleting", "deleted"):
        raise errors.PermanentStepError(f"the database endpoint {ep.name} is {ep.state}", "engine")
    return Wait(2, f"the database endpoint {ep.name} is {ep.state}")


def _project_db(w: W, proj: Project, ep: Resource, branch: str | None):
    from .. import dataplane

    mercury = w.p.registry.get("mercury")
    if not getattr(mercury, "real", False):
        raise errors.PermanentStepError("this server's Postgres engine is simulated, so migrations can't run",
                                        "unsupported")
    # A fresh cache: a preview branch made again under the same name is a different database.
    return dataplane.reach(w.p, mercury.backend, w.db, proj, ep, branch, {}, _READY)


_READY: set = set()


# ---- files ----------------------------------------------------------------------------------------------

@dataclass
class SqlFile:
    path: str
    version: str
    name: str
    sql: str
    sha256: str


class FilesError(Exception):
    """The repository's migrations can't be run as they are (names, sizes, encoding)."""


def _decode(raw: bytes, path: str) -> str:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise FilesError(f"{path} is not UTF-8 text") from None
    if "\x00" in text:
        raise FilesError(f"{path} contains a NUL byte")
    return text


def fetch_files(repo: gh.Repo, directory: str, sha: str, *, seed: bool) -> tuple[list[SqlFile], SqlFile | None]:
    """The migrations (sorted by filename) and, for a preview, the seed, at commit `sha`."""
    entries = _gh(repo.list_dir, f"{directory}/migrations", sha) or []
    sql = [e for e in entries if e.get("type") == "file" and str(e.get("name", "")).endswith(".sql")]
    if len(sql) > MAX_FILES:
        raise FilesError(f"{directory}/migrations has {len(sql)} files; at most {MAX_FILES} are run")
    bad = [str(e.get("name"))[:120] for e in sql if not FILENAME.fullmatch(str(e.get("name", "")))]
    if bad:
        raise FilesError(f"{bad[0]} isn't named like a migration: use <version>_<name>.sql, for example "
                         "20261126120000_create_orders.sql")
    sql.sort(key=lambda e: e["name"])
    total = sum(int(e.get("size") or 0) for e in sql)
    big = next((e for e in sql if int(e.get("size") or 0) > MAX_FILE_BYTES), None)
    if big is not None:
        raise FilesError(f"{big['name']} is larger than {MAX_FILE_BYTES // 1024} KB")
    if total > MAX_TOTAL_BYTES:
        raise FilesError(f"the migrations add up to more than {MAX_TOTAL_BYTES // 1024 ** 2} MB")
    seen: dict[str, str] = {}
    files = []
    for e in sql:
        m = FILENAME.fullmatch(e["name"])
        version, name = m.group(1), m.group(2)
        if version in seen:
            raise FilesError(f"{e['name']} and {seen[version]} have the same version {version}")
        seen[version] = e["name"]
        raw = _gh(repo.blob, str(e.get("sha") or ""), MAX_FILE_BYTES)
        if len(raw) > MAX_FILE_BYTES:
            raise FilesError(f"{e['name']} is larger than {MAX_FILE_BYTES // 1024} KB")
        path = f"{directory}/migrations/{e['name']}"
        text = _decode(raw, path)
        files.append(SqlFile(path, version, name, text, hashlib.sha256(raw).hexdigest()))
    seed_file = None
    if seed:
        root = _gh(repo.list_dir, directory, sha) or []
        e = next((x for x in root if x.get("type") == "file" and x.get("name") == "seed.sql"), None)
        if e is not None:
            if int(e.get("size") or 0) > MAX_SEED_BYTES:
                raise FilesError(f"seed.sql is larger than {MAX_SEED_BYTES // 1024 ** 2} MB")
            raw = _gh(repo.blob, str(e.get("sha") or ""), MAX_SEED_BYTES)
            if len(raw) > MAX_SEED_BYTES:
                raise FilesError(f"seed.sql is larger than {MAX_SEED_BYTES // 1024 ** 2} MB")
            seed_file = SqlFile(f"{directory}/seed.sql", "seed", "seed", _decode(raw, f"{directory}/seed.sql"),
                                hashlib.sha256(raw).hexdigest())
    return files, seed_file


# ---- applying them -----------------------------------------------------------------------------------------

def safe_error(exc: errors.ControlPlaneError) -> str:
    """A database error as it may appear on GitHub and in the logs: errors that echo a value
    become their SQLSTATE; the rest is redacted and cut (TM-GITHUB-5)."""
    from ...observability import public_error
    from ..obs import log_error

    code = (exc.details or {}).get("pg_code") if hasattr(exc, "details") else None
    text = log_error(public_error(exc))
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", text)[:300]
    return f"{text} (SQLSTATE {code})" if code and code not in text else text


def history(pdb) -> dict[str, str]:
    from ..tools import _run_owner

    def go(conn):
        conn.execute(HISTORY_SQL)
        return {v: s for v, s in conn.execute("SELECT version, sha256 FROM strata.schema_migrations").fetchall()}

    return _run_owner(pdb, go)


def apply_one(pdb, f: SqlFile, commit: str) -> str:
    """One file in one transaction, inside a DO block (no transaction control, TM-AI-4), as the
    project's owner, recorded in strata.schema_migrations. Returns applied | skipped | changed."""
    import psycopg

    from ..tools import _run_owner, do_block
    from ..dataplane import stream_result

    def go(conn):
        from psycopg.pq import TransactionStatus

        conn.execute(HISTORY_SQL)
        conn.execute(LOCK_SQL)
        row = conn.execute("SELECT sha256 FROM strata.schema_migrations WHERE version = %s", (f.version,)).fetchone()
        if row is not None:  # applied meanwhile, by another run
            return "skipped" if row[0] == f.sha256 else "changed"
        xid = conn.execute("SELECT pg_current_xact_id()::text").fetchone()[0]
        try:
            stream_result(conn, do_block(f.sql), single=False, max_rows=0)
        except psycopg.Error as exc:
            if getattr(exc, "sqlstate", None) == "0A000" and "transaction commands" in str(exc):
                raise errors.InvalidRequest("a migration runs in one transaction: COMMIT, ROLLBACK, BEGIN and "
                                            "SAVEPOINT aren't allowed in it", pg_code="0A000") from None
            raise
        if conn.info.transaction_status != TransactionStatus.INTRANS or not conn.execute(
                "SELECT pg_xact_status(%s::xid8) = 'in progress' AND pg_current_xact_id()::text = %s",
                (xid, xid)).fetchone()[0]:
            raise errors.InvalidRequest("the migration ended its own transaction")
        conn.execute("INSERT INTO strata.schema_migrations (version, name, sha256, commit_sha) VALUES (%s, %s, %s, %s)",
                     (f.version, f.name, f.sha256, commit))
        return "applied"

    return _run_owner(pdb, go)


def apply_all(w: W, proj: Project, pdb, files: list[SqlFile], seed: SqlFile | None, commit: str,
              target: str) -> list[dict]:
    """Every file not applied yet, in order, stopping at the first failure. A file applied before
    whose content has changed is a failure, not run again."""
    from ..tools import sql_digest

    done = history(pdb)
    out: list[dict] = []
    todo = list(files) + ([seed] if seed is not None else [])
    for f in todo:
        entry = {"file": f.path, "version": f.version, "sha256": f.sha256}
        prior = done.get(f.version)
        if prior is not None:
            if prior == f.sha256 or f.version == "seed":
                out.append({**entry, "status": "skipped"})
                continue
            out.append({**entry, "status": "changed",
                        "error": f"{f.path} changed after it was applied (its SHA-256 was {prior[:12]}, now "
                                 f"{f.sha256[:12]}). Applied migrations are never run again: add a new migration "
                                 "instead."})
            break
        started = clock.now()
        try:
            status = apply_one(pdb, f, commit)
        except errors.Unavailable:
            raise
        except errors.ControlPlaneError as exc:
            out.append({**entry, "status": "failed", "error": safe_error(exc)})
            break
        if status == "changed":
            out.append({**entry, "status": "changed",
                        "error": f"{f.path} changed after it was applied. Add a new migration instead."})
            break
        out.append({**entry, "status": status, "ms": round((clock.now() - started).total_seconds() * 1000)})
        if status == "applied":
            audit(w.db, SYSTEM, "strata.github.migration", tenant_id=proj.tenant_id, project_id=proj.id,
                  operation_id=w.op.id, result="applied", target=target, file=f.path, commit=commit,
                  **sql_digest(f.sql))
    return out


# ---- steps -------------------------------------------------------------------------------------------

def _prepare(w: W):
    run, proj = _run(w), w.project()
    if run.status in FINISHED:
        return None
    conn = _conn(w, run)
    if conn is None or conn.status != "active" or not conn.repository_id:
        _finish(run, "skipped", "the project is no longer connected to this repository")
        return None
    if _superseded(w, run):
        _finish(run, "superseded", "a newer change replaced this run")
        return None
    older = w.db.scalars(select(StrataGithubRun).where(*_same_key(run), StrataGithubRun.created_at <= run.created_at,
                                                      StrataGithubRun.status.notin_(FINISHED))).all()
    from ...models import Operation
    from ...operations import TERMINAL_OPS

    def going(r: StrataGithubRun) -> bool:  # its operation hasn't ended (failed, cancelled) without it
        op = w.db.get(Operation, r.operation_id) if r.operation_id else None
        return op is not None and op.state not in TERMINAL_OPS

    if any((r.created_at < run.created_at or r.id < run.id) and going(r) for r in older):
        return Wait(3, "an earlier run for the same change is finishing")
    repo = _repo(w, conn)
    if run.kind == "push":
        run.head_sha = _gh(repo.branch_head, conn.production_branch)
    else:
        pr = _gh(repo.pull, run.pr_number)
        head = pr.get("head") or {}
        sha = str(head.get("sha") or "")
        if not gh.SHA.fullmatch(sha):
            raise errors.PermanentStepError("GitHub did not return the pull request's head", "github")
        run.head_sha = sha
        if pr.get("state") == "closed":
            run.kind = "close"  # whatever the delivery said: the pull request is closed now
        elif run.kind == "close":
            run.kind = "preview"  # reopened since
        head_repo = head.get("repo") or {}
        fork = str(head_repo.get("id") or "") != str(conn.repository_id)
        run.details = {**run.details, "fork": fork}
        pull = w.db.scalars(select(StrataGithubPull).where(StrataGithubPull.connection_id == conn.id,
                                                           StrataGithubPull.number == run.pr_number)).first()
        url = str(pr.get("html_url") or "")
        if pull is None:
            pull = StrataGithubPull(tenant_id=run.tenant_id, project_id=run.project_id, connection_id=conn.id,
                                    number=run.pr_number, branch_name=_branch_name(run.pr_number))
            w.db.add(pull)
        pull.title = str(pr.get("title") or "")[:300]
        pull.url = url[:500] if url.startswith("https://") else None
        pull.head_sha, pull.state = sha, "closed" if run.kind == "close" else "open"
        if run.kind == "preview" and fork and not conn.allow_forks:
            _finish(run, "skipped", "pull requests from forks don't get preview branches on this project")
            return None
    run.status = "running"
    if run.kind != "close" and not run.check_run_id:
        body = {"name": CHECK_NAME[run.kind], "head_sha": run.head_sha, "status": "in_progress",
                "external_id": run.id, "started_at": clock.now().strftime("%Y-%m-%dT%H:%M:%SZ"),
                "output": {"title": "Running", "summary": "Strata is applying this commit's migrations."}}
        link = _link(w, proj, run)
        if link:
            body["details_url"] = link
        run.check_run_id = _gh(repo.create_check, body)
    if run.kind == "preview":
        _comment(w, proj, conn, run, repo, updating=True)
    return None


def _database_step(w: W):
    run, proj = _run(w), w.project()
    if run.status != "running" or _abandon(w, run):
        return None
    if run.kind == "push":
        from .. import dataplane

        return _awake(w, dataplane._main_endpoint(w.db, proj))
    name = _branch_name(run.pr_number)
    br = _branch(w, proj, name)
    details = dict(run.details)
    if run.kind == "close":
        if br is not None:
            out = _tear_down(w, br)
            if out is not None:
                return out
        _finish(run, "succeeded", f"the pull request is closed: preview branch {name} deleted")
        return None
    if br is not None and br.id != details.get("branch_id"):
        out = _tear_down(w, br)  # from an earlier run: start again from main as it is now
        if out is not None:
            return out
        br = None
    if br is None:
        if details.get("branch_id"):
            raise errors.PermanentStepError(f"the preview branch {name} was deleted while it was being set up",
                                            "conflict", next_step="Push again, or retry.")
        limited = _over_limit(w, proj)
        if limited:
            _finish(run, "limited", limited)
            return None
        br = _create_branch(w, proj, name)
        run.details = {**details, "branch_id": br.id}
    from ...workflows import bring_up, ensure_child, sync_project_state

    out = bring_up(w, br)
    if out is not None:
        return out
    ep = _rw_endpoint(w, br) or ensure_child(w, parent=br, service="mercury", kind="endpoint",
                                             name=f"{name}-rw"[:63],
                                             spec={"mode": "read_write", "min_cu": 0, "max_cu": 1,
                                                   "suspend_when_idle": True})
    out = bring_up(w, ep)
    if out is not None:
        return out
    sync_project_state(w, proj)
    return _awake(w, ep)


def _abandon(w: W, run: StrataGithubRun) -> bool:
    if _superseded(w, run):
        _finish(run, "superseded", "a newer change replaced this run")
        return True
    return False


def _over_limit(w: W, proj: Project) -> str | None:
    from ...limits import count_live, override
    from ...metering import project_plan

    db_ = _database(w, proj)
    if db_ is None:
        raise errors.PermanentStepError("the project has no database", "not_found")
    plan = project_plan(w.db, proj)
    limit = override(w.db.get(Tenant, proj.tenant_id), "max_branches_per_database", plan.max_branches_per_database)
    used = count_live(w.db, Resource, Resource.parent_id == db_.id, Resource.kind == "branch",
                      Resource.deleted_at.is_(None))
    if limit and used >= limit:
        upgrade = " Upgrade to Pro for more." if plan.name == "free" else ""
        return (f"Branch limit reached: the project has {used} of the {limit} branches its plan allows, so this "
                f"pull request has no preview branch. Delete a branch or close another pull request.{upgrade}")
    return None


def _create_branch(w: W, proj: Project, name: str) -> Resource:
    from ...metering import project_plan
    from ...templates import new_resource

    db_ = _database(w, proj)
    main = _branch(w, proj, "main")
    if main is None:
        raise errors.PermanentStepError("the project has no main branch", "not_found")
    # new_resource applies the plan's branch expiry (Free: 7 days at most), as POST /resources does.
    br = new_resource(w.db, proj, service="mercury", kind="branch", name=name, parent=db_,
                      spec={"from_branch": main.id}, registry=w.p.registry, plan=project_plan(w.db, proj))
    w.db.add(br)
    w.db.flush()
    w.log(f"preview branch {name} created from main for a pull request", res=br)
    return br


def _tear_down(w: W, br: Resource):
    from ...workflows import descendants, sync_project_state, tear_down

    for r in descendants(w, br) + [br]:
        if r.state in ("scaling", "resuming", "suspending", "creating", "updating"):
            return Wait(2, f"{r.kind} {r.name} is {r.state}")
    for child in descendants(w, br):
        tear_down(w, child)
    tear_down(w, br)
    sync_project_state(w, w.project())
    return None


def _migrate(w: W):
    run, proj = _run(w), w.project()
    if run.status != "running" or run.kind == "close" or _abandon(w, run):
        return None
    conn = _conn(w, run)
    from .. import dataplane

    if run.kind == "push":
        ep, branch = dataplane._main_endpoint(w.db, proj), None
    else:
        br = _branch(w, proj, _branch_name(run.pr_number))
        ep = _rw_endpoint(w, br) if br is not None else None
        branch = br.name if br is not None else None
        if ep is None:
            raise errors.PermanentStepError("the preview branch is gone", "conflict", next_step="Retry.")
    out = _awake(w, ep)
    if out is not None:
        return out
    pdb = _project_db(w, proj, ep, branch)
    try:
        files, seed = fetch_files(_repo(w, conn), conn.directory, run.head_sha, seed=run.kind == "preview")
    except FilesError as exc:
        run.details = {**run.details, "results": [], "error": str(exc)[:500]}
        _finish(run, "failed", str(exc))
        return None
    try:
        results = apply_all(w, proj, pdb, files, seed, run.head_sha, "main" if run.kind == "push" else branch)
    except errors.Unavailable:
        raise
    applied = sum(1 for r in results if r["status"] == "applied")
    bad = next((r for r in results if r["status"] in ("failed", "changed")), None)
    run.details = {**run.details, "results": results, "files": len(files), "seed": seed is not None}
    if bad is not None:
        err = bad.get("error") or bad["status"]
        _finish(run, "failed", err if err.startswith(bad["file"]) else f"{bad['file']}: {err}")
    else:
        what = "the main database" if run.kind == "push" else f"preview branch {branch}"
        _finish(run, "succeeded", (f"{applied} migration{'s' if applied != 1 else ''} applied to {what}"
                                   if applied else f"{what} is up to date: nothing new to apply"))
    return None


def _report_step(w: W):
    run = _run(w)
    if not run.details.get("reported"):
        report(w, run)
        run.details = {**run.details, "reported": True}
        # Commit what was reported before the operation is failed (a failure rolls the step back).
        return Wait(0, "reported to GitHub")
    if run.status == "failed":
        raise errors.PermanentStepError(f"GitHub {run.kind} run failed: {run.summary}", "migration",
                                        next_step="Fix the migration in the repository and push again, or "
                                                  "retry this operation to run it again.")
    return {"run_id": run.id, "status": run.status}


def _on_fail(w: W, exc: Exception) -> None:
    """A failure before the report step (GitHub refused, the database is gone): report it anyway,
    best effort."""
    run = w.db.get(StrataGithubRun, w.op.request.get("run_id"))
    if run is None or run.details.get("reported"):
        return
    if run.status not in FINISHED or run.status == "succeeded":
        from ...observability import public_error

        _finish(run, "failed", public_error(exc))
    try:
        report(w, run)
    except Exception:  # noqa: BLE001 - the operation has failed already; this is only the report
        log.warning("reporting a failed GitHub run to GitHub failed", exc_info=True)
    run.details = {**run.details, "reported": True}


def _on_retry(w: W) -> None:
    """Retry runs the migrations again (only those not applied yet), then reports again."""
    run = w.db.get(StrataGithubRun, w.op.request.get("run_id"))
    names = [s["name"] for s in w.op.steps]
    if run is None or "migrate" not in names:
        return
    i = names.index("migrate")
    if w.op.current_step >= i:
        steps = [dict(s) for s in w.op.steps]
        for j in range(i, len(steps)):
            steps[j].update(state="pending", waits=0)
        w.op.steps, w.op.current_step = steps, i
    if run.status == "failed":
        run.status = "running"
    run.finished_at = None
    run.details = {k: v for k, v in run.details.items() if k not in ("reported", "error")}


def _on_cancel(w: W) -> None:
    run = w.db.get(StrataGithubRun, w.op.request.get("run_id"))
    if run is not None and run.status not in FINISHED:
        _finish(run, "superseded", "the operation was cancelled")
        run.finished_at = clock.now()


workflow(TYPE,
         Step("prepare", _prepare),
         Step("database", _database_step, max_waits=600),
         Step("migrate", _migrate, max_waits=120),
         Step("report", _report_step),
         on_fail=_on_fail, on_retry=_on_retry, on_cancel=_on_cancel)


# ---- reporting ----------------------------------------------------------------------------------------

def _link(w: W, proj: Project, run: StrataGithubRun) -> str | None:
    from urllib.parse import quote

    base = (w.p.settings.public_url or "").rstrip("/")
    if not base.startswith("https://") and not base.startswith("http://"):
        return None
    page = "branches#br-" + _branch_name(run.pr_number) if run.pr_number is not None else "settings#github"
    return f"{base}/dashboard/org/{quote(proj.tenant_id)}/project/{quote(proj.id)}/{page}"


def _secrets(w: W, proj: Project) -> list[str]:
    """Every secret of the project that text bound for GitHub must not contain."""
    from ...crypto import read_secret
    from .. import dataplane

    out = []
    try:
        row, secret = dataplane.project_secret(w.db, w.p, proj, create=False)
        if secret:
            out.append(secret)
            out += list(dataplane.api_keys(proj, secret, row.generation).values())
    except Exception:  # noqa: BLE001 - best effort; the text is redacted regardless
        pass
    for ep in w.db.scalars(select(Resource).where(Resource.project_id == proj.id, Resource.kind == "endpoint",
                                                  Resource.deleted_at.is_(None))):
        ref = (ep.outputs.get("secret_refs") or {}).get("password")
        if ref:
            try:
                out.append(read_secret(w.db, w.p.vault, ref, tenant_id=proj.tenant_id))
            except Exception:  # noqa: BLE001
                pass
    return [s for s in out if isinstance(s, str) and len(s) >= 8]


def scrub(text: str, secrets: list[str]) -> str:
    """Text for GitHub: redacted like a log line, and without any of the project's secrets."""
    from ...observability import redact

    text = redact(text)
    for s in secrets:
        text = text.replace(s, "[REDACTED]")
    return text


def _md(text: str) -> str:
    """Untrusted text in Markdown: no markup, mentions or HTML."""
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", str(text))
    text = text.replace("`", "'").replace("@", "@​")
    return re.sub(r"([\\*_\[\]<>|#~])", r"\\\1", text)[:600]


STATUS_LABEL = {"succeeded": "Ready", "failed": "Failed", "limited": "Not created: branch limit reached",
                "skipped": "Skipped", "superseded": "Replaced by a newer run", "running": "Updating",
                "queued": "Queued"}


def _results_md(results: list[dict]) -> list[str]:
    lines = []
    for r in results or []:
        mark = {"applied": "applied", "skipped": "already applied", "failed": "FAILED",
                "changed": "CHANGED after it was applied"}.get(r["status"], r["status"])
        lines.append(f"- `{_md(r['file'])}`: {mark}" + (f" ({r['ms']} ms)" if r.get("ms") is not None else ""))
        if r.get("error"):
            lines.append(f"  - {_md(r['error'])}")
    return lines


def _check_output(w: W, proj: Project, run: StrataGithubRun) -> tuple[str, str, str]:
    results = run.details.get("results") or []
    applied = sum(1 for r in results if r["status"] == "applied")
    if run.status == "succeeded":
        conclusion = "success"
        title = (f"{applied} migration{'s' if applied != 1 else ''} applied" if applied else "Up to date")
        if run.kind == "preview":
            title = f"Preview branch {_branch_name(run.pr_number)} is ready: " + title.lower()
    elif run.status == "limited":
        conclusion, title = "neutral", "Branch limit reached"
    elif run.status == "skipped":
        conclusion, title = "neutral", "Skipped"
    elif run.status == "superseded":
        conclusion, title = "cancelled", "Replaced by a newer run"
    else:
        conclusion, title = "failure", "Migrations failed"
    lines = [_md(run.summary or title), ""]
    lines += _results_md(results)
    if run.details.get("error"):
        lines.append(f"- {_md(run.details['error'])}")
    if run.kind == "push":
        lines += ["", "Target: the project's main database."]
    lines += ["", f"Strata run `{run.id}`."]
    return conclusion, title[:250], "\n".join(lines)[:60_000]


def _comment_body(w: W, proj: Project, run: StrataGithubRun, *, updating: bool) -> str:
    name = _branch_name(run.pr_number)
    status = "Updating" if updating else ("Deleted (the pull request is closed)" if run.kind == "close"
                                          else STATUS_LABEL.get(run.status, run.status))
    lines = [MARKER, "### Strata preview branch", "", "| | |", "|---|---|", f"| Branch | `{name}` |",
             f"| Status | {_md(status)} |", f"| Commit | `{(run.head_sha or '')[:7]}` |"]
    if not updating and run.kind != "close":
        results = run.details.get("results") or []
        applied = sum(1 for r in results if r["status"] == "applied" and r["version"] != "seed")
        lines.append(f"| Migrations | {applied} applied on top of main |")
        if run.details.get("seed"):
            lines.append("| Seed | " + ("applied" if any(r["version"] == "seed" and r["status"] == "applied"
                                                           for r in results) else "not applied") + " |")
    if not updating and run.status in ("failed", "limited") and run.summary:
        lines += ["", _md(run.summary)]
    link = _link(w, proj, run)
    if link and run.kind != "close":
        lines += ["", f"[Open the branch in Strata]({link})"]
    lines += ["", "Connection details and API keys are in the Strata dashboard; they are never posted here."]
    return "\n".join(lines)


def _comment(w: W, proj: Project, conn: StrataGithubConnection, run: StrataGithubRun, repo: gh.Repo, *,
             updating: bool) -> None:
    """The pull request's one Strata comment, created once and edited after."""
    pull = w.db.scalars(select(StrataGithubPull).where(StrataGithubPull.connection_id == conn.id,
                                                       StrataGithubPull.number == run.pr_number)).first()
    if pull is None:
        return
    body = scrub(_comment_body(w, proj, run, updating=updating), _secrets(w, proj))
    if pull.comment_id and _gh(repo.update_comment, pull.comment_id, body):
        return
    if run.kind == "close" and not pull.comment_id:
        return  # nothing was ever posted: nothing to say
    pull.comment_id = _gh(repo.create_comment, run.pr_number, body)


def report(w: W, run: StrataGithubRun) -> None:
    """Tell GitHub (check run, PR comment), the project's logs and, on a production failure, alerts."""
    from ...observability import log as write_log
    from ...observability import raise_alert

    proj = w.db.get(Project, run.project_id)
    conn = _conn(w, run)
    run.finished_at = run.finished_at or clock.now()
    if run.status not in FINISHED:
        _finish(run, "failed", run.summary or "the run stopped before finishing")
    level = "error" if run.status == "failed" else "warn" if run.status == "limited" else "info"
    what = {"push": f"push to {conn.production_branch if conn else 'the production branch'}",
            "preview": f"pull request #{run.pr_number}", "close": f"pull request #{run.pr_number} closed"}[run.kind]
    secrets = _secrets(w, proj) if proj is not None else []
    msg = scrub(f"GitHub {what} ({(run.head_sha or '')[:7]}): {run.status}: {run.summary or ''}", secrets)
    if proj is not None:
        write_log(w.db, tenant_id=proj.tenant_id, project_id=proj.id, region=proj.region, service=SERVICE,
                  level=level, message=msg[:1000], operation_id=w.op.id, source="github", run_id=run.id,
                  kind=run.kind, pr=run.pr_number, commit=(run.head_sha or "")[:40], status=run.status,
                  applied=sum(1 for r in run.details.get("results") or [] if r.get("status") == "applied"))
        if run.status == "failed" and run.kind == "push":
            raise_alert(w.db, tenant_id=proj.tenant_id, project_id=proj.id, kind="deployment_failed",
                        severity="critical", reason=msg[:500],
                        action_required="Fix the migration in the repository and push again, or retry the "
                                        "operation. Migrations already applied stay applied.",
                        dedupe_key=f"github:{run.id}")
    if proj is not None and run.pr_number is not None:
        pull = w.db.scalars(select(StrataGithubPull).where(StrataGithubPull.connection_id == run.connection_id,
                                                           StrataGithubPull.number == run.pr_number)).first()
        if pull is not None:
            pull.status = run.status
            if run.kind == "close":
                pull.state = "closed"
    if conn is None or not conn.repository_id or conn.status != "active" or proj is None:
        return
    repo = _repo(w, conn)
    if run.head_sha and run.kind != "close" and (run.check_run_id or run.status in ("skipped", "limited")):
        conclusion, title, text = _check_output(w, proj, run)
        body = {"status": "completed", "conclusion": conclusion,
                "completed_at": clock.now().strftime("%Y-%m-%dT%H:%M:%SZ"),
                "output": {"title": scrub(title, secrets), "summary": scrub(text, secrets)}}
        if run.check_run_id:
            _gh(repo.update_check, run.check_run_id, body)
        else:
            run.check_run_id = _gh(repo.create_check, {"name": CHECK_NAME[run.kind], "head_sha": run.head_sha,
                                                       "external_id": run.id, **body})
    if run.kind in ("preview", "close") and run.status != "superseded" and \
            not (run.status == "skipped" and run.details.get("fork")):
        _comment(w, proj, conn, run, repo, updating=False)
    if run.kind == "preview" and run.status == "succeeded":
        from ..dbt.jobs import on_preview_ready

        on_preview_ready(w, run)  # a dbt build on the preview branch, when the project asked for one
