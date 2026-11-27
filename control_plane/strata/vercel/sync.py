"""Keeping linked Vercel projects' environment variables up to date, as durable operations.

  strata.vercel.sync     one project's links (all of them, or the ones just added): for each, the
                         variables Strata keeps are written with POST /v10/projects/{id}/env?upsert
                         =true. Steps: `sync` (each link once; a transient Vercel failure waits and
                         tries again, the other links are kept), then `report` (fails the operation
                         if a link failed, so Retry, on the Operations page, runs those again).
  strata.vercel.unlink   one link: every variable Strata created there (by the IDs Vercel returned
                         when it did) is deleted, then the link. Nothing else is touched.

What a link holds is decided when it runs, from the project as it is: the URL (CP_PUBLIC_URL, or
the address the link was made from), the keys of the current generation, the database URL if the
owner opted in. A link records a fingerprint of what it last wrote (the key generation, the URL,
the database password's secret version, the options), so a rotation, a new public URL or a new
password is noticed: rotating the API keys queues a sync at once (dataplane.rotate_api_keys), and
the controller's pass (drift_pass) queues one for any link whose fingerprint no longer matches.

A variable already set in the Vercel project by someone else is never overwritten: the link fails
with that key named, and the owner removes it in Vercel or keeps it (TM-VERCEL-5). Values never
appear in a log line, an audit record, an operation's result or an error (TM-VERCEL-3).
"""
from __future__ import annotations

import hashlib
import json
import logging
import time

from sqlalchemy import select

from ... import clock, errors
from ...authz import SYSTEM, audit
from ...models import (
    IdempotencyKey,
    Project,
    Resource,
    StrataProjectKey,
    StrataVercelInstallation,
    StrataVercelLink,
)
from ...operations import Step, W, Wait, workflow
from . import client as vc

log = logging.getLogger("control_plane.strata.vercel")

SYNC = "strata.vercel.sync"
UNLINK = "strata.vercel.unlink"
SERVICE = "strata-vercel"
NAMES = ("strata", "supabase")
SECRET_TARGETS = ("production", "preview")  # sensitive values never go to development
DRIFT_EVERY_S = 60
_last_drift = {"at": 0.0}

# key, value kind, type, public (NEXT_PUBLIC_: shipped to browsers)
VARS = {
    "strata": [("NEXT_PUBLIC_STRATA_URL", "url", "encrypted"), ("STRATA_URL", "url", "encrypted"),
               ("NEXT_PUBLIC_STRATA_ANON_KEY", "anon", "encrypted"), ("STRATA_ANON_KEY", "anon", "encrypted")],
    "supabase": [("NEXT_PUBLIC_SUPABASE_URL", "url", "encrypted"), ("SUPABASE_URL", "url", "encrypted"),
                 ("NEXT_PUBLIC_SUPABASE_ANON_KEY", "anon", "encrypted"), ("SUPABASE_ANON_KEY", "anon", "encrypted")],
}
SECRET_VARS = {
    "strata": {"service_role": "STRATA_SERVICE_ROLE_KEY", "database_url": "STRATA_DATABASE_URL"},
    "supabase": {"service_role": "SUPABASE_SERVICE_ROLE_KEY", "database_url": "POSTGRES_URL"},
}
COMMENT = "Managed by Strata: changed when the project's keys or URL change. Unlink in Strata to remove."


# ---- what a link holds --------------------------------------------------------------------------------------

def keys_for(options: dict) -> list[str]:
    """Every key a link with these options writes (for the dashboard, before anything is sent)."""
    out = []
    for n in options.get("names") or ["strata"]:
        out += [k for k, _, _ in VARS[n]]
        if options.get("service_role"):
            out.append(SECRET_VARS[n]["service_role"])
        if options.get("database_url"):
            out.append(SECRET_VARS[n]["database_url"])
    if options.get("strata_branch"):
        out.append("STRATA_BRANCH")
    return out


def base_url(settings, link: StrataVercelLink) -> str:
    return (settings.public_url or (link.options or {}).get("base_url") or "").rstrip("/")


def _endpoint(db, proj: Project, branch: str | None) -> Resource | None:
    """The read-write endpoint of `main`, or of the named branch."""
    from ..dataplane import _main_endpoint

    try:
        return _main_endpoint(db, proj, branch)
    except errors.ControlPlaneError:
        return None


def _db_ref(db, proj: Project, link: StrataVercelLink) -> str | None:
    if not (link.options or {}).get("database_url"):
        return None
    ep = _endpoint(db, proj, link.strata_branch)
    return ((ep.outputs or {}).get("secret_refs") or {}).get("password") if ep is not None else None


def fingerprint(db, settings, proj: Project, link: StrataVercelLink) -> str:
    """What the link should hold, without reading a secret: the key generation, the URL, the
    database password's secret version (its reference), the options and targets."""
    key = db.get(StrataProjectKey, proj.id)
    opts = {k: v for k, v in (link.options or {}).items() if k != "base_url"}
    raw = json.dumps({"gen": key.generation if key else 0, "url": base_url(settings, link), "db": _db_ref(db, proj, link),
                      "opts": opts, "targets": sorted(link.targets or []), "branch": link.git_branch,
                      "strata_branch": link.strata_branch}, sort_keys=True)
    return hashlib.sha256(raw.encode()).hexdigest()


def _targets(link: StrataVercelLink) -> list[str]:
    if link.git_branch:
        return ["preview"]  # Vercel: a gitBranch needs target=preview
    return [t for t in vc.TARGETS if t in (link.targets or [])]


def desired(db, platform, proj: Project, link: StrataVercelLink) -> list[dict]:
    """The variables the link should hold now, values included (for the request to Vercel only)."""
    from ..dataplane import api_keys, project_secret

    opts = link.options or {}
    base = base_url(platform.settings, link)
    if not base.startswith(("https://", "http://")):
        raise errors.PermanentStepError("this server has no public URL to give Vercel", "config",
                                        next_step="An operator sets CP_PUBLIC_URL.")
    row, secret = project_secret(db, platform, proj)
    keys = api_keys(proj, secret, row.generation)
    values = {"url": f"{base}/p/{proj.id}", "anon": keys["anon"]}
    targets = _targets(link)
    secret_targets = [t for t in targets if t in SECRET_TARGETS]
    extra = {"gitBranch": link.git_branch} if link.git_branch else {}
    out: list[dict] = []
    for n in opts.get("names") or ["strata"]:
        for key, kind, typ in VARS[n]:
            out.append({"key": key, "value": values[kind], "type": typ, "target": targets, "comment": COMMENT, **extra})
        if opts.get("service_role") and secret_targets:
            out.append({"key": SECRET_VARS[n]["service_role"], "value": keys["service_role"], "type": "sensitive",
                        "target": secret_targets, "comment": COMMENT, **extra})
        if opts.get("database_url") and secret_targets:
            out.append({"key": SECRET_VARS[n]["database_url"], "value": _database_url(db, platform, proj, link),
                        "type": "sensitive", "target": secret_targets, "comment": COMMENT, **extra})
    if link.strata_branch:
        out.append({"key": "STRATA_BRANCH", "value": link.strata_branch, "type": "encrypted", "target": targets,
                    "comment": COMMENT, **extra})
    return out


def _database_url(db, platform, proj: Project, link: StrataVercelLink) -> str:
    """The connection string of main's (or the branch's) read-write endpoint, as the dashboard's
    Connect dialog shows it (resources/{id}/credentials:reveal)."""
    from ...crypto import read_secret

    ep = _endpoint(db, proj, link.strata_branch)
    out = (ep.outputs or {}) if ep is not None else {}
    conn, ref = out.get("connect") or {}, (out.get("secret_refs") or {}).get("password")
    if ep is None or conn.get("driver") != "postgres" or not ref:
        raise errors.PermanentStepError(
            f"the {'branch ' + link.strata_branch if link.strata_branch else 'main database'} has no connection "
            "string to share", "not_found", next_step="Turn off the database URL for this link, or wait for the "
                                                      "database to be ready.")
    pw = read_secret(db, platform.vault, ref, tenant_id=proj.tenant_id)
    return (f"postgresql://{conn['user']}:{pw}@{conn['host']}:{conn['port']}/{conn['database']}"
            + (f"?sslmode={conn['sslmode']}" if conn.get("sslmode") else ""))


def project_secrets(db, platform, proj: Project) -> list[str]:
    """Every secret of the project that text from Vercel (an error) must not carry back."""
    from ..github.sync import _secrets

    class _W:  # github.sync._secrets reads w.db and w.p only
        pass

    w = _W()
    w.db, w.p = db, platform
    return _secrets(w, proj)


def _scrub(text: str, secrets: list[str]) -> str:
    from ..github.sync import scrub

    return scrub(str(text), secrets)[:500]


# ---- submitting -----------------------------------------------------------------------------------------------

def _existing(db, tenant_id: str, scope: str, key: str) -> bool:
    return db.scalars(select(IdempotencyKey.id).where(IdempotencyKey.tenant_scope == tenant_id,
                                                      IdempotencyKey.scope_id == scope,
                                                      IdempotencyKey.key == key)).first() is not None


def submit_sync(db, platform, proj: Project, links: list[StrataVercelLink], *, reason: str, ctx=None,
                key: str | None = None):
    """Queue one strata.vercel.sync for these links of `proj` (None if there is nothing to do, or
    the same sync is already queued: `key`)."""
    from ...operations import submit

    links = [l for l in links if l.status not in ("removing", "removed")]
    if not links:
        return None
    if key and _existing(db, proj.tenant_id, proj.id, key[:200]):
        return None
    op = submit(db, ctx or SYSTEM, type=SYNC, tenant_id=proj.tenant_id, scope_id=proj.id,
                request={"project_id": proj.id, "link_ids": [l.id for l in links], "reason": reason[:60]},
                ttl_hours=platform.settings.idempotency_ttl_hours, workspace_id=proj.workspace_id, project_id=proj.id,
                idempotency_key=(key or None) and key[:200], trigger="event" if ctx is None else "api")
    for l in links:
        l.operation_id = op.id
        if l.status != "synced":
            l.status = "pending"
    return op


def submit_unlink(db, platform, proj_or_none, link: StrataVercelLink, *, ctx=None):
    from ...operations import submit

    op = submit(db, ctx or SYSTEM, type=UNLINK, tenant_id=link.tenant_id, scope_id=link.project_id,
                request={"link_id": link.id}, ttl_hours=platform.settings.idempotency_ttl_hours,
                workspace_id=proj_or_none.workspace_id if proj_or_none is not None else None,
                project_id=link.project_id, trigger="event" if ctx is None else "api")
    link.status, link.operation_id = "removing", op.id
    return op


def keys_rotated(db, platform, proj: Project) -> None:
    """Called as a project's API keys rotate (in the same transaction): every linked Vercel
    project gets the new keys. Never fails the rotation."""
    try:
        links = list(db.scalars(select(StrataVercelLink).where(StrataVercelLink.project_id == proj.id)))
        if links:
            key = db.get(StrataProjectKey, proj.id)
            submit_sync(db, platform, proj, links, reason="keys rotated",
                        key=f"vercel-sync:{proj.id}:gen{key.generation if key else 0}")
    except Exception:
        log.warning("queueing the Vercel sync after a key rotation failed", exc_info=True)


def purge(db, platform, proj: Project) -> None:
    """A deleted project's links: each is unlinked (its variables removed from Vercel) by an
    operation; the rows go when that finishes. Idempotent."""
    for link in db.scalars(select(StrataVercelLink).where(StrataVercelLink.project_id == proj.id)):
        inst = db.get(StrataVercelInstallation, link.installation_id)
        if inst is None or inst.status != "active" or not link.env:
            db.delete(link)
        elif link.status != "removing":
            submit_unlink(db, platform, None, link)


def drift_pass(platform, mine=None, *, force: bool = False) -> int:
    """The controller's pass: queue a sync for links whose fingerprint no longer matches (a new
    public URL, a rotated key or password the immediate hook missed). At most once a minute per
    process; one operation per project and fingerprint, never repeated."""
    now = time.monotonic()
    if not force and now - _last_drift["at"] < DRIFT_EVERY_S:
        return 0
    _last_drift["at"] = now
    made = 0
    with platform.sessions() as db:
        rows = list(db.scalars(select(StrataVercelLink).where(StrataVercelLink.status.in_(("synced", "failed")))))
        by_project: dict[str, list] = {}
        for link in rows:
            if mine is not None and not mine(db, link.tenant_id):
                continue
            by_project.setdefault(link.project_id, []).append(link)
        for pid, links in by_project.items():
            proj = db.get(Project, pid)
            if proj is None or proj.deleted_at is not None:
                continue
            todo = []
            for link in links:
                inst = db.get(StrataVercelInstallation, link.installation_id)
                if inst is None or inst.status != "active":
                    continue
                fp = fingerprint(db, platform.settings, proj, link)
                if fp != link.fingerprint:
                    todo.append((link, fp))
            if not todo:
                continue
            group = hashlib.sha256("|".join(f"{l.id}:{fp}" for l, fp in sorted(todo, key=lambda x: x[0].id))
                                   .encode()).hexdigest()[:32]
            if submit_sync(db, platform, proj, [l for l, _ in todo], reason="drift", key=f"vercel-drift:{group}"):
                made += 1
        db.commit()
    return made


# ---- the operations -------------------------------------------------------------------------------------------

def _token(w: W, inst: StrataVercelInstallation) -> str:
    from ...crypto import read_secret

    if not inst.secret_ref:
        raise errors.PermanentStepError("the Vercel installation has no access token", "config")
    return read_secret(w.db, w.p.vault, inst.secret_ref, tenant_id=inst.tenant_id)


def _overlap(a: list, b: list) -> bool:
    return bool(set(a or []) & set(b or []))


def sync_link(w: W, proj: Project, link: StrataVercelLink, secrets: list[str]) -> str:
    """Write one link's variables. Returns synced | failed | removed | retry (a transient error:
    try again shortly). Records the outcome on the link."""
    inst = w.db.get(StrataVercelInstallation, link.installation_id)
    if inst is None or inst.status != "active" or inst.tenant_id != link.tenant_id:
        link.status, link.last_error = "removed", "the Vercel integration was uninstalled"
        return "removed"
    try:
        items = desired(w.db, w.p, proj, link)
    except errors.ControlPlaneError as exc:
        link.status, link.last_error = "failed", _scrub(exc.message, secrets)
        return "failed"
    try:
        token = _token(w, inst)
        current = vc.list_env(token, inst.team_id, link.vercel_project_id)
        ours = {e.get("id") for e in link.env or []}
        branch = link.git_branch or None
        send, conflicts = [], []
        for it in items:
            clash = [e for e in current if e["key"] == it["key"] and e["id"] not in ours
                     and (e.get("gitBranch") or None) == branch and _overlap(e["target"], it["target"])
                     and not (e.get("configurationId") and e["configurationId"] == inst.configuration_id)]
            (conflicts if clash else send).append(it)
        created, failed = vc.upsert_env(token, inst.team_id, link.vercel_project_id, send) if send else ([], [])
        live = {e["id"] for e in current}
        wanted = {it["key"] for it in send}
        kept = [e for e in link.env or [] if e.get("id") in live and e.get("key") in wanted]
        for c in created:
            if not any(e["id"] == c["id"] for e in kept):
                kept.append({"id": c["id"], "key": c["key"]})
        # A variable Strata made earlier that the options no longer include: removed.
        for e in link.env or []:
            if e.get("id") in live and e.get("key") not in {it["key"] for it in items}:
                vc.delete_env(token, inst.team_id, link.vercel_project_id, e["id"])
        link.env = kept
    except vc.VercelError as exc:
        if exc.status == 404:
            link.status = "removed"
            link.last_error = "the Vercel project no longer exists (or the integration can't see it)"
            return "removed"
        link.last_error = _scrub(str(exc), secrets)
        if exc.retryable:
            return "retry"
        link.status = "failed"
        return "failed"
    problems = [f"{c['key']} is already set in the Vercel project (not by Strata): remove it there, then sync "
                "again" for c in conflicts]
    problems += [f"{f['key'] or 'a variable'}: {f['message'] or f['code']}" for f in failed]
    if problems:
        link.status, link.last_error = "failed", _scrub("; ".join(problems), secrets)
        return "failed"
    link.status, link.last_error, link.synced_at = "synced", None, clock.now()
    link.fingerprint = fingerprint(w.db, w.p.settings, proj, link)
    return "synced"


def _sync_step(w: W):
    proj = w.db.get(Project, w.op.request.get("project_id"))
    if proj is None or proj.deleted_at is not None:
        raise errors.PermanentStepError("the project no longer exists", "not_found")
    secrets = project_secrets(w.db, w.p, proj)
    retry, done = [], {}
    for lid in w.op.request.get("link_ids") or []:
        link = w.db.get(StrataVercelLink, lid)
        if link is None or link.project_id != proj.id or link.operation_id != w.op.id:
            continue  # unlinked, or a newer sync took it over
        if link.status in ("removing", "removed") or (link.status == "synced" and link.synced_at
                                                      and link.synced_at >= w.op.created_at):
            done[lid] = link.status
            continue
        out = sync_link(w, proj, link, secrets)
        done[lid] = out
        if out == "retry":
            retry.append(lid)
    keys = set()
    for lid in done:
        link = w.db.get(StrataVercelLink, lid)
        if link is not None:
            keys.update(keys_for({**(link.options or {}), "strata_branch": link.strata_branch}))
    if retry:
        return Wait(10, f"Vercel is unavailable for {len(retry)} link(s)")
    audit(w.db, SYSTEM, "strata.vercel.sync", tenant_id=proj.tenant_id, project_id=proj.id, operation_id=w.op.id,
          result="ok" if all(v in ("synced", "removed") for v in done.values()) else "partial",
          links=done, keys=sorted(keys), reason=w.op.request.get("reason"))
    return {"links": done}


def _report_step(w: W):
    from ...observability import log as write_log

    proj = w.db.get(Project, w.op.request.get("project_id"))
    failed = []
    for lid in w.op.request.get("link_ids") or []:
        link = w.db.get(StrataVercelLink, lid)
        if link is not None and link.operation_id == w.op.id and link.status == "failed":
            failed.append(link)
    if proj is not None:
        write_log(w.db, tenant_id=proj.tenant_id, project_id=proj.id, region=proj.region, service=SERVICE,
                  level="error" if failed else "info", operation_id=w.op.id, source="vercel",
                  message=(f"Vercel: {len(failed)} linked project(s) failed to sync" if failed
                           else "Vercel: linked projects are up to date"))
    if failed:
        names = ", ".join((l.vercel_project_name or l.vercel_project_id) for l in failed[:5])
        raise errors.PermanentStepError(f"syncing environment variables to Vercel failed for {names}: "
                                        f"{failed[0].last_error or 'see the link'}"[:500], "vercel",
                                        next_step="Fix what the link says, then retry this operation.")
    return {"ok": True}


def _on_retry(w: W) -> None:
    """Retry syncs the failed links again: back to the first step."""
    steps = [dict(s) for s in w.op.steps]
    for s in steps:
        s.update(state="pending", waits=0)
    w.op.steps, w.op.current_step = steps, 0
    for lid in w.op.request.get("link_ids") or []:
        link = w.db.get(StrataVercelLink, lid)
        if link is not None and link.operation_id == w.op.id and link.status == "failed":
            link.status = "pending"


workflow(SYNC, Step("sync", _sync_step, max_waits=60), Step("report", _report_step), on_retry=_on_retry)


def _unlink_step(w: W):
    link = w.db.get(StrataVercelLink, w.op.request.get("link_id"))
    if link is None:
        return {"removed": 0}
    inst = w.db.get(StrataVercelInstallation, link.installation_id)
    removed = 0
    if inst is not None and inst.status == "active" and link.env:
        try:
            token = _token(w, inst)
            for e in list(link.env):
                if vc.delete_env(token, inst.team_id, link.vercel_project_id, e["id"]):
                    removed += 1
        except vc.VercelError as exc:
            if exc.retryable:
                raise errors.Unavailable(str(exc), retry_after=10) from None
            if exc.status not in (401, 403, 404):
                raise errors.PermanentStepError(str(exc), "vercel", next_step="Retry the operation.") from None
            # 401/403: the integration lost access (uninstalled): Vercel removed its variables.
    audit(w.db, SYSTEM, "strata.vercel.unlink", tenant_id=link.tenant_id, project_id=link.project_id,
          operation_id=w.op.id, result="ok", vercel_project=link.vercel_project_id, removed=removed,
          keys=sorted({e.get("key") for e in link.env or []}))
    w.db.delete(link)
    return {"removed": removed}


def _unlink_failed(w: W, exc: Exception) -> None:
    from ...observability import public_error

    link = w.db.get(StrataVercelLink, w.op.request.get("link_id"))
    if link is not None:
        link.status, link.last_error = "failed", public_error(exc)[:500]


def _unlink_retry(w: W) -> None:
    link = w.db.get(StrataVercelLink, w.op.request.get("link_id"))
    if link is not None:
        link.status, link.operation_id = "removing", w.op.id


workflow(UNLINK, Step("remove", _unlink_step, max_waits=60), on_fail=_unlink_failed, on_retry=_unlink_retry)
