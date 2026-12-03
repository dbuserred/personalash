"""Inactive Free projects are paused.

A Strata project in a Free organization that nobody uses for a while is paused, so idle projects
don't hold databases forever. Pro (pay-as-you-go) organizations are never paused.

    active ──(no activity for WARN days)──> warned ──(still none at pause_at)──> pausing ──> paused
       ^                                       │                                             │
       └───────────(any activity)──────────────┘          restore (within RESTORE days) <────┤
       └────────────────────────────── restoring <───────────────────────────────────────────┘
                                                            (RESTORE days pass) ──> expired

Activity is something a person or their app did with the project (record):
  * requests to its data plane from a caller with a valid key or token: REST, RPC, auth, storage,
    the OAuth server, the MCP server, and the dashboard's SQL editor and table editor (`/pg/v1`),
    the assistant and analytics (strata/obs.py's sources, any role but `unauthenticated`);
  * direct Postgres connections: through the connection layer (`POST /v1/dataplane/connect`, the
    data-plane gateway's sessions) and the public pooler (sessions sampled from pg_stat_activity);
  * management calls on the project (`/v1/projects/{id}...`, `/strata/v1/projects/{id}...`) by a
    person, a service identity or an agent that change or run something (not GET/HEAD/OPTIONS) and
    succeed, such as notebooks, dashboards (a refresh), Database pages, branches and backups;
  * terminal commands.
Not activity: what the platform does by itself (scheduled dashboard refreshes, pipeline and dbt
schedules, backups, health checks, the restore drill, canaries, controller passes), looking at the
dashboard (GET requests, this module's own banner and view), and requests refused before a valid
credential was accepted (an anonymous flood can't keep a project alive).

Writes are cheap: each process writes a project's clock at most every `activity_write_every_s`
(5 minutes) and only forward (`last_activity_at < now`), with one conditional UPDATE, so pods
never move it back and a request never waits for it (the API writes after the response).

The scan (each controller pass, at most every `inactivity_scan_every_s`) moves rows along with
conditional UPDATEs that claim each step: of two controllers, one wins each claim, so every email
goes once and every operation is submitted once (its idempotency key names the pause's cycle).
Pausing and restoring are durable operations (`project.pause`, `project.restore`), visible and
retryable in Operations; dropping an expired project's databases is `project.drop_paused_data`.

Paused means: a backup of every branch is taken first and kept (no expiry) for download; compute
is suspended and stays so: the data plane, direct connections, the gateway and every wake path
refuse with "project paused: restore it from the dashboard" (409 `project_paused`) instead of
waking it; scheduled dashboards, pipelines and dbt jobs skip it. Restore (editors: owners,
administrators and developers, as for resuming a project) brings the compute back and resets the
clock. After RESTORE days on Free, restore is refused, the databases are dropped to free storage,
and only the pre-pause backups remain to download (editors, audited, as every backup download).
Upgrading to Pro stops new warnings and pauses, and a paused project of a Pro organization stays
restorable with no deadline (while its databases still exist).
"""
from __future__ import annotations

import logging
import threading
from datetime import datetime, timedelta
from email.message import EmailMessage

from fastapi import APIRouter, Request
from pydantic import BaseModel
from sqlalchemy import case, null, or_, select, update
from sqlalchemy.exc import IntegrityError

from .. import clock, errors
from ..api.deps import CTX, DB, IdemKey
from ..authz import EDITOR, SYSTEM, VIEWER, audit
from ..models import (Backup, Principal, Project, Resource, StrataAccount, StrataMembership, StrataProjectActivity,
                      Tenant)
from ..operations import Step, W, Wait, find_replay, submit, workflow

log = logging.getLogger("control_plane.strata.inactivity")
router = APIRouter(prefix="/strata/v1", tags=["strata"])

A = StrataProjectActivity
ACTIVE, WARNED, PAUSING, PAUSED, RESTORING, EXPIRED = "active", "warned", "pausing", "paused", "restoring", "expired"
REFUSED = (PAUSING, PAUSED, EXPIRED)   # nothing wakes the project in these states
PAUSED_MESSAGE = "project paused: restore it from the dashboard"
EXPIRED_MESSAGE = "project paused and can no longer be restored: download its data from the dashboard"
PAUSED_REASON = "paused for inactivity: restore it from the dashboard"
EXPIRED_REASON = "paused for inactivity; the restore window ended and its databases were dropped: download the backup"
NOTICES_KEPT = 10
SCAN_BATCH = 500        # rows a scan acts on per step and pass
SEED_BATCH = 2000       # projects a scan gives a clock per pass
TRACKED_MAX = 100_000   # projects a process remembers writing lately


# ---- settings ---------------------------------------------------------------------------------------

def warn_after(s) -> timedelta:
    return timedelta(days=s.strata_inactive_warn_days)


def pause_after(s) -> timedelta:
    return timedelta(days=max(s.strata_inactive_pause_days, s.strata_inactive_warn_days))


def restore_for(s) -> timedelta:
    return timedelta(days=s.strata_paused_restore_days)


def remind_before(s) -> timedelta:
    return timedelta(days=s.strata_paused_reminder_days)


def _days(n: float) -> str:
    n = float(n)
    whole = int(n) if n == int(n) else n
    return f"{whole} day" + ("" if whole == 1 else "s")


def _date(dt: datetime | None) -> str:
    return clock.as_utc(dt).strftime("%d %B %Y, %H:%M UTC") if dt else "-"


def _ts(dt: datetime | None) -> str | None:
    return clock.as_utc(dt).isoformat() if dt else None


# ---- who it applies to ------------------------------------------------------------------------------

def strata_org(db, tenant_id: str) -> bool:
    """The tenant is a Strata organization (it has a Strata member). Cached for the session."""
    cache = db.info.setdefault("strata_orgs", {})
    if tenant_id not in cache:
        cache[tenant_id] = db.scalar(select(StrataMembership.id).where(StrataMembership.tenant_id == tenant_id)
                                     .limit(1)) is not None
    return cache[tenant_id]


def free_org(t: Tenant | None) -> bool:
    from ..metering import tenant_plan

    return t is not None and tenant_plan(t).name == "free"


def eligible(db, proj: Project) -> bool:
    """Auto-pause applies: a live project of a Strata organization on the Free plan."""
    t = db.get(Tenant, proj.tenant_id)
    return proj.deleted_at is None and free_org(t) and strata_org(db, proj.tenant_id)


def _seed_time(db, proj: Project) -> datetime:
    """A clock for a project that has none yet: when it was made, or the last connection its main
    endpoint saw (scale to zero records it), whichever is later."""
    from ..mainbranch import main_endpoint

    at = clock.as_utc(proj.created_at)
    ep = main_endpoint(db, proj.id)
    if ep is not None and ep.last_activity_at is not None:
        at = max(at, clock.as_utc(ep.last_activity_at))
    return at


def _new_row(proj: Project, at: datetime, source: str | None = None) -> A:
    return A(project_id=proj.id, tenant_id=proj.tenant_id, last_activity_at=at, last_source=source, state=ACTIVE,
             backup_ids=[], notices=[], cycle=0)


# ---- recording activity ---------------------------------------------------------------------------------

class Tracker:
    """Per process: when this process last wrote each project's clock. A write is due at most every
    `every_s` per project (the test clock, so tests can step through it)."""

    def __init__(self, every_s: float):
        self.every_s = every_s
        self._last: dict[str, datetime] = {}
        self._lock = threading.Lock()

    def due(self, project_id: str) -> bool:
        now = clock.now()
        with self._lock:
            t = self._last.get(project_id)
            if t is not None and (now - t).total_seconds() < self.every_s:
                return False
            if len(self._last) >= TRACKED_MAX:
                cutoff = now - timedelta(seconds=self.every_s)
                self._last = {k: v for k, v in self._last.items() if v >= cutoff}
            self._last[project_id] = now
            return True


def tracker(platform) -> Tracker:
    t = getattr(platform, "strata_activity", None)
    if t is None:
        t = Tracker(platform.settings.strata_activity_write_every_s)
        platform.strata_activity = t
    return t


def record(db, project_id: str, source: str, at: datetime | None = None) -> bool:
    """Move the project's clock forward to `at` (never back), clearing a warning. One UPDATE; the
    row is made the first time. Doesn't commit. True when the clock moved."""
    at = at or clock.now()
    moved = db.execute(update(A).where(A.project_id == project_id, A.last_activity_at < at).values(
        last_activity_at=at, last_source=source[:32],
        state=case((A.state == WARNED, ACTIVE), else_=A.state),
        warned_at=case((A.state == WARNED, null()), else_=A.warned_at),
        pause_at=case((A.state == WARNED, null()), else_=A.pause_at),
    ).execution_options(synchronize_session=False)).rowcount
    if moved:
        return True
    if db.scalar(select(A.project_id).where(A.project_id == project_id)) is not None:
        return False  # already at or past `at`
    proj = db.get(Project, project_id)
    if proj is None or proj.deleted_at is not None or not strata_org(db, proj.tenant_id):
        return False
    try:
        with db.begin_nested():
            db.add(_new_row(proj, at, source))
    except IntegrityError:
        return record(db, project_id, source, at)  # another process made it meanwhile
    return True


def touch(platform, project_id: str, source: str, at: datetime | None = None) -> None:
    """Record activity from anywhere (its own transaction), throttled per process. Never raises."""
    if platform.standby or not tracker(platform).due(project_id):
        return
    try:
        with platform.sessions() as db:
            record(db, project_id, source, at)
            db.commit()
    except Exception:  # noqa: BLE001 - the clock must never break what the person was doing
        log.warning("recording activity of %s failed", project_id, exc_info=True)


def touch_in(db, platform, project_id: str, source: str, at: datetime | None = None) -> None:
    """Record activity in the caller's transaction, throttled per process."""
    if tracker(platform).due(project_id):
        record(db, project_id, source, at)


# ---- refusing a paused project ----------------------------------------------------------------------------

def paused_row(db, project_id: str | None) -> A | None:
    """The project's row while it is paused for inactivity (or being paused, or past its window)."""
    if not project_id:
        return None
    row = db.get(A, project_id)
    return row if row is not None and row.state in REFUSED else None


def paused_error(row: A, proj: Project | None = None) -> errors.ProjectPaused:
    pid = row.project_id
    if row.state == EXPIRED:
        return errors.ProjectPaused(EXPIRED_MESSAGE, scope=pid, auto_paused=True, restorable=False,
                                    paused_at=_ts(row.paused_at), restore_until=_ts(row.restore_until),
                                    next_step="Download the backup taken before the pause: the project's page in "
                                              "the Strata dashboard, or GET /v1/projects/{id}/backups/{backup}/download.")
    return errors.ProjectPaused(PAUSED_MESSAGE, scope=pid, auto_paused=True, restorable=True,
                                paused_at=_ts(row.paused_at), restore_until=_ts(row.restore_until),
                                next_step="An owner, administrator or developer can restore it from the Strata "
                                          f"dashboard, or POST /strata/v1/projects/{pid}:restore"
                                          + (f", until {_date(row.restore_until)}." if row.restore_until else "."))


def refuse_if_paused(db, proj: Project | None) -> None:
    """Raise ProjectPaused for a project paused for inactivity: whatever would wake it, start
    compute in it or move it is refused (a restore is the way back)."""
    row = paused_row(db, getattr(proj, "id", None))
    if row is not None:
        raise paused_error(row, proj)


def refuse_data_plane(db, ref: str) -> None:
    """The data plane's check on every request, cheap for a running project: only a project that
    isn't ready (asleep, waking) has its row looked up."""
    proj = db.get(Project, ref) if ref else None
    if proj is not None and proj.state != "ready":
        refuse_if_paused(db, proj)


def paused_note(db, proj: Project) -> str | None:
    """For scheduled work that skips a sleeping project: what to say when it is paused for inactivity."""
    row = paused_row(db, proj.id)
    if row is None:
        return None
    return ("Paused: the project was paused for inactivity. Restore it from the dashboard; runs resume then."
            if row.state != EXPIRED else "Stopped: the project was paused for inactivity and can't be restored.")


# ---- the view --------------------------------------------------------------------------------------------

def _backups(db, row: A | None) -> list[dict]:
    if row is None or not row.backup_ids:
        return []
    out = []
    for b in db.scalars(select(Backup).where(Backup.id.in_(list(row.backup_ids)))):
        if b.deleted_at is not None or b.state != "ready":
            continue
        br = db.get(Resource, b.resource_id)
        out.append({"id": b.id, "branch": br.name if br is not None else None, "size_bytes": b.size_bytes,
                    "created_at": _ts(b.created_at),
                    "download": f"/v1/projects/{b.project_id}/backups/{b.id}/download"})
    out.sort(key=lambda x: (x["branch"] != "main", x["branch"] or ""))
    return out


def _shown_mail(settings) -> bool:
    from ..mail import also_show_links

    return bool(settings.strata_show_links and (not settings.smtp_host or also_show_links(settings)))


def view(db, proj: Project, settings, *, row: A | None = None, notices: bool = False) -> dict:
    """`auto_pause` on the project view: where the project's clock and pause stand."""
    if row is None and not strata_org(db, proj.tenant_id):
        return {"eligible": False, "state": ACTIVE,
                "reason": "Only Strata projects on the Free plan are paused for inactivity."}
    row = row if row is not None else db.get(A, proj.id)
    is_free = free_org(db.get(Tenant, proj.tenant_id))
    applies = proj.deleted_at is None and is_free
    if row is None and not applies:
        return {"eligible": False, "state": ACTIVE, "reason": "Pro projects are never paused for inactivity."}
    last = clock.as_utc(row.last_activity_at) if row is not None else _seed_time(db, proj)
    state = row.state if row is not None else ACTIVE
    now = clock.now()
    v = {"eligible": applies, "state": state, "last_activity_at": _ts(last),
         "last_activity_source": row.last_source if row is not None else None,
         "warn_at": None, "warned_at": None, "pause_at": None, "paused_at": None, "restore_until": None,
         "restorable": False, "backups": [], "paused_by": "inactivity" if state in (PAUSED, RESTORING, EXPIRED) else None,
         "warn_after_days": settings.strata_inactive_warn_days, "pause_after_days": settings.strata_inactive_pause_days,
         "restore_days": settings.strata_paused_restore_days}
    if state in (ACTIVE, WARNED) and not applies:
        v["reason"] = "Pro projects are never paused for inactivity."
    elif state == ACTIVE:
        warn_at = last + warn_after(settings)
        v["warn_at"] = _ts(warn_at)
        v["pause_at"] = _ts(max(last + pause_after(settings),
                                max(warn_at, now) + pause_after(settings) - warn_after(settings)))
    elif state in (WARNED, PAUSING):
        v["warn_at"] = v["warned_at"] = _ts(row.warned_at)
        v["pause_at"] = _ts(row.pause_at)
    if state in (PAUSED, RESTORING, EXPIRED):
        v["warned_at"], v["paused_at"] = _ts(row.warned_at), _ts(row.paused_at)
        v["restore_until"] = _ts(row.restore_until) if is_free else None  # Pro: no deadline
        v["restorable"] = state == PAUSED and (not is_free or row.restore_until is None
                                               or clock.as_utc(row.restore_until) > now)
        v["backups"] = _backups(db, row)
        if state == EXPIRED:
            v["expired_at"] = _ts(row.expired_at)
    if row is not None:
        v["operation_id"] = row.operation_id
        if row.last_error:
            v["last_error"] = row.last_error
        if notices:
            shown = _shown_mail(settings)
            v["notices"] = [{k: n.get(k) for k in ("kind", "at", "recipients", "subject")}
                            | ({"text": n.get("text")} if shown else {}) for n in (row.notices or [])]
    return v


def message(v: dict) -> str | None:
    """One line for a banner (the dashboard builds its own; for API clients and emails)."""
    st = v.get("state")
    if st == WARNED:
        return f"This project will be paused on {v['pause_at']} if it stays inactive."
    if st in (PAUSING, PAUSED, RESTORING):
        return PAUSED_MESSAGE
    if st == EXPIRED:
        return EXPIRED_MESSAGE
    return None


# ---- email -------------------------------------------------------------------------------------------------

def recipients(db, tenant_id: str) -> list[str]:
    """The organization's owners and administrators with a confirmed address and an active membership."""
    rows = db.scalars(select(StrataAccount.email)
                      .join(StrataMembership, StrataMembership.account_id == StrataAccount.id)
                      .join(Principal, Principal.id == StrataMembership.principal_id)
                      .where(StrataMembership.tenant_id == tenant_id, StrataMembership.role.in_(("owner", "admin")),
                             Principal.status == "active", StrataAccount.verified_at.is_not(None)))
    return sorted(set(rows))


def _link(settings, proj: Project) -> str | None:
    base = (settings.public_url or "").rstrip("/")
    return f"{base}/dashboard/org/{proj.tenant_id}/project/{proj.id}" if base else None


def _what_pausing_means(s) -> str:
    return ("What pausing means:\n"
            "- Its database stops. Its API (REST, auth, storage), its MCP server and direct Postgres connections are "
            "refused until it is restored: unlike a sleeping database, it doesn't wake up on the next request.\n"
            "- Scheduled dashboard refreshes, pipelines and transformations stop.\n"
            "- A backup of its database is taken just before the pause. Data, API keys and settings are kept.\n"
            f"- An owner, administrator or developer of the organization can restore it from the Strata dashboard "
            f"within {_days(s.strata_paused_restore_days)} of the pause. After that it can no longer be restored, "
            "but the backup can still be downloaded.\n")


def _compose(kind: str, s, proj: Project, org: Tenant, row: A) -> tuple[str, str]:
    from ..mail import header_text

    name = header_text(proj.name, 80)
    head = f"Your Strata project \"{proj.name}\" ({proj.id}) in the organization \"{org.name}\""
    link = _link(s, proj)
    open_ = f"\nOpen the project: {link}\n" if link else "\nOpen the project in the Strata dashboard.\n"
    if kind == "warning":
        subject = f"Your Strata project \"{name}\" will be paused on {clock.as_utc(row.pause_at):%d %B %Y}"
        text = (f"Hello,\n\n{head} has had no activity since {_date(row.last_activity_at)}.\n\n"
                f"Free projects with no activity for {_days(s.strata_inactive_pause_days)} are paused. If it stays "
                f"inactive, it will be paused on {_date(row.pause_at)}.\n\n{_what_pausing_means(s)}\n"
                "To keep it active, use it: call its API, connect to its database, or run a query in the SQL "
                "editor or the terminal. Any of these keeps it running, and this warning goes away.\n\n"
                "Pro projects are never paused.\n" + open_)
    elif kind == "paused":
        subject = f"Your Strata project \"{name}\" was paused"
        text = (f"Hello,\n\n{head} was paused on {_date(row.paused_at)} because it had no activity for "
                f"{_days(s.strata_inactive_pause_days)}.\n\n"
                "Its database is stopped, and its API and direct connections are refused until it is restored. "
                "A backup of its database was taken just before the pause.\n\n"
                f"Restore it by {_date(row.restore_until)}: open it in the Strata dashboard and click Restore "
                "project (owners, administrators and developers can). After that date it can no longer be "
                "restored, its database is deleted, and only the backup can be downloaded.\n\n"
                "Pro projects are never paused.\n" + open_)
    elif kind == "reminder":
        subject = f"Restore your paused Strata project \"{name}\" by {clock.as_utc(row.restore_until):%d %B %Y}"
        text = (f"Hello,\n\n{head} has been paused since {_date(row.paused_at)} for inactivity.\n\n"
                f"It can be restored until {_date(row.restore_until)}. After that it can no longer be restored, its "
                "database is deleted, and only the backup taken before the pause can be downloaded.\n\n"
                "To restore it, open it in the Strata dashboard and click Restore project.\n" + open_)
    else:  # expired
        subject = f"Your paused Strata project \"{name}\" can no longer be restored"
        text = (f"Hello,\n\n{head} was paused on {_date(row.paused_at)} and wasn't restored by "
                f"{_date(row.restore_until)}, so it can no longer be restored and its database has been deleted.\n\n"
                "The backup taken before the pause is kept: download it from the project's page in the Strata "
                "dashboard (a pg_dump file you can restore into any Postgres).\n" + open_)
    return subject, text


def _note(row: A, kind: str, to: list[str], subject: str, text: str) -> None:
    row.notices = ([*(row.notices or []), {"kind": kind, "at": clock.now().isoformat(), "recipients": len(to),
                                           "subject": subject, "text": text}])[-NOTICES_KEPT:]


def deliver(platform, to: list[str], subject: str, text: str) -> int:
    """Through the configured relay (Mailpit on staging captures it), one message per address. Without
    a relay nothing is sent (show-links mode shows the text on the project's page). Returns how many
    were handed to the relay."""
    s = platform.settings
    if not s.smtp_host:
        if not s.strata_show_links:
            log.warning("inactivity notice not sent: email delivery isn't configured on this server (CP_SMTP_HOST)")
        return 0
    from ..mail import MailError, send

    sent = 0
    for addr in to:
        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = s.smtp_from, addr, subject
        msg.set_content(text)
        try:
            send(s, msg)
            sent += 1
        except MailError:
            log.exception("inactivity notice email failed")
    return sent


# ---- workflows ---------------------------------------------------------------------------------------------

def _row(w: W) -> A:
    row = w.db.get(A, w.op.project_id)
    if row is None:
        raise errors.PermanentStepError("the project has no activity record", "not_found")
    return row


def _computes(w: W) -> list[Resource]:
    return [r for r in w.db.scalars(select(Resource).where(Resource.project_id == w.op.project_id,
                                                           Resource.deleted_at.is_(None)))
            if w.p.is_compute(r)]


def _skipped(w: W) -> bool:
    return bool((w.op.result or {}).get("skipped"))


def _pause_check(w: W):
    row, proj = _row(w), w.project()
    if row.state == PAUSED:
        return None
    if row.state != PAUSING:
        return {"skipped": f"the project is {row.state}"}
    seen = w.op.request.get("seen")
    if proj is None or proj.deleted_at is not None or proj.state in ("deleting", "deleted"):
        row.state = ACTIVE
        return {"skipped": "the project is being deleted"}
    why = None
    if not eligible(w.db, proj):
        why = "its organization is no longer on the Free plan"
    elif seen and clock.as_utc(row.last_activity_at) > datetime.fromisoformat(seen):
        why = "it was used again"
    if why:
        row.state, row.warned_at, row.pause_at = ACTIVE, None, None
        w.log(f"project not paused: {why}")
        return {"skipped": why}
    return None


def _pause_backup(w: W):
    from ..workflows import take_backup

    if _skipped(w):
        return None
    row = _row(w)
    proj = w.project()
    ids = []
    for br in w.db.scalars(select(Resource).where(Resource.project_id == proj.id, Resource.kind == "branch",
                                                  Resource.deleted_at.is_(None), Resource.state == "ready")
                           .order_by(Resource.created_at)):
        b = w.db.scalars(select(Backup).where(Backup.operation_id == w.op.id, Backup.resource_id == br.id)).first()
        if b is None:
            b = Backup(tenant_id=proj.tenant_id, workspace_id=proj.workspace_id, project_id=proj.id,
                       resource_id=br.id, service=br.service, kind="pause", region=proj.region,
                       expires_at=None, operation_id=w.op.id)
            w.db.add(b)
            w.db.flush()
        take_backup(w, b)
        if b.state == "ready":
            ids.append(b.id)
    row.backup_ids = ids
    w.log(f"backup before the pause: {len(ids)} branch(es) backed up, kept for download")
    return {"backup_ids": ids}


def _pause_suspend(w: W):
    from ..workflows import suspend_one, sync_project_state

    if _skipped(w):
        return None
    busy = [r for r in _computes(w) if r.state in ("creating", "resuming", "scaling", "updating")]
    if busy:
        return Wait(2, f"waiting for {busy[0].kind} {busy[0].name} ({busy[0].state}) before pausing")
    for r in _computes(w):
        if r.state in ("ready", "degraded", "suspending"):
            suspend_one(w, r, PAUSED_REASON)
        elif r.state == "suspended" and r.state_reason != PAUSED_REASON:
            r.state_reason = PAUSED_REASON  # the gateway's sync reads the changed row (paused, not asleep)
    proj = w.project()
    sync_project_state(w, proj)
    if proj.state == "suspended":
        proj.state_reason = PAUSED_REASON
    return None


def _pause_finish(w: W):
    if _skipped(w):
        return None
    row, proj = _row(w), w.project()
    if row.state != PAUSED:
        now = clock.now()
        row.state, row.paused_at = PAUSED, now
        row.restore_until = now + restore_for(w.p.settings)
        row.paused_notice_at = row.reminded_at = row.expired_at = None
        row.operation_id, row.last_error = w.op.id, None
        audit(w.db, SYSTEM, "project.paused", tenant_id=proj.tenant_id, workspace_id=proj.workspace_id,
              project_id=proj.id, operation_id=w.op.id, result="ok", reason="inactivity",
              last_activity_at=_ts(row.last_activity_at), restore_until=_ts(row.restore_until))
        w.log(f"project paused for inactivity (no activity since {_date(row.last_activity_at)}); it can be "
              f"restored until {_date(row.restore_until)}", level="warning")
    _cache_sync(w, proj)
    return {"paused_at": _ts(row.paused_at), "restore_until": _ts(row.restore_until), "backup_ids": row.backup_ids}


def _cache_sync(w: W, proj: Project) -> None:
    """Strata Cache (strata/cache): a paused project's cache user is turned off (its connections
    closed) and a restored one's back on. Keys are kept. The controller's cache pass converges it
    if the cache didn't answer now."""
    from .cache.service import sync_project

    sync_project(w.db, w.p, proj)


def _pause_failed(w: W, exc: Exception) -> None:
    row = w.db.get(A, w.op.project_id)
    if row is not None and row.state == PAUSING:
        # Tried again tomorrow, with a new operation; activity before then cancels it.
        row.state, row.pause_at = WARNED, clock.now() + timedelta(days=1)
        row.last_error = f"pausing failed: {exc}"[:500]


workflow("project.pause",
         Step("check", _pause_check),
         Step("backup", _pause_backup),
         Step("suspend", _pause_suspend),
         Step("finish", _pause_finish),
         on_fail=_pause_failed)


def _restore_resume(w: W):
    from ..workflows import resume_one, sync_project_state

    row = _row(w)
    if row.state == ACTIVE and row.restored_at is not None and row.operation_id == w.op.id:
        return None  # an earlier attempt finished
    if row.state != RESTORING:
        raise errors.PermanentStepError(f"the project is {row.state}, not being restored", "conflict")
    for r in _computes(w):
        if r.state in ("suspended", "resuming"):
            out = resume_one(w, r)
            if out is not None:
                return out
    sync_project_state(w, w.project())
    return None


def _restore_finish(w: W):
    from ..metering import project_plan

    row, proj = _row(w), w.project()
    if row.state == RESTORING:
        now = clock.now()
        plan = project_plan(w.db, proj)
        # The pre-pause backups now follow the plan's retention, like any other.
        for b in w.db.scalars(select(Backup).where(Backup.id.in_(list(row.backup_ids or [])))):
            if b.expires_at is None and not b.legal_hold:
                b.expires_at = now + timedelta(seconds=plan.backup_retention_s)
        row.state, row.restored_at, row.last_activity_at, row.last_source = ACTIVE, now, now, "restore"
        row.warned_at = row.pause_at = row.paused_at = row.restore_until = None
        row.paused_notice_at = row.reminded_at = None
        row.backup_ids, row.last_error, row.operation_id = [], None, w.op.id
        if proj.state_reason == PAUSED_REASON:
            proj.state_reason = None
        audit(w.db, SYSTEM, "project.restored", tenant_id=proj.tenant_id, workspace_id=proj.workspace_id,
              project_id=proj.id, operation_id=w.op.id, result="ok")
        w.log("project restored after a pause for inactivity")
    _cache_sync(w, proj)
    return {"restored": True}


def _restore_failed(w: W, exc: Exception) -> None:
    from ..states import transition
    from ..workflows import release_compute

    for r in _computes(w):
        if r.state == "resuming":
            release_compute(w, r)
            transition(r, "suspended", PAUSED_REASON)
    proj = w.project()
    if proj is not None and proj.state == "resuming":
        transition(proj, "suspended", PAUSED_REASON)
    row = w.db.get(A, w.op.project_id)
    if row is not None and row.state == RESTORING:
        row.state, row.last_error = PAUSED, f"restoring failed: {exc}"[:500]


workflow("project.restore",
         Step("resume", _restore_resume),
         Step("finish", _restore_finish),
         on_fail=_restore_failed)


def _drop(w: W):
    """The restore window is over: the project's databases go (storage is freed); the pre-pause
    backups stay, for download, until the project is deleted."""
    from ..workflows import descendants, tear_down

    row, proj = _row(w), w.project()
    if row.state != EXPIRED:
        raise errors.PermanentStepError(f"the project is {row.state}", "conflict")
    roots = list(w.db.scalars(select(Resource).where(Resource.project_id == proj.id, Resource.parent_id.is_(None),
                                                     Resource.deleted_at.is_(None), Resource.service == "mercury")))
    for root in roots:
        for child in descendants(w, root):
            if child.service == "mercury":
                tear_down(w, child)
        tear_down(w, root)
    # Other engines' compute (an analytics session) holds nothing worth keeping either.
    for r in _computes(w):
        tear_down(w, r)
    row.expired_at = row.expired_at or clock.now()
    proj.state_reason = EXPIRED_REASON
    audit(w.db, SYSTEM, "project.paused_data_dropped", tenant_id=proj.tenant_id, workspace_id=proj.workspace_id,
          project_id=proj.id, operation_id=w.op.id, result="ok", backup_ids=list(row.backup_ids or []))
    w.log("the restore window ended: the project's databases were dropped; the backup taken before the pause "
          "is kept for download", level="warning")
    return {"dropped": True, "backup_ids": list(row.backup_ids or [])}


workflow("project.drop_paused_data", Step("drop", _drop))


# ---- the scan ---------------------------------------------------------------------------------------------

def _free_tenants(db, tenant_ids: set[str]) -> set[str]:
    """Of these tenants, the Strata organizations on the Free plan (and ready)."""
    if not tenant_ids:
        return set()
    from ..billing import effective

    out = set()
    ids = list(tenant_ids)
    for i in range(0, len(ids), 1000):
        chunk = ids[i:i + 1000]
        strata = set(db.scalars(select(StrataMembership.tenant_id).where(StrataMembership.tenant_id.in_(chunk))))
        for tid, plan, paid, state in db.execute(select(Tenant.id, Tenant.plan, Tenant.paid_opt_in, Tenant.state)
                                                 .where(Tenant.id.in_(chunk))):
            if tid in strata and state == "ready" and effective(plan, paid).name == "free":
                out.add(tid)
    return out


def _seed(db) -> int:
    """Give a clock to the Strata projects that have none yet (made before this feature, or never used)."""
    rows = db.execute(select(Project.id, Project.tenant_id).outerjoin(A, A.project_id == Project.id)
                      .join(Tenant, Tenant.id == Project.tenant_id)
                      .where(Project.deleted_at.is_(None), A.project_id.is_(None),
                             Project.state.in_(("ready", "suspended")), Tenant.state == "ready",
                             or_(Tenant.plan == "free", Tenant.paid_opt_in.is_(False)),
                             Project.tenant_id.in_(select(StrataMembership.tenant_id)))
                      .limit(SEED_BATCH)).all()
    strata = _free_tenants(db, {tid for _, tid in rows})
    n = 0
    for pid, tid in rows:
        if tid not in strata:
            continue
        proj = db.get(Project, pid)
        try:
            with db.begin_nested():
                db.add(_new_row(proj, _seed_time(db, proj), "created"))
            n += 1
        except IntegrityError:
            pass
    return n


def _claim(db, pid: str, where: list, values: dict) -> bool:
    return db.execute(update(A).where(A.project_id == pid, *where).values(**values)
                      .execution_options(synchronize_session=False)).rowcount == 1


def _send_after_commit(platform, out: list, kind: str, proj: Project, org: Tenant, row: A, to: list[str]) -> None:
    subject, text = _compose(kind, platform.settings, proj, org, row)
    _note(row, kind, to, subject, text)
    out.append((to, subject, text))


def scan(platform, mine=None) -> int:
    """One pass: seed clocks, warn, pause, notify, remind, expire. Each step for each project is its
    own transaction, claimed by a conditional UPDATE, so two controllers never do one twice. Emails
    go after their claim commits. Returns the number of steps taken. Never raises."""
    if platform.standby:
        return 0
    n = 0
    for step in (_seed_step, _warn_step, _unwarn_step, _pause_step, _paused_step, _remind_step, _expire_step):
        try:
            n += step(platform, mine)
        except Exception:  # noqa: BLE001 - one step never stops the others, nor the controller's pass
            log.exception("inactivity scan step %s failed", step.__name__)
    return n


def _seed_step(platform, mine) -> int:
    with platform.sessions() as db:
        n = _seed(db)
        db.commit()
    return n


def _each(platform, mine, query, act) -> int:
    """Run `act(db, row, proj, org, mails)` for each matching row, one transaction each."""
    with platform.sessions() as db:
        rows = db.execute(query.limit(SCAN_BATCH)).all()
        pids = [(r[0], r[1]) for r in rows]
        free = _free_tenants(db, {tid for _, tid in pids})
    n = 0
    for pid, tid in pids:
        mails: list = []
        try:
            with platform.sessions() as db:
                if mine is not None and not mine(db, tid):
                    continue
                row, proj = db.get(A, pid), db.get(Project, pid)
                if row is None or proj is None or proj.deleted_at is not None:
                    continue
                if act(db, row, proj, db.get(Tenant, tid), tid in free, mails):
                    db.commit()
                    n += 1
                else:
                    db.rollback()
        except Exception:  # noqa: BLE001 - one project never stops the others
            log.exception("inactivity scan: project %s", pid)
            continue
        for to, subject, text in mails:
            deliver(platform, to, subject, text)
    return n


def _warn_step(platform, mine) -> int:
    s, now = platform.settings, clock.now()

    def act(db, row, proj, org, free, mails):
        if not free or proj.state not in ("ready", "suspended"):
            return False
        seen = row.last_activity_at
        pause_at = max(clock.as_utc(seen) + pause_after(s), now + pause_after(s) - warn_after(s))
        if not _claim(db, proj.id, [A.state == ACTIVE, A.last_activity_at == seen],
                      {"state": WARNED, "warned_at": now, "pause_at": pause_at}):
            return False
        db.refresh(row)
        to = recipients(db, proj.tenant_id)
        audit(db, SYSTEM, "project.inactivity_warning", tenant_id=proj.tenant_id, workspace_id=proj.workspace_id,
              project_id=proj.id, result="ok", last_activity_at=_ts(seen), pause_at=_ts(pause_at), recipients=len(to))
        _send_after_commit(platform, mails, "warning", proj, org, row, to)
        return True

    q = select(A.project_id, A.tenant_id).where(A.state == ACTIVE, A.last_activity_at <= now - warn_after(s)) \
        .order_by(A.last_activity_at)
    return _each(platform, mine, q, act)


def _unwarn_step(platform, mine) -> int:
    """A warned project whose organization moved to Pro: the warning is withdrawn."""
    def act(db, row, proj, org, free, mails):
        if free:
            return False
        return _claim(db, proj.id, [A.state == WARNED], {"state": ACTIVE, "warned_at": None, "pause_at": None})

    return _each(platform, mine, select(A.project_id, A.tenant_id).where(A.state == WARNED), act)


def _pause_step(platform, mine) -> int:
    now = clock.now()

    def act(db, row, proj, org, free, mails):
        if not free or proj.state not in ("ready", "suspended"):
            return False
        seen, cycle = row.last_activity_at, (row.cycle or 0) + 1
        if not _claim(db, proj.id, [A.state == WARNED, A.pause_at <= now, A.last_activity_at == seen],
                      {"state": PAUSING, "cycle": cycle, "last_error": None}):
            return False
        key = f"autopause:{proj.id}:{cycle}"
        request = {"reason": "inactivity", "cycle": cycle, "seen": clock.as_utc(seen).isoformat()}
        op = find_replay(db, tenant_scope=proj.tenant_id, scope_id=proj.id, key=key, type="project.pause",
                         request=request)
        if op is None:
            op = submit(db, SYSTEM, type="project.pause", tenant_id=proj.tenant_id, scope_id=proj.id, request=request,
                        ttl_hours=platform.settings.idempotency_ttl_hours, workspace_id=proj.workspace_id,
                        project_id=proj.id, idempotency_key=key, trigger="schedule")
        db.execute(update(A).where(A.project_id == proj.id).values(operation_id=op.id)
                   .execution_options(synchronize_session=False))
        return True

    q = select(A.project_id, A.tenant_id).where(A.state == WARNED, A.pause_at <= now).order_by(A.pause_at)
    return _each(platform, mine, q, act)


def _paused_step(platform, mine) -> int:
    def act(db, row, proj, org, free, mails):
        if not _claim(db, proj.id, [A.state == PAUSED, A.paused_notice_at.is_(None)], {"paused_notice_at": clock.now()}):
            return False
        db.refresh(row)
        _send_after_commit(platform, mails, "paused", proj, org, row, recipients(db, proj.tenant_id))
        return True

    return _each(platform, mine, select(A.project_id, A.tenant_id).where(A.state == PAUSED,
                                                                          A.paused_notice_at.is_(None)), act)


def _remind_step(platform, mine) -> int:
    s, now = platform.settings, clock.now()

    def act(db, row, proj, org, free, mails):
        if not free or row.restore_until is None or clock.as_utc(row.restore_until) <= now:
            return False
        if not _claim(db, proj.id, [A.state == PAUSED, A.reminded_at.is_(None), A.paused_notice_at.is_not(None)],
                      {"reminded_at": now}):
            return False
        db.refresh(row)
        _send_after_commit(platform, mails, "reminder", proj, org, row, recipients(db, proj.tenant_id))
        return True

    q = select(A.project_id, A.tenant_id).where(A.state == PAUSED, A.reminded_at.is_(None),
                                                A.paused_notice_at.is_not(None),
                                                A.restore_until <= now + remind_before(s))
    return _each(platform, mine, q, act)


def _expire_step(platform, mine) -> int:
    now = clock.now()

    def act(db, row, proj, org, free, mails):
        if not free:
            return False  # Pro: no deadline
        if not _claim(db, proj.id, [A.state == PAUSED, A.restore_until <= now], {"state": EXPIRED}):
            return False
        db.refresh(row)
        key = f"autopause-drop:{proj.id}:{row.cycle}"
        op = find_replay(db, tenant_scope=proj.tenant_id, scope_id=proj.id, key=key, type="project.drop_paused_data",
                         request={})
        if op is None:
            op = submit(db, SYSTEM, type="project.drop_paused_data", tenant_id=proj.tenant_id, scope_id=proj.id,
                        request={}, ttl_hours=platform.settings.idempotency_ttl_hours, workspace_id=proj.workspace_id,
                        project_id=proj.id, idempotency_key=key, trigger="schedule")
        row.operation_id = op.id
        _send_after_commit(platform, mails, "expired", proj, org, row, recipients(db, proj.tenant_id))
        return True

    q = select(A.project_id, A.tenant_id).where(A.state == PAUSED, A.restore_until <= now)
    return _each(platform, mine, q, act)


# ---- API ------------------------------------------------------------------------------------------------------

class AutoPause(BaseModel):
    """Where a project stands with auto-pause (inactive Free projects are paused)."""
    eligible: bool
    state: str
    reason: str | None = None
    last_activity_at: str | None = None
    last_activity_source: str | None = None
    warn_at: str | None = None
    warned_at: str | None = None
    pause_at: str | None = None
    paused_at: str | None = None
    restore_until: str | None = None
    expired_at: str | None = None
    restorable: bool = False
    paused_by: str | None = None
    backups: list[dict] = []
    operation_id: str | None = None
    last_error: str | None = None
    notices: list[dict] | None = None
    warn_after_days: float | None = None
    pause_after_days: float | None = None
    restore_days: float | None = None


def _project(db, ctx, project_id: str, level: int, action: str) -> Project:
    from ..api.common import get_project
    from ..authz import authorize

    proj = get_project(db, project_id)
    authorize(db, ctx, action, level, tenant_id=proj.tenant_id, workspace_id=proj.workspace_id, project_id=proj.id)
    return proj


@router.get("/projects/{project_id}/inactivity", response_model=AutoPause, response_model_exclude_none=True)
def inactivity(project_id: str, request: Request, db: DB, ctx: CTX):
    """The project's activity clock and auto-pause state (the dashboard's banner and paused page).
    Reading it is not activity."""
    proj = _project(db, ctx, project_id, VIEWER, "project.read")
    # Project-wide: it lists every branch's pre-pause backups, production's included, so an
    # identity bound to another environment is refused it (TM-ACCESS matrix, as for the database page).
    from .dataplane import require_production_scope

    require_production_scope(db, ctx, proj, "project.read")
    return view(db, proj, request.app.state.platform.settings, notices=True)


class RestoreWindowEnded(errors.Conflict):
    code = "restore_window_ended"


@router.post("/projects/{project_id}:restore", status_code=202)
def restore(project_id: str, request: Request, db: DB, ctx: CTX, key: IdemKey = None):
    """Restore a project paused for inactivity: a `project.restore` operation brings its compute
    back and resets its activity clock. Editors (owners, administrators, developers), as for
    resuming a project. Refused once the restore window has ended (Free): download the backup."""
    from ..api.common import accept, replay, require_tenant_ready
    from ..api.views import operation_view
    from ..models import Operation
    from ..states import can_transition

    p = request.app.state.platform
    proj = _project(db, ctx, project_id, EDITOR, "project.restore")
    r = replay(db, tenant_scope=proj.tenant_id, scope_id=proj.id, key=key, type="project.restore", request={})
    if r:
        return r
    row = db.get(A, proj.id)
    if row is None or row.state not in (PAUSED, RESTORING, EXPIRED):
        what = {PAUSING: "is being paused: restore it once that finishes"}.get(row.state if row else "",
                                                                             "isn't paused for inactivity")
        raise errors.Conflict(f"the project {what}", scope=proj.id,
                              next_step="A project that sleeps (scale to zero) wakes on its next request.")
    if row.state == RESTORING and row.operation_id:
        op = db.get(Operation, row.operation_id)
        if op is not None:
            from fastapi.responses import JSONResponse

            return JSONResponse({"operation": operation_view(db, op), "auto_pause": view(db, proj, p.settings, row=row)},
                                status_code=200)
    free = free_org(db.get(Tenant, proj.tenant_id))
    if row.state == EXPIRED or (free and row.restore_until is not None and clock.as_utc(row.restore_until) <= clock.now()):
        audit(db, ctx, "project.restore", tenant_id=proj.tenant_id, project_id=proj.id, result="denied",
              reason="restore window ended")
        db.commit()
        raise RestoreWindowEnded(
            f"the restore window ended on {_date(row.restore_until)}: this project can no longer be restored",
            scope=proj.id, backups=[b["id"] for b in _backups(db, row)],
            next_step="Download your data: the backup taken before the pause (GET /v1/projects/"
                      f"{proj.id}/backups/{{backup}}/download).")
    require_tenant_ready(db.get(Tenant, proj.tenant_id))
    if not can_transition(proj.state, "resuming") and proj.state != "ready":
        raise errors.Conflict(f"the project is {proj.state}", scope=proj.id,
                              next_step="Wait for the current operation to finish.")
    row.state, row.last_error = RESTORING, None
    db.flush()
    # Admitted against the plan's allowance and limits before anything starts, like a resume.
    from ..workflows import start_cu

    compute = [c for c in _computes_of(db, p, proj) if c.state == "suspended"]
    cu = sum(start_cu(c.spec) for c in compute)
    if cu:
        try:
            p.admission.check(db, tenant=db.get(Tenant, proj.tenant_id), project=proj, region=proj.region,
                              need_cu_s=cu * p.settings.admission_window_s, what="resume")
        except errors.ControlPlaneError:
            db.rollback()
            raise
    resp = accept(db, ctx, p, type="project.restore", tenant_id=proj.tenant_id, scope_id=proj.id, request={},
                  key=key, workspace_id=proj.workspace_id, project_id=proj.id)
    op_id = resp.headers.get("Operation-Id")
    db.execute(update(A).where(A.project_id == proj.id).values(operation_id=op_id)
               .execution_options(synchronize_session=False))
    db.commit()
    return resp


def _computes_of(db, platform, proj: Project) -> list[Resource]:
    return [r for r in db.scalars(select(Resource).where(Resource.project_id == proj.id, Resource.deleted_at.is_(None)))
            if platform.is_compute(r)]
