"""The regional controller loop: events and schedules start workflows (API-06), sweeps keep
desired state converged, and the engine runs operations."""
from __future__ import annotations

import logging
from datetime import timedelta
from pathlib import Path

from sqlalchemy import case, delete, func, select

from . import clock, errors
from .authz import SYSTEM
from .metering import cap_alerts, project_plan, rebalance, tenant_plan
from .models import Backup, Event, LogEntry, Operation, Project, Resource, Schedule, Tenant
from .operations import Engine, find_replay, release_stale_keys, submit
from .platform import Platform
from .states import ACTIVE_COMPUTE

log = logging.getLogger(__name__)

# Tenants whose projects get no new automatic backups (and aren't counted as overdue).
GONE_TENANT_STATES = ("offboarding", "deleted")
IN_FLIGHT = ("awaiting_approval", "accepted", "running")
MIN_IDLE_WINDOW_S = 60  # the smallest idle window a project may set (ProjectPatch: ge=60)


def delete_backup(b: Backup, now=None) -> None:
    """Remove one backup: its encrypted artifact file goes, its row is kept marked deleted. The
    retention sweep (_prune_backups) and the operator's wipe-projects (control_plane/wipe.py) both
    delete backups this way. Idempotent."""
    path = (b.artifact or {}).get("path")
    if path:
        Path(path).unlink(missing_ok=True)
    b.deleted_at, b.state = now or clock.now(), "deleted"


# Operations someone is waiting on, in seconds: a database waking for a connection. The express
# lane runs them as soon as they are accepted, in its own loop, so a wake never waits behind a pass
# of the sweeps (which takes longer the bigger the fleet: minutes at 250,000 databases on a small
# store, as loadtest/capacity.py measured). The main pass runs them too; the lease decides who does.
EXPRESS = frozenset({"resource.resume", "project.resume"})


def branch_computes(db) -> dict:
    """Per branch: how many of its computes are running, and when any of them last changed state.
    A database whose computes have all been suspended since its last good backup cannot have
    changed (nothing writes to it without a running compute), so it needs no new backup and isn't
    overdue: an idle fleet costs nothing (scale to zero). Used by the backup sweep and the
    cp_backups_overdue metric alike.

    Deleted computes count too, as changing state when they were deleted: one that wrote and was then
    deleted leaves only suspended ones behind, yet the branch changed after its last backup (#92).
    A branch with no live compute at all is left out, as before (we can't tell). One aggregate query
    for the whole fleet, like before: deleted rows were already read and filtered out."""
    live = Resource.deleted_at.is_(None)
    return {pid: (running, changed) for pid, running, changed, n_live in db.execute(
        select(Resource.parent_id,
               func.sum(case((~live, 0), (Resource.state == "suspended", 0), else_=1)),
               func.max(case((live, Resource.state_changed_at), else_=Resource.deleted_at)),
               func.sum(case((live, 1), else_=0)))
        .where(Resource.kind.in_(("endpoint", "session")))
        .group_by(Resource.parent_id)).all() if n_live}


def unchanged_since_backup(branch_changed, compute, last_ready) -> bool:
    """True when the branch has a good backup taken after its computes last changed state, none is
    running now, and the branch itself (a restore) hasn't changed since. A branch with no compute at
    all keeps its schedule: we can't tell."""
    if compute is None or last_ready is None:
        return False
    running, changed = compute
    if running or changed is None:
        return False
    last_ready = clock.as_utc(last_ready)
    if branch_changed is not None and clock.as_utc(branch_changed) > last_ready:
        return False
    return last_ready >= clock.as_utc(changed)


class Controller:
    """`cells`: serve only these cells' tenants (HA-07). One controller per cell keeps a failure or
    bad change in one cell away from the others. `handles_global`: also run tenant-less work."""

    def __init__(self, platform: Platform, cells: set[str] | None = None, handles_global: bool = True):
        self.p = platform
        self.cells = cells
        self.handles_global = handles_global
        self.engine = Engine(platform.sessions, platform, cells=cells, handles_global=handles_global)
        self.express = Engine(platform.sessions, platform, cells=cells, handles_global=handles_global,
                              types=EXPRESS)
        self._last_tier2 = None
        self._last_run: dict = {}
        self.on_pass = None  # e.g. flush SLI counters
        # Branch databases whose platform functions this process has brought up to date (see
        # _harden_databases); the pass stops once every live branch is done.
        self._hardened: set[str] = set()
        self._cluster_hardened = False
        self._harden_pending = True
        # Projects of organizations offboarded before offboarding purged their Strata data
        # (strata/dataplane.py:sweep_offboarded): swept once per process, until a pass finds none.
        self._offboard_sweep_pending = True
        # Branches whose database the tenant kept busy (TM-ENGINE-8): branch -> (failures, not before).
        self._harden_later: dict[str, tuple[int, float]] = {}
        # Scheduled dashboard refreshes (strata/dashboards.py): this replica's lease name, and the
        # project databases it has reached (never woken: a sleeping one is skipped).
        import uuid

        self._dash_owner = f"{self.engine.worker_id}:{uuid.uuid4().hex[:8]}"[:64]
        self._dash_cache: dict = {}
        self._dash_ready: set = set()
        if not platform.standby:
            self._ensure_schedules()

    # -- public ----------------------------------------------------------------------------------
    SLOW_PASS_S = 5.0  # a pass this long logs where its time went

    def run_once(self) -> int:
        import time as _time

        started, ok = _time.perf_counter(), False
        self._parts: dict[str, float] = {}
        try:
            n = self._run_once()
            ok = True
            return n
        finally:
            elapsed = _time.perf_counter() - started
            if elapsed >= self.SLOW_PASS_S:
                top = sorted(self._parts.items(), key=lambda kv: -kv[1])[:8]
                log.warning("slow controller pass: %.1f s (%s)", elapsed,
                            ", ".join(f"{k} {v:.1f} s" for k, v in top))
            self._heartbeat(elapsed, ok)

    def _timed(self, name: str, fn, *args):
        """Runs one part of a pass, adding its time to the pass's breakdown (SLOW_PASS_S)."""
        import time as _time

        t = _time.perf_counter()
        try:
            return fn(*args)
        finally:
            parts = getattr(self, "_parts", None)
            if parts is not None:
                parts[name] = parts.get(name, 0.0) + _time.perf_counter() - t

    def _heartbeat(self, elapsed_s: float, ok: bool) -> None:
        """Record that this replica finished a pass (or failed one), for /metrics and its alerts."""
        from .models import ControllerHeartbeat

        rep = self.p.replicator
        role = "standby" if self.p.standby else ("fenced" if rep is not None and rep.fenced else "writer")
        try:
            with self.p.sessions() as db:
                hb = db.get(ControllerHeartbeat, self.engine.worker_id)
                if hb is None:
                    hb = ControllerHeartbeat(replica=self.engine.worker_id, region=self.p.settings.region,
                                             passes=0, failures=0)
                    db.add(hb)
                hb.role, hb.last_pass_s = role, round(elapsed_s, 3)
                if ok:
                    hb.last_pass_at, hb.passes = clock.now(), (hb.passes or 0) + 1
                else:
                    hb.failures = (hb.failures or 0) + 1
                db.commit()
        except Exception:  # noqa: BLE001 - the heartbeat must never break a pass
            log.exception("controller heartbeat failed")

    def express_once(self) -> int:
        """The express lane (EXPRESS): wakes accepted since the last call, run now. A standby or
        fenced control plane runs nothing, as in a pass."""
        from .replication import Fenced

        rep = self.p.replicator
        if self.p.standby or (rep is not None and rep.fenced):
            return 0
        try:
            return self.express.run_once()
        except Fenced:
            return 0

    def _run_once(self) -> int:
        from .replication import Fenced

        rep = self.p.replicator
        if self.p.standby or (rep is not None and rep.fenced):
            return 0  # a standby or fenced control plane does no work
        try:
            if self._harden_pending:
                self._harden_databases()
            t = self._timed
            n = t("events", self.dispatch_events)
            n += t("schedules", self.run_schedules)
            n += self.sweep()
            n += t("operations", self.engine.run_once)
            n += t("dashboards", self.refresh_dashboards)
            n += t("pipelines", self.pipelines_pass)
            n += t("assistant", self.assistant_pass)
            n += t("vercel", self.vercel_pass)
            n += t("dbt", self.dbt_pass)
            n += t("inactivity", self.inactivity_pass)
            n += t("cache", self.cache_pass)  # Strata Cache (strata/cache)
            if self._offboard_sweep_pending:
                n += t("offboarded", self.offboarded_pass)
            t("deliver", self._deliver)
            t("ship", self._ship)
            from .gateway import sync as sync_gateway

            if self._due("gateway"):
                t("gateway", sync_gateway, self.p)
            t("gateway_reconcile", self._reconcile_gateway)
            t("directory", self._directory_moves)
            if self.on_pass:
                self.on_pass()
        except Fenced:
            return 0
        return n

    HARDEN_BATCH = 200  # branch databases per pass, so a large fleet doesn't stall the first passes
    HARDEN_BUDGET_S = 10.0  # and at most this long per pass; the rest is done on the next ones
    HARDEN_BACKOFF_S = (30.0, 1800.0)  # a busy or failing database: first retry, longest wait

    def _harden_databases(self) -> None:
        """After an upgrade, existing branch databases still carry the platform functions installed
        when they were created. Each controller process brings every live one up to date once
        (TM-DATAPLANE-1): idempotent, one catalog query per database that is already current.

        Runs inline at the start of the pass, so it never waits on a tenant (TM-ENGINE-8): a
        database whose tenant holds the platform's lock key (or any lock harden would need) is
        skipped at once and tried again after a backoff (HARDEN_BACKOFF_S, doubling), as is one that
        couldn't be reached; each pass does at most HARDEN_BATCH databases and HARDEN_BUDGET_S of
        work. The pending flag clears once every live branch has been done."""
        import time

        try:
            mercury = self.p.registry.get("mercury")
        except errors.InvalidRequest:
            mercury = None
        if mercury is None or not getattr(mercury, "real", False):
            self._harden_pending = False
            return
        if not self._cluster_hardened:
            # The cluster's own databases closed to tenant logins, and other databases' activity
            # counters hidden (TM-DATAPLANE-8, -9): on existing clusters, once per process.
            try:
                mercury.harden_cluster()
                self._cluster_hardened = True
            except Exception:  # noqa: BLE001 - retried next pass; branches are still hardened below
                log.warning("could not harden the engine's own databases; retrying next pass", exc_info=True)
        now = time.monotonic()
        plans: dict = {}
        with self.p.sessions() as db:
            rows = db.execute(select(Resource.id, Resource.tenant_id, Resource.project_id).where(
                Resource.deleted_at.is_(None), Resource.kind == "branch", Resource.service == "mercury")).all()
            todo = [(rid, pid) for rid, tid, pid in rows if rid not in self._hardened and self._mine(db, tid)]
            live = {rid for rid, _ in todo}
            self._harden_later = {k: v for k, v in self._harden_later.items() if k in live}
            due = [(rid, pid) for rid, pid in todo if self._harden_later.get(rid, (0, 0.0))[1] <= now]
            for pid in {pid for _, pid in due[:self.HARDEN_BATCH] if pid}:
                proj = db.get(Project, pid)
                plans[pid] = project_plan(db, proj).name if proj is not None else None
        started = time.monotonic()
        done = 0
        for rid, pid in due[:self.HARDEN_BATCH]:
            if time.monotonic() - started > self.HARDEN_BUDGET_S:
                break
            done += 1
            try:
                if mercury.harden(rid, plans.get(pid)):
                    log.info("hardened the platform functions in branch %s", rid)
                self._hardened.add(rid)
                self._harden_later.pop(rid, None)
            except Exception as exc:  # noqa: BLE001 - one busy or unreachable database must not stop the pass
                n = self._harden_later.get(rid, (0, 0.0))[0] + 1
                first, longest = self.HARDEN_BACKOFF_S
                self._harden_later[rid] = (n, time.monotonic() + min(longest, first * 2 ** (n - 1)))
                if getattr(exc, "sqlstate", None) in ("55P03", "57014"):  # lock_not_available, query_canceled
                    log.info("branch %s is busy (a session holds a lock harden needs); retrying later", rid)
                else:
                    log.warning("could not harden branch %s; retrying later", rid, exc_info=True)
        if self._cluster_hardened and len(todo) == done and not self._harden_later:
            self._harden_pending = False

    def _reconcile_gateway(self) -> None:
        """HA-04: once the gateway is reachable again, record the usage it incurred and adopt the
        endpoints it resumed while the control plane was away (gateway.reconcile). What fails to
        commit goes back to the gateway, for the next pass."""
        from .replication import Fenced

        gw = self.p.gateway
        if gw is None or not getattr(gw, "reachable", True):
            return
        pending = gw.has_offline_work() if hasattr(gw, "has_offline_work") else \
            bool(getattr(gw, "offline_resumed", None) or getattr(gw, "pending_usage", None))
        if not pending:
            return
        from .gateway import reconcile

        try:
            out = reconcile(self.p)
        except Fenced:
            raise
        except Exception:  # noqa: BLE001 - retried next pass; never fails the pass
            log.exception("gateway reconciliation failed; retrying next pass")
            return
        log.info("reconciled the gateway: %s usage events recorded of %s, resumes adopted: %s",
                 out.get("usage_recorded"), out.get("usage_received"), out.get("adopted_resumes"))

    DIRECTORY_RETRY_S = 30.0

    def _directory_moves(self) -> None:
        """A move of this region's tenants in the global directory that promotion couldn't make
        (DirectoryMove): retried until it is made, while this control plane is still the writer it
        names."""
        from .models import DirectoryMove, WriterLease

        d = self.p.directory
        if d is None:
            return
        with self.p.sessions() as db:
            moves = db.scalars(select(DirectoryMove)).all()
            if not moves or not self._due("directory_moves", self.DIRECTORY_RETRY_S):
                return
            for m in moves:
                lease = db.get(WriterLease, m.home_region)
                if lease is None or lease.writer_region != m.to_region:
                    log.warning("dropping the pending directory move of %s to %s: the writer is now %s",
                                m.home_region, m.to_region, lease.writer_region if lease else None)
                    db.delete(m)
                    continue
                try:
                    n = d.fail_over(m.home_region, m.to_region)
                except Exception as exc:  # noqa: BLE001 - the global layer is down: try again later
                    m.attempts = (m.attempts or 0) + 1
                    m.last_error = f"{exc.__class__.__name__}: {exc}"[:300]
                    log.warning("the global directory is still unavailable: %s's tenants not yet moved to %s",
                                m.home_region, m.to_region)
                    continue
                log.warning("global directory: %s tenants of %s now served by %s (pending since %s)",
                            n, m.home_region, m.to_region, m.requested_at)
                db.delete(m)
            db.commit()

    def _deliver(self) -> None:
        """Alert notifications (OBS-04) and telemetry export (OBS-05). Network calls to customer
        endpoints, so a slow or failing one is recorded and retried, never fatal to the pass."""
        from .telemetry import Exporter

        mine = (lambda tid: True) if self.cells is None else None
        with self.p.sessions() as db:
            check = mine or (lambda tid: self._mine(db, tid))
            try:
                if self.p.notifier is not None:
                    self.p.notifier.deliver_due(db, self.p.vault, tenant_filter=check)
                Exporter(self.p).run(db, check)
                db.commit()
            except Exception:  # noqa: BLE001
                db.rollback()
                log.exception("delivery pass failed")

    def refresh_dashboards(self) -> int:
        """Strata dashboards whose schedule is due: claimed with a lease (one replica runs each),
        bounded per pass, never waking a sleeping database. Never fails the pass."""
        try:
            from .strata.dashboards import scheduled_pass

            mine = (lambda db, tid: True) if self.cells is None else self._mine
            return scheduled_pass(self.p, self._dash_owner, mine, self._dash_cache, self._dash_ready)
        except Exception:  # noqa: BLE001
            log.exception("dashboard refresh pass failed")
            return 0

    def pipelines_pass(self) -> int:
        """Strata's data out (strata/pipelines): due pipeline runs started (never waking a sleeping
        database), and the public pooler's allow-list kept in step with the projects'. Never fails
        the pass."""
        n = 0
        mine = None if self.cells is None else self._mine
        try:
            from .strata.pipelines.core import scheduled_pass

            n += scheduled_pass(self.p, mine)
        except Exception:  # noqa: BLE001
            log.exception("pipelines pass failed")
        try:
            from .strata.pipelines.pooler import State, sync_pass

            if not hasattr(self, "_pooler"):
                self._pooler = State()
            sync_pass(self.p, self._pooler, mine)  # bookkeeping: not counted as work done
        except Exception:  # noqa: BLE001
            log.exception("pooler sync failed")
        return n

    def dbt_pass(self) -> int:
        """Strata transformations (strata/dbt/jobs.py): queue the dbt jobs whose schedule is due.
        Never fails the pass."""
        try:
            from .strata.dbt.jobs import scheduled_pass as dbt_scheduled

            return dbt_scheduled(self.p, (lambda db, tid: True) if self.cells is None else self._mine)
        except Exception:  # noqa: BLE001
            log.exception("dbt pass failed")
            return 0

    def inactivity_pass(self) -> int:
        """Strata: inactive Free projects are warned, paused, reminded and expired
        (strata/inactivity.py), at most every CP_STRATA_INACTIVITY_SCAN_EVERY_S. Idempotent across
        replicas (every step is claimed). Never fails the pass."""
        st = self.p.settings
        if not self._due("inactivity", 0 if st.sweep_every_s <= 0 else max(st.strata_inactivity_scan_every_s,
                                                                           st.sweep_every_s)):
            return 0
        try:
            from .strata.inactivity import scan

            return scan(self.p, None if self.cells is None else self._mine)
        except Exception:  # noqa: BLE001
            log.exception("inactivity pass failed")
            return 0

    def cache_pass(self) -> int:
        """Strata Cache (strata/cache/service.py): the meter (usage, the memory quota) and every
        project's ACL user re-applied as it should be, at most every CP_STRATA_CACHE_METER_EVERY_S.
        Never fails the pass."""
        st = self.p.settings
        if not self._due("cache", 0 if st.sweep_every_s <= 0 else max(st.strata_cache_meter_every_s,
                                                                      st.sweep_every_s)):
            return 0
        from .strata.cache.service import controller_pass

        return controller_pass(self.p, None if self.cells is None else self._mine)

    def offboarded_pass(self) -> int:
        """One-time clean-up: organizations offboarded before offboarding purged each project's
        Strata data (stored files, API-key secret, connections, alert rules) still have it. Purges
        a batch per pass, at most every sweep_every_s, until a pass finds nothing left (or can purge
        none of what it found: logged, retried by the next process). Never fails the pass."""
        if not self._due("offboarded"):
            return 0
        try:
            from .strata.dataplane import sweep_offboarded

            got = sweep_offboarded(self.p, None if self.cells is None else self._mine)
        except Exception:  # noqa: BLE001
            log.exception("offboarded organizations' clean-up failed")
            return 0
        if got["found"] == 0 or got["purged"] == 0:
            self._offboard_sweep_pending = False
        return got["purged"]

    def assistant_pass(self) -> int:
        """Strata's assistant (strata/assistant.py): summaries of conversations that went idle, and
        retention of memories, events and old conversations. Never fails the pass."""
        try:
            from .strata.assistant import controller_pass

            return controller_pass(self.p, None if self.cells is None else self._mine)
        except Exception:  # noqa: BLE001
            log.exception("assistant pass failed")
            return 0

    def vercel_pass(self) -> int:
        """Strata's Vercel links (strata/vercel/sync.py): a sync for any whose variables are out of
        date (a new public URL, rotated keys or password). Never fails the pass."""
        try:
            from .strata.vercel.sync import drift_pass

            return drift_pass(self.p, None if self.cells is None else self._mine)
        except Exception:  # noqa: BLE001
            log.exception("Vercel drift pass failed")
            return 0

    def _ship(self) -> None:
        rep = self.p.replicator
        if rep is None:
            return
        tiers = (1,)
        now = clock.now()
        if self._last_tier2 is None or (now - self._last_tier2).total_seconds() >= 300:
            tiers, self._last_tier2 = (1, 2), now
        rep.ship(self.p.sessions, tiers)

    def run_until_idle(self, max_passes: int = 100) -> None:
        for _ in range(max_passes):
            if self.run_once() == 0:
                return

    # -- system submissions ----------------------------------------------------------------------
    def _submit(self, db, *, type: str, key: str, tenant_id: str | None, scope_id: str, request: dict,
                project_id: str | None = None, workspace_id: str | None = None,
                resource_id: str | None = None, trigger: str = "schedule") -> Operation | None:
        if find_replay(db, tenant_scope=tenant_id or "platform", scope_id=scope_id, key=key, type=type,
                       request=request):
            return None
        return submit(db, SYSTEM, type=type, tenant_id=tenant_id, scope_id=scope_id, request=request,
                      ttl_hours=self.p.settings.idempotency_ttl_hours, project_id=project_id,
                      workspace_id=workspace_id, resource_id=resource_id, idempotency_key=key, trigger=trigger)

    def _busy(self, db, resource_id: str) -> bool:
        return bool(db.scalar(select(func.count()).select_from(Operation).where(
            Operation.resource_id == resource_id, Operation.state.in_(IN_FLIGHT))))

    # -- events ------------------------------------------------------------------------------------
    def dispatch_events(self) -> int:
        n = 0
        with self.p.sessions() as db:
            events = db.scalars(select(Event).where(Event.processed_at.is_(None)).order_by(Event.created_at)
                                .limit(200)).all()
            for ev in events:
                if not self._mine(db, ev.tenant_id):
                    continue
                n += self._dispatch(db, ev)
                ev.processed_at = clock.now()
            db.commit()
        return n

    def _dispatch(self, db, ev: Event) -> int:
        n = 0
        is_failure = ev.type.startswith("failure.")
        if ev.type in ("failure.host_lost", "failure.zone_lost"):
            host, zone, region = ev.payload.get("host"), ev.payload.get("zone"), ev.payload.get("region")
            if host:
                self.p.capacity.lost_hosts.add((region, host))
            for res in db.scalars(select(Resource).where(Resource.region == region, Resource.deleted_at.is_(None),
                                                         Resource.current_cu > 0)):
                hit = res.placement.get("host") == host if host else res.placement.get("zone") == zone
                if hit and res.state in ACTIVE_COMPUTE:
                    req = {"host": res.placement.get("host"), "zone": zone,
                           "reason": "zone lost" if zone else "host lost"}
                    if self._submit(db, type="resource.recover", key=f"{ev.id}:{res.id}", tenant_id=res.tenant_id,
                                    scope_id=res.project_id, request=req,
                                    project_id=res.project_id, workspace_id=res.workspace_id,
                                    resource_id=res.id, trigger="failure"):
                        n += 1
        services = [ev.service] if ev.service else self.p.registry.names()
        trigger_on = f"failure:{ev.type.split('.', 1)[1]}" if is_failure else f"event:{ev.type}"
        for svc in services:
            for trig in self.p.registry.get(svc).manifest.triggers:
                if trig.on != trigger_on:
                    continue
                res = db.get(Resource, ev.resource_id) if ev.resource_id else None
                req = {"service": svc, "workflow": trig.workflow, "resource_id": ev.resource_id,
                       "params": ev.payload}
                if self._submit(db, type="adapter.workflow", key=f"{ev.id}:{trig.workflow}", tenant_id=ev.tenant_id,
                                scope_id=ev.project_id or ev.tenant_id or "platform", request=req,
                                project_id=ev.project_id, workspace_id=res.workspace_id if res else None,
                                resource_id=ev.resource_id, trigger="failure" if is_failure else "event"):
                    n += 1
        return n

    # -- schedules ----------------------------------------------------------------------------------
    def _ensure_schedules(self) -> None:
        """Each adapter's scheduled workflows have a row. Every process that builds a Controller (the
        API's and each controller replica) does this at start, so two can find a row missing at the
        same moment: the second insert loses on the key, and that schedule is there all the same.
        Each row is its own transaction, so one lost race never undoes another's insert."""
        from sqlalchemy.exc import IntegrityError

        for adapter in self.p.registry.all():
            for trig in adapter.manifest.triggers:
                if not trig.on.startswith("schedule:"):
                    continue
                sid = f"{adapter.manifest.service}:{trig.workflow}"
                with self.p.sessions() as db:
                    if db.get(Schedule, sid) is not None:
                        continue
                    interval = int(trig.on.split(":", 1)[1])
                    db.add(Schedule(id=sid, workflow=trig.workflow, interval_s=interval,
                                    next_run_at=clock.now() + timedelta(seconds=interval)))
                    try:
                        db.commit()
                    except IntegrityError:
                        db.rollback()  # another process made it first

    def run_schedules(self) -> int:
        if not self.handles_global:
            return 0
        n = 0
        now = clock.now()
        with self.p.sessions() as db:
            # Each due schedule is taken by one controller replica: the others skip the rows it has
            # locked (Postgres), so two replicas never submit the same run and fail on its key.
            due = select(Schedule).where(Schedule.enabled.is_(True), Schedule.next_run_at <= now) \
                .with_for_update(skip_locked=True)
            for sch in db.scalars(due):
                svc = sch.id.split(":", 1)[0]
                slot = sch.next_run_at.isoformat()
                if self._submit(db, type="adapter.workflow", key=f"sched:{sch.id}:{slot}", tenant_id=None,
                                scope_id="platform", request={"service": svc, "workflow": sch.workflow,
                                                              "resource_id": None, "params": {"slot": slot}}):
                    n += 1
                while sch.next_run_at <= now:
                    sch.next_run_at += timedelta(seconds=sch.interval_s)
            db.commit()
        return n

    # -- sweeps ----------------------------------------------------------------------------------------
    def _mine(self, db, tenant_id: str | None) -> bool:
        if self.cells is None:
            return True
        if tenant_id is None:
            return self.handles_global
        t = db.get(Tenant, tenant_id)
        return t is not None and t.cell in self.cells

    def _due(self, name: str, every: float | None = None) -> bool:
        """Periodic work runs at most every `every` seconds (default `sweep_every_s`; 0 = every pass)."""
        every = self.p.settings.sweep_every_s if every is None else every
        now = clock.now()
        last = self._last_run.get(name)
        if every > 0 and last is not None and (now - last).total_seconds() < every:
            return False
        self._last_run[name] = now
        return True

    def _branches(self, db) -> list:
        """Ready branches as plain rows: the periodic sweeps read a few columns of every branch, and
        loading 100,000 full ORM objects costs more than the work itself."""
        return db.execute(select(Resource.id, Resource.tenant_id, Resource.workspace_id, Resource.project_id,
                                 Resource.service, Resource.region, Resource.observed, Resource.state_changed_at)
                          .where(Resource.deleted_at.is_(None), Resource.kind == "branch",
                                 Resource.state == "ready")).all()

    def _plans(self, db) -> dict:
        """Every live project's effective plan, in one query (a per-project lookup is two). A tenant
        being offboarded has none: its data is kept as it is (existing backups until their
        retention ends), so no new backups or journaling start for it."""
        from .billing import effective

        rows = db.execute(select(Project.id, Project.plan, Tenant.plan, Tenant.paid_opt_in)
                          .join(Tenant, Tenant.id == Project.tenant_id)
                          .where(Project.deleted_at.is_(None), Tenant.state.notin_(GONE_TENANT_STATES)))
        return {pid: effective(pplan or tplan, paid) for pid, pplan, tplan, paid in rows}

    def sweep(self) -> int:
        n = 0
        t = self._timed
        with self.p.sessions() as db:
            n += t("meter", self._meter_and_renew, db)
            n += t("idle", self._idle, db)
            n += t("expire", self._expire, db)
            # Every branch of the fleet is read for these, so they run on their own, slower beat:
            # a backup is due hours apart, and at 250,000 databases reading them all every sweep
            # took seconds a pass on a local store and far longer on a small RDS instance.
            st = self.p.settings
            if self._due("backups", 0 if st.sweep_every_s <= 0 else max(st.backup_sweep_every_s, st.sweep_every_s)):
                plans = t("plans", self._plans, db)
                branches = t("branches", self._branches, db)
                changed = t("pitr", self._pitr, db, plans, branches)
                if changed:  # journaling just started somewhere: those branches need a base backup now
                    db.flush()
                    branches = t("branches", self._branches, db)
                n += changed + t("backups", self._backups, db, plans, branches)
                t("prune backups", self._prune_backups, db)
                t("retention", self._retention, db)
            if self._due("periodic"):
                from .metering import AllowanceBook, period_of

                def periodic():
                    book = AllowanceBook(db, period_of(clock.now()))
                    for ten in db.scalars(select(Tenant).where(Tenant.state == "ready")):
                        rebalance(db, ten, self.p.settings, book)
                        cap_alerts(db, ten, self.p.settings, book)
                t("allowances", periodic)
            t("stale keys", release_stale_keys, db)
            t("ledger", self.p.ledger.drain_outbox, db)
            from .notify import evaluate_rules

            n += t("alert rules", evaluate_rules, db, lambda tid: self._mine(db, tid))
            n += t("keys", self._keys, db)
            t("commit", db.commit)
        return n

    def _in_flight(self, db) -> set:
        """Resources with an operation in flight, in one query (not one per resource)."""
        return set(db.scalars(select(Operation.resource_id).where(Operation.state.in_(IN_FLIGHT),
                                                                  Operation.resource_id.is_not(None))))

    def _meter_and_renew(self, db) -> int:
        n = 0
        window = self.p.settings.admission_window_s
        busy = self._in_flight(db)
        for res in db.scalars(select(Resource).where(Resource.deleted_at.is_(None), Resource.current_cu > 0,
                                                     Resource.state.in_(tuple(ACTIVE_COMPUTE)))):
            if not self._mine(db, res.tenant_id):
                continue
            last = res.metered_until
            every = self.p.settings.meter_every_s
            if every > 0 and last is not None and (clock.now() - clock.as_utc(last)).total_seconds() < every:
                continue  # metered recently; the next pass covers the gap, so nothing is lost
            self.p.meter(db, res)
            if res.reserved_cu_s > 0 or res.id in busy:
                continue
            proj = db.get(Project, res.project_id)
            need = res.current_cu * window
            try:
                self.p.admission.check(db, tenant=db.get(Tenant, res.tenant_id), project=proj, region=res.region,
                                       need_cu_s=need, what="continue", environment_id=res.environment_id)
                self.p.admission.reserve(db, res, need)
            except errors.ControlPlaneError as exc:
                # Reaching a cap stops new chargeable work (FIN-03). Data stays; export stays open.
                if self._submit(db, type="resource.suspend", key=f"cap:{res.id}:{res.state_changed_at.isoformat()}",
                                tenant_id=res.tenant_id, scope_id=res.project_id,
                                request={"reason": f"cap reached: {exc.message}"}, project_id=res.project_id,
                                workspace_id=res.workspace_id, resource_id=res.id):
                    n += 1
        return n

    def _idle(self, db) -> int:
        n = 0
        now = clock.now()
        busy = None
        for res in db.scalars(select(Resource).where(Resource.deleted_at.is_(None), Resource.state == "ready",
                                                     Resource.current_cu > 0)):
            if not self._mine(db, res.tenant_id):
                continue
            last = res.last_activity_at or res.state_changed_at
            if last > now - timedelta(seconds=MIN_IDLE_WINDOW_S):
                continue  # active within the shortest idle window any plan has: no lookups needed
            proj = db.get(Project, res.project_id)
            plan = project_plan(db, proj)
            may_suspend = plan.must_suspend_when_idle or res.spec.get("suspend_when_idle", True)
            window = int(proj.policy.get("idle_window_s", plan.idle_window_s))
            if busy is None:
                busy = self._in_flight(db)
            if not may_suspend or last > now - timedelta(seconds=window) or res.id in busy:
                continue
            if self._submit(db, type="resource.suspend", key=f"idle:{res.id}:{last.isoformat()}",
                            tenant_id=res.tenant_id, scope_id=res.project_id,
                            request={"reason": f"idle for {window}s; the next connection resumes it"},
                            project_id=res.project_id, workspace_id=res.workspace_id, resource_id=res.id):
                n += 1
        return n

    def _expire(self, db) -> int:
        n = 0
        now = clock.now()
        for res in db.scalars(select(Resource).where(Resource.deleted_at.is_(None), Resource.expires_at.is_not(None),
                                                     Resource.expires_at <= now, Resource.state != "deleting")):
            if not self._mine(db, res.tenant_id) or self._busy(db, res.id) or res.state in ("scaling", "resuming", "suspending"):
                continue
            if self._submit(db, type="resource.delete", key=f"expire:{res.id}", tenant_id=res.tenant_id,
                            scope_id=res.project_id or res.workspace_id, request={"reason": "expired"},
                            project_id=res.project_id, workspace_id=res.workspace_id, resource_id=res.id):
                from .states import transition

                transition(res, "deleting", "expired")
                n += 1
        return n

    def _backups(self, db, plans: dict | None = None, branches: list | None = None) -> int:
        """Automatic backups for every project database, no setup, interval by plan (DAT-01). The
        latest backups come from two aggregate queries, not one query per branch."""
        n = 0
        now = clock.now()
        plans = plans if plans is not None else self._plans(db)
        last_auto = dict(db.execute(select(Backup.resource_id, func.max(Backup.created_at))
                                    .where(Backup.kind == "automatic").group_by(Backup.resource_id)).all())
        last_any = dict(db.execute(select(Backup.resource_id, func.max(Backup.created_at))
                                   .where(Backup.deleted_at.is_(None), Backup.state.in_(("ready", "creating")))
                                   .group_by(Backup.resource_id)).all())
        last_ready = dict(db.execute(select(Backup.resource_id, func.max(Backup.created_at))
                                     .where(Backup.deleted_at.is_(None), Backup.state == "ready")
                                     .group_by(Backup.resource_id)).all())
        compute = branch_computes(db)
        due = []
        for br in (branches if branches is not None else self._branches(db)):
            adapter = self.p.registry.get(br.service)
            plan = plans.get(br.project_id)
            if plan is None or not adapter.manifest.backup_coverage or not self._mine(db, br.tenant_id):
                continue
            if (br.observed or {}).get("sealed"):
                continue  # a customer-key cutoff: nothing can be read until the key is back (CMP-02)
            needs_base = self._needs_pitr_base(br, last_any.get(br.id))
            last = last_auto.get(br.id)
            if last is not None and clock.as_utc(last) > now - timedelta(seconds=plan.backup_interval_s) \
                    and not needs_base:
                continue
            if not needs_base and self._unchanged_since_backup(br, compute.get(br.id), last_ready.get(br.id)):
                continue
            due.append((clock.as_utc(last) if last is not None else None, br, needs_base))
        # The longest-waiting first, and only so many a sweep: a fleet that all comes due at once (a
        # migration, an outage) is caught up over a few sweeps instead of flooding the store.
        due.sort(key=lambda d: (d[0] is not None, d[0] or now))
        for _, br, needs_base in due[:max(1, self.p.settings.backup_max_per_sweep)]:
            plan = plans[br.project_id]
            slot = int(now.timestamp() // plan.backup_interval_s)
            key = f"autobackup:{br.id}:{slot}"
            if needs_base:
                # One attempt an hour while the base is still needed: an earlier one that failed is
                # retried, and one still running is found by its key and left alone.
                slot = f"pitr-base:{br.observed['pitr_since']}:{int(now.timestamp() // 3600)}"
                key = f"pitrbase:{br.id}:{slot}"
            request = {"slot": slot, "resource_id": br.id}
            try:
                if find_replay(db, tenant_scope=br.tenant_id, scope_id=br.project_id, key=key,
                               type="backup.create", request=request):
                    continue
            except errors.IdempotencyMismatch:
                # Keys written before the request was hashed consistently: that backup exists.
                continue
            b = Backup(tenant_id=br.tenant_id, workspace_id=br.workspace_id, project_id=br.project_id,
                       resource_id=br.id, service=br.service, kind="automatic", region=br.region,
                       expires_at=now + timedelta(seconds=plan.backup_retention_s))
            db.add(b)
            db.flush()
            op = submit(db, SYSTEM, type="backup.create", tenant_id=br.tenant_id, scope_id=br.project_id,
                        request=request, params={"backup_id": b.id},  # the key covers request only
                        ttl_hours=self.p.settings.idempotency_ttl_hours, project_id=br.project_id,
                        workspace_id=br.workspace_id, resource_id=br.id, idempotency_key=key, trigger="schedule")
            b.operation_id = op.id
            n += 1
        return n

    def _pitr(self, db, plans: dict | None = None, branches: list | None = None) -> int:
        """DAT-02: branches on a plan with a point-in-time window journal their changes; others don't.
        Turned on after an upgrade, off after a downgrade."""
        plans = plans if plans is not None else self._plans(db)
        changed = 0
        for row in (branches if branches is not None else self._branches(db)):
            adapter = self.p.registry.get(row.service)
            plan = plans.get(row.project_id)
            if plan is None or not adapter.supports_pitr or not self._mine(db, row.tenant_id):
                continue
            want = plan.pitr_window_s > 0
            have = bool((row.observed or {}).get("pitr_since"))
            if want == have:
                continue
            br = db.get(Resource, row.id)  # only the few that change are loaded in full
            from .operations import W

            snap = W(db, Operation(id="op_pitr"), self.p).snapshot(br)
            try:
                out = adapter.enable_pitr(snap, on=want)
            except Exception:  # noqa: BLE001 - retried next pass
                log.exception("could not %s point-in-time journaling", "enable" if want else "disable")
                continue
            br.observed = {**br.observed, **out}
            changed += 1
        return changed

    def _keys(self, db) -> int:
        """CMP-02: ask each tenant's key service about its key; a refusal starts cutoff, acceptance
        after a refusal starts restore."""
        from .keys import check
        from .models import TenantKey

        n = 0
        for k in db.scalars(select(TenantKey).where(TenantKey.state.in_(("active", "revoked", "sealed")))):
            if not self._mine(db, k.tenant_id):
                continue
            try:
                wf = check(db, self.p, k)
            except Exception:  # noqa: BLE001 - one tenant's key service never stalls the pass
                log.exception("key check failed for %s", k.tenant_id)
                continue
            if wf and self._submit(db, type=wf, key=f"{wf}:{k.tenant_id}:{(k.refused_at or k.last_ok_at).isoformat()}",
                                   tenant_id=k.tenant_id, scope_id=k.tenant_id, request={"tenant_id": k.tenant_id},
                                   trigger="event"):
                n += 1
        return n

    @staticmethod
    def _unchanged_since_backup(br, compute, last_ready) -> bool:
        return unchanged_since_backup(getattr(br, "state_changed_at", None), compute, last_ready)

    @staticmethod
    def _needs_pitr_base(br: Resource, last_backup) -> bool:
        """A journaling branch needs a backup taken since journaling started, to replay onto. Every
        backup taken while journaling records its journal position, so the latest one decides."""
        since = br.observed.get("pitr_since")
        if not since:
            return False
        from datetime import datetime

        return last_backup is None or clock.as_utc(last_backup) < datetime.fromisoformat(since)

    def _prune_backups(self, db) -> None:
        now = clock.now()
        for b in db.scalars(select(Backup).where(Backup.deleted_at.is_(None), Backup.legal_hold.is_(False),
                                                 Backup.expires_at.is_not(None), Backup.expires_at <= now)):
            delete_backup(b, now)

    def _retention(self, db) -> None:
        """Logs and metric points past each plan's retention. One delete per retention period, for all
        the tenants it applies to, rather than one per tenant."""
        from .models import MetricPoint

        now = clock.now()
        by_keep: dict[int, list[str]] = {}
        for t in db.scalars(select(Tenant)):
            by_keep.setdefault(tenant_plan(t).log_retention_s, []).append(t.id)
        for keep, ids in by_keep.items():
            for i in range(0, len(ids), 1000):
                chunk = ids[i:i + 1000]
                db.execute(delete(LogEntry).where(LogEntry.tenant_id.in_(chunk),
                                                  LogEntry.created_at < now - timedelta(seconds=keep)))
                db.execute(delete(MetricPoint).where(MetricPoint.tenant_id.in_(chunk),
                                                     MetricPoint.minute < now - timedelta(seconds=max(keep, 86400))))

