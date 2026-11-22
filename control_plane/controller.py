"""The regional controller loop: events and schedules start workflows (API-06), sweeps keep
desired state converged, and the engine runs operations."""
from __future__ import annotations

import logging
from datetime import timedelta
from pathlib import Path

from sqlalchemy import delete, func, select

from . import clock, errors
from .authz import SYSTEM
from .metering import cap_alerts, project_plan, rebalance, tenant_plan
from .models import Backup, Event, LogEntry, Operation, Project, Resource, Schedule, Tenant
from .operations import Engine, find_replay, release_stale_keys, submit
from .platform import Platform
from .states import ACTIVE_COMPUTE

log = logging.getLogger(__name__)
IN_FLIGHT = ("awaiting_approval", "accepted", "running")


class Controller:
    """`cells`: serve only these cells' tenants (HA-07). One controller per cell keeps a failure or
    bad change in one cell away from the others. `handles_global`: also run tenant-less work."""

    def __init__(self, platform: Platform, cells: set[str] | None = None, handles_global: bool = True):
        self.p = platform
        self.cells = cells
        self.handles_global = handles_global
        self.engine = Engine(platform.sessions, platform, cells=cells, handles_global=handles_global)
        self._last_tier2 = None
        self.on_pass = None  # e.g. flush SLI counters
        if not platform.standby:
            self._ensure_schedules()

    # -- public ----------------------------------------------------------------------------------
    def run_once(self) -> int:
        from .replication import Fenced

        rep = self.p.replicator
        if self.p.standby or (rep is not None and rep.fenced):
            return 0  # a standby or fenced control plane does no work
        try:
            n = self.dispatch_events()
            n += self.run_schedules()
            n += self.sweep()
            n += self.engine.run_once()
            self._deliver()
            self._ship()
            from .gateway import sync as sync_gateway

            sync_gateway(self.p)
            if self.on_pass:
                self.on_pass()
        except Fenced:
            return 0
        return n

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
        with self.p.sessions() as db:
            for adapter in self.p.registry.all():
                for trig in adapter.manifest.triggers:
                    if not trig.on.startswith("schedule:"):
                        continue
                    sid = f"{adapter.manifest.service}:{trig.workflow}"
                    if db.get(Schedule, sid) is None:
                        interval = int(trig.on.split(":", 1)[1])
                        db.add(Schedule(id=sid, workflow=trig.workflow, interval_s=interval,
                                        next_run_at=clock.now() + timedelta(seconds=interval)))
            db.commit()

    def run_schedules(self) -> int:
        if not self.handles_global:
            return 0
        n = 0
        now = clock.now()
        with self.p.sessions() as db:
            for sch in db.scalars(select(Schedule).where(Schedule.enabled.is_(True), Schedule.next_run_at <= now)):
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

    def sweep(self) -> int:
        n = 0
        with self.p.sessions() as db:
            n += self._meter_and_renew(db)
            n += self._idle(db)
            n += self._expire(db)
            self._pitr(db)
            n += self._backups(db)
            self._prune_backups(db)
            self._retention(db)
            release_stale_keys(db)
            self.p.ledger.drain_outbox(db)
            for t in db.scalars(select(Tenant).where(Tenant.state == "ready")):
                rebalance(db, t, self.p.settings)
                cap_alerts(db, t, self.p.settings)
            from .notify import evaluate_rules

            n += evaluate_rules(db, lambda tid: self._mine(db, tid))
            n += self._keys(db)
            db.commit()
        return n

    def _meter_and_renew(self, db) -> int:
        n = 0
        window = self.p.settings.admission_window_s
        for res in db.scalars(select(Resource).where(Resource.deleted_at.is_(None), Resource.current_cu > 0,
                                                     Resource.state.in_(tuple(ACTIVE_COMPUTE)))):
            if not self._mine(db, res.tenant_id):
                continue
            self.p.meter(db, res)
            if res.reserved_cu_s > 0 or self._busy(db, res.id):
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
        for res in db.scalars(select(Resource).where(Resource.deleted_at.is_(None), Resource.state == "ready",
                                                     Resource.current_cu > 0)):
            if not self._mine(db, res.tenant_id):
                continue
            proj = db.get(Project, res.project_id)
            plan = project_plan(db, proj)
            may_suspend = plan.must_suspend_when_idle or res.spec.get("suspend_when_idle", True)
            window = int(proj.policy.get("idle_window_s", plan.idle_window_s))
            last = res.last_activity_at or res.state_changed_at
            if not may_suspend or last > now - timedelta(seconds=window) or self._busy(db, res.id):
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

    def _backups(self, db) -> int:
        """Automatic backups for every project database, no setup, interval by plan (DAT-01)."""
        n = 0
        now = clock.now()
        for br in db.scalars(select(Resource).where(Resource.deleted_at.is_(None), Resource.kind == "branch",
                                                    Resource.state == "ready")):
            adapter = self.p.registry.get(br.service)
            if not adapter.manifest.backup_coverage or not self._mine(db, br.tenant_id):
                continue
            proj = db.get(Project, br.project_id)
            plan = project_plan(db, proj)
            last = db.scalar(select(func.max(Backup.created_at)).where(Backup.resource_id == br.id,
                                                                       Backup.kind == "automatic"))
            if last is not None and last > now - timedelta(seconds=plan.backup_interval_s) \
                    and not self._needs_pitr_base(db, br):
                continue
            slot = int(now.timestamp() // plan.backup_interval_s)
            key = f"autobackup:{br.id}:{slot}"
            if self._needs_pitr_base(db, br):
                slot = f"pitr-base:{br.observed['pitr_since']}"
                key = f"pitrbase:{br.id}:{br.observed['pitr_since']}"
            if find_replay(db, tenant_scope=br.tenant_id, scope_id=br.project_id, key=key,
                           type="backup.create", request={"slot": slot, "resource_id": br.id}):
                continue
            b = Backup(tenant_id=br.tenant_id, workspace_id=br.workspace_id, project_id=br.project_id,
                       resource_id=br.id, service=br.service, kind="automatic", region=br.region,
                       expires_at=now + timedelta(seconds=plan.backup_retention_s))
            db.add(b)
            db.flush()
            op = submit(db, SYSTEM, type="backup.create", tenant_id=br.tenant_id, scope_id=br.project_id,
                        request={"slot": slot, "resource_id": br.id, "backup_id": b.id},
                        ttl_hours=self.p.settings.idempotency_ttl_hours, project_id=br.project_id,
                        workspace_id=br.workspace_id, resource_id=br.id, idempotency_key=key, trigger="schedule")
            b.operation_id = op.id
            n += 1
        return n

    def _pitr(self, db) -> None:
        """DAT-02: branches on a plan with a point-in-time window journal their changes; others don't.
        Turned on after an upgrade, off after a downgrade."""
        for br in db.scalars(select(Resource).where(Resource.deleted_at.is_(None), Resource.kind == "branch",
                                                    Resource.state == "ready")):
            adapter = self.p.registry.get(br.service)
            if not adapter.supports_pitr or not self._mine(db, br.tenant_id):
                continue
            want = project_plan(db, db.get(Project, br.project_id)).pitr_window_s > 0
            have = bool(br.observed.get("pitr_since"))
            if want == have:
                continue
            from .operations import W

            snap = W(db, Operation(id="op_pitr"), self.p).snapshot(br)
            try:
                out = adapter.enable_pitr(snap, on=want)
            except Exception:  # noqa: BLE001 - retried next pass
                log.exception("could not %s point-in-time journaling", "enable" if want else "disable")
                continue
            br.observed = {**br.observed, **out}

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

    def _needs_pitr_base(self, db, br: Resource) -> bool:
        """A journaling branch needs a backup taken since journaling started, to replay onto."""
        since = br.observed.get("pitr_since")
        if not since:
            return False
        from datetime import datetime

        start = datetime.fromisoformat(since)
        for b in db.scalars(select(Backup).where(Backup.resource_id == br.id, Backup.deleted_at.is_(None),
                                                 Backup.state.in_(("ready", "creating")))):
            if b.state == "creating" or (b.artifact.get("pitr_point") and b.created_at >= start):
                return False
        return True

    def _prune_backups(self, db) -> None:
        now = clock.now()
        for b in db.scalars(select(Backup).where(Backup.deleted_at.is_(None), Backup.legal_hold.is_(False),
                                                 Backup.expires_at.is_not(None), Backup.expires_at <= now)):
            path = b.artifact.get("path")
            if path:
                Path(path).unlink(missing_ok=True)
            b.deleted_at, b.state = now, "deleted"

    def _retention(self, db) -> None:
        now = clock.now()
        for t in db.scalars(select(Tenant)):
            keep = tenant_plan(t).log_retention_s
            db.execute(delete(LogEntry).where(LogEntry.tenant_id == t.id,
                                              LogEntry.created_at < now - timedelta(seconds=keep)))
            from .models import MetricPoint

            db.execute(delete(MetricPoint).where(MetricPoint.tenant_id == t.id,
                                                 MetricPoint.minute < now - timedelta(seconds=max(keep, 86400))))

