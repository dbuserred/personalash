"""Operator metrics in the Prometheus text format, at GET /metrics.

Everything here is read from the regional store, not from one process's memory, so any API pod
answers for the whole region and a scrape through the Service sees the same numbers as any other.
The one exception is cp_shared_limits_*: whether the answering process reaches Valkey (shared.py).
Nothing identifies a tenant: these are counts, ages and states. The endpoint needs its own token
(CP_METRICS_TOKEN); without one it does not exist.

Alert rules over these metrics, and the runbook for each, are in deploy/monitoring and
docs/runbooks.
"""
from __future__ import annotations

import threading
import time
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select

from . import clock

CACHE_S = 15.0  # several Prometheus servers, or a fast scrape, don't multiply the store's work
_cache: dict[str, tuple[float, str]] = {}
_lock = threading.Lock()


class _Out:
    def __init__(self):
        self.lines: list[str] = []
        self.declared: set[str] = set()

    def metric(self, name: str, type_: str, help_: str, value: float, /, **labels) -> None:
        if name not in self.declared:
            self.lines += [f"# HELP {name} {help_}", f"# TYPE {name} {type_}"]
            self.declared.add(name)
        lab = ",".join(f'{k}="{_esc(v)}"' for k, v in sorted(labels.items()))
        self.lines.append(f"{name}{{{lab}}} {_num(value)}" if lab else f"{name} {_num(value)}")

    def text(self) -> str:
        return "\n".join(self.lines) + "\n"


def _esc(v) -> str:
    return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _num(v: float) -> str:
    if v != v:  # NaN
        return "NaN"
    return repr(float(v)) if isinstance(v, float) else str(v)


def _ts(dt: datetime | None) -> float:
    return clock.as_utc(dt).timestamp() if dt else 0.0


def render(platform) -> str:
    key = platform.settings.region
    now = time.monotonic()
    with _lock:
        hit = _cache.get(key)
        if hit and now - hit[0] < CACHE_S:
            return hit[1]
    text = collect(platform)
    with _lock:
        _cache[key] = (now, text)
    return text


def collect(platform) -> str:
    from .models import (Backup, ControllerHeartbeat, Notification, NotificationChannel, Operation, Project,
                         RecoveryTest, Resource, SliCounter, Tenant, TenantKey, UsageOutbox)
    from .operations import TERMINAL_OPS
    from .rebuild import release_digest

    s = platform.settings
    out = _Out()
    now = clock.now()
    rep = platform.replicator
    role = "standby" if platform.standby else ("fenced" if rep is not None and rep.fenced else "writer")
    out.metric("cp_info", "gauge", "This control plane: region, role and release.", 1,
               region=s.region, role=role, release=release_digest()[:12])
    out.metric("cp_writer_fenced", "gauge", "1 when this control plane was fenced by a failover to its standby.",
               1 if role == "fenced" else 0)
    out.metric("cp_recovery_pair", "gauge", "1 when this region has a recovery pair (a replica store).",
               1 if s.replica_url else 0)
    # Shared limits (control_plane/shared.py): this API process's own view, the one number here
    # that isn't the region's.
    from . import shared

    sl = shared.status()
    out.metric("cp_shared_limits_fallback", "gauge",
               "1 while Valkey is configured but this API process can't reach it and uses its own limits.",
               1 if sl["mode"] == "fallback" else 0)
    out.metric("cp_shared_limits_fallbacks_total", "counter",
               "Calls this API process answered from its own limits because Valkey didn't answer.", sl["fallbacks"])

    with platform.sessions() as db:
        # -- availability (HA-01): month-to-date counters; rate() handles the monthly reset
        month = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        sli = {cls: (int(total), int(good)) for cls, total, good in db.execute(
            select(SliCounter.function_class, func.coalesce(func.sum(SliCounter.total), 0),
                   func.coalesce(func.sum(SliCounter.good), 0))
            .where(SliCounter.region == s.region, SliCounter.minute >= month)
            .group_by(SliCounter.function_class))}
        from .sli import targets

        tgt = targets(s)
        for cls in ("critical", "standard"):
            out.metric("cp_sli_target", "gauge",
                       "The published availability target for the class here (lower without a recovery pair).",
                       float(tgt[cls]), **{"class": cls})
            total, good = sli.get(cls, (0, 0))
            out.metric("cp_sli_requests_total", "counter",
                       "Management requests counted for availability, month to date (customer errors excluded).",
                       total, **{"class": cls})
            out.metric("cp_sli_good_requests_total", "counter",
                       "Of those, the requests that returned no server error within their latency target.",
                       good, **{"class": cls})

        # -- controllers
        beats = db.scalars(select(ControllerHeartbeat).where(ControllerHeartbeat.region == s.region)).all()
        for hb in beats:
            out.metric("cp_controller_last_pass_timestamp_seconds", "gauge",
                       "When this controller replica last finished a pass.", _ts(hb.last_pass_at),
                       replica=hb.replica, role=hb.role)
            out.metric("cp_controller_pass_seconds", "gauge", "How long its last pass took.", hb.last_pass_s,
                       replica=hb.replica)
            out.metric("cp_controller_pass_failures_total", "counter", "Passes that raised an error.",
                       hb.failures or 0, replica=hb.replica)
        out.metric("cp_controller_replicas_seen", "gauge", "Controller replicas that have ever reported here.",
                   len(beats))

        # -- operations
        active = dict(db.execute(select(Operation.state, func.count()).where(Operation.state.notin_(TERMINAL_OPS))
                                 .group_by(Operation.state)).all())
        for state in ("accepted", "running", "awaiting_approval", *sorted(set(active) - {"accepted", "running",
                                                                                          "awaiting_approval"})):
            out.metric("cp_operations", "gauge", "Operations not yet finished, by state.", active.get(state, 0),
                       state=state)
        oldest = db.scalar(select(func.min(Operation.created_at))
                           .where(Operation.state.in_(("accepted", "running"))))
        out.metric("cp_operation_oldest_active_age_seconds", "gauge",
                   "Age of the oldest accepted or running operation (0 when none). Awaiting approval is excluded.",
                   max(0.0, (now - clock.as_utc(oldest)).total_seconds()) if oldest else 0.0)
        # -- durable workflows: where active operations are, step by step
        step_states = {"running": 0, "waiting": 0, "error": 0, "retrying": 0}
        oldest_step = 0.0
        for steps, cur in db.execute(select(Operation.steps, Operation.current_step)
                                     .where(Operation.state.in_(("accepted", "running")))):
            if not steps or cur >= len(steps):
                continue
            st = steps[cur]
            if st.get("state") in step_states:
                step_states[st["state"]] += 1
            if st.get("started_at") and st.get("state") in ("running", "waiting", "error"):
                oldest_step = max(oldest_step, (now - clock.as_utc(datetime.fromisoformat(st["started_at"]))).total_seconds())
        for state, n in step_states.items():
            out.metric("cp_operation_steps", "gauge",
                       "The current step of each accepted or running operation, by state.", n, state=state)
        out.metric("cp_operation_step_oldest_age_seconds", "gauge",
                   "How long the longest-running current step of an active operation has been at it (0 when none).",
                   oldest_step)
        retried = db.scalar(select(func.count()).select_from(Operation).where(
            Operation.updated_at >= now - timedelta(days=1), Operation.result["retries"].isnot(None))) or 0
        out.metric("cp_operations_retried_24h", "gauge",
                   "Operations retried from a failed step in the last 24 hours (POST /operations/{id}:retry).",
                   retried)

        # -- engines (services) by state: the orchestrated engines' health
        engines = db.execute(select(Resource.service, Resource.state, func.count()).where(
            Resource.kind == "service", Resource.deleted_at.is_(None)).group_by(Resource.service, Resource.state)).all()
        seen = {(svc, st): n for svc, st, n in engines}
        for svc in sorted({svc for svc, _ in seen} | {"ec", "vector"}):
            for st in ("creating", "ready", "failed", "degraded"):
                out.metric("cp_engines", "gauge", "Engines (project services) by service and state.",
                           seen.get((svc, st), 0), service=svc, state=st)

        finished = dict(db.execute(select(Operation.state, func.count()).where(Operation.state.in_(TERMINAL_OPS))
                                   .group_by(Operation.state)).all())
        # A counter must never go down, or rate()/increase() read the drop as a reset and count every
        # failure again (CPOperationsFailing then fires). Retrying a failed operation moves it out of
        # "failed", so each failure it had before a retry is still counted here.
        finished["failed"] = finished.get("failed", 0) + sum(
            int((r or {}).get("retries", 0)) for r in db.scalars(
                select(Operation.result).where(Operation.result["retries"].isnot(None))))
        for state in TERMINAL_OPS:  # every outcome, zero included: an absent series can't alert
            out.metric("cp_operations_finished_total", "counter", "Operations finished, by outcome.",
                       finished.get(state, 0), state=state)

        # -- customer-managed keys (CMP-02)
        keys = dict(db.execute(select(TenantKey.state, func.count()).group_by(TenantKey.state)).all())
        for state in ("active", "revoked", "sealing", "sealed", "restoring", *sorted(set(keys) - {
                "active", "revoked", "sealing", "sealed", "restoring"})):
            out.metric("cp_customer_keys", "gauge", "Tenants' customer-managed keys, by state.", keys.get(state, 0),
                       state=state)

        # -- automatic backups (DAT-01): branches whose last backup is overdue
        overdue, branches = _backups_overdue(platform, db, now)
        out.metric("cp_branches_backed_up", "gauge", "Ready branches that automatic backups cover.", branches)
        out.metric("cp_backups_overdue", "gauge",
                   "Of those, branches with no backup in twice their plan's backup interval.", overdue)
        # A backup of a branch sealed at a customer-key cutoff can't be taken by design (CMP-02): the
        # customer withdrew the key. Counted apart, so it doesn't read as the platform's failure.
        # Only branches that still exist: a failed backup of a since-deleted branch (the canary's,
        # which lives for seconds) puts no restore at risk.
        failed = db.execute(select(Operation.failure_class, func.count()).select_from(Backup)
                            .join(Resource, Resource.id == Backup.resource_id)
                            .outerjoin(Operation, Operation.id == Backup.operation_id)
                            .where(Backup.state == "failed", Backup.created_at >= now - timedelta(days=1),
                                   Resource.deleted_at.is_(None))
                            .group_by(Operation.failure_class)).all()
        key_cutoff = sum(n for klass, n in failed if klass == "customer_key_unavailable")
        out.metric("cp_backups_failed_24h", "gauge", "Backups that failed in the last 24 hours.",
                   sum(n for _, n in failed) - key_cutoff)
        out.metric("cp_backups_key_unavailable_24h", "gauge",
                   "Backups not taken in the last 24 hours because the tenant's customer-managed key was "
                   "unavailable (by design).", key_cutoff)

        # -- notifications to customers (OBS-04) and usage held back (HA-06)
        for state, n in db.execute(select(Notification.state, func.count()).group_by(Notification.state)):
            out.metric("cp_notifications", "gauge", "Alert notifications to customers, by delivery state.", n,
                       state=state)
        # Given up (out of attempts) in the last 15 minutes, by channel kind: email always present, so
        # CPNotificationsFailing has a series to watch before the first failure.
        failed_recent = {"email": 0}
        for kind, n in db.execute(select(NotificationChannel.kind, func.count())
                                  .join(Notification, Notification.channel_id == NotificationChannel.id)
                                  .where(Notification.state == "failed",
                                         Notification.updated_at >= now - timedelta(minutes=15))
                                  .group_by(NotificationChannel.kind)):
            failed_recent[kind] = n
        for kind, n in sorted(failed_recent.items()):
            out.metric("cp_notifications_failed_recent", "gauge",
                       "Alert notifications given up as failed in the last 15 minutes, by channel kind.", n,
                       kind=kind)
        oldest_pending = db.scalar(select(func.min(Notification.created_at)).where(Notification.state == "pending"))
        out.metric("cp_notification_oldest_pending_age_seconds", "gauge",
                   "Age of the oldest undelivered notification (0 when none).",
                   (now - clock.as_utc(oldest_pending)).total_seconds() if oldest_pending else 0.0)
        out.metric("cp_usage_outbox", "gauge", "Usage events held while metering is impaired.",
                   db.scalar(select(func.count()).select_from(UsageOutbox)) or 0)

        # -- recovery drills (HA-09); the restore drill has metrics of its own, below
        from .drills import ENGINE_RESTORE, SCENARIOS

        for scenario, last in db.execute(select(RecoveryTest.scenario, func.max(RecoveryTest.started_at))
                                         .where(RecoveryTest.region == s.region, RecoveryTest.passed.is_(True),
                                                RecoveryTest.scenario.in_(SCENARIOS))
                                         .group_by(RecoveryTest.scenario)):
            out.metric("cp_drill_last_pass_timestamp_seconds", "gauge", "When each recovery drill last passed.",
                       _ts(last), scenario=scenario)

        # -- restore drills: the engine's real backups restored (docs/runbooks/restore-drills.md).
        # Absent until a drill has run; CPRestoreDrillStale then goes by the CronJob's age.
        restores = select(RecoveryTest).where(RecoveryTest.region == s.region,
                                              RecoveryTest.scenario == ENGINE_RESTORE)
        last_run = db.scalars(restores.order_by(RecoveryTest.started_at.desc())).first()
        if last_run is not None:
            last_ok = db.scalars(restores.where(RecoveryTest.passed.is_(True))
                                 .order_by(RecoveryTest.started_at.desc())).first()
            if last_ok is not None:
                out.metric("cp_restore_drill_last_success_timestamp", "gauge",
                           "When the newest passing restore drill finished.",
                           _ts(last_ok.started_at) + (last_ok.duration_s or 0.0))
            out.metric("cp_restore_drill_duration_seconds", "gauge",
                       "How long the newest restore drill took, from creating the cluster to verified (the RTO).",
                       last_run.duration_s or 0.0)
            out.metric("cp_restore_drill_last_run_success", "gauge",
                       "1 if the newest restore drill passed, else 0.", 1 if last_run.passed else 0)

        # -- the tenant isolation canary (control_plane/isolation_canary.py;
        # docs/runbooks/isolation-breach.md). Absent until a run has reported here;
        # CPIsolationCanaryStale then goes by the CronJob's age.
        from .isolation_canary import SCENARIO as ISOLATION

        iso = db.scalars(select(RecoveryTest).where(RecoveryTest.region == s.region, RecoveryTest.scenario == ISOLATION)
                         .order_by(RecoveryTest.started_at.desc())).first()
        if iso is not None:
            m, d = iso.measured or {}, iso.details or {}
            out.metric("cp_isolation_canary_last_run_timestamp", "gauge",
                       "When the newest isolation canary run finished (reported).", _ts(iso.started_at))
            out.metric("cp_isolation_canary_last_run_breaches", "gauge",
                       "Probes in the newest isolation canary run that reached the other tenant's data.",
                       len(d.get("breaches") or []))
            out.metric("cp_isolation_canary_breaches_total", "counter",
                       "Isolation canary probes that reached the other tenant's data, over every run recorded here.",
                       int(d.get("breaches_total") or 0))
            probes = m.get("probes") or {}
            out.metric("cp_isolation_canary_probes_inconclusive", "gauge",
                       "Probes in the newest run that couldn't tell (an error, or their surface's control failing).",
                       sum(1 for _, outcome in probes.values() if outcome == "inconclusive"))
            for key, (surface, outcome) in sorted(probes.items()):
                direction, probe = key.split(" ", 1)
                out.metric("cp_isolation_canary_probe_ok", "gauge",
                           "1 when the probe was refused in the newest run; 0 for a breach or an inconclusive probe.",
                           1 if outcome == "refused" else 0, probe=probe, direction=direction, surface=surface)
            for key, ok in sorted((m.get("positive_controls") or {}).items()):
                tenant, surface = key.split(" ", 1)
                out.metric("cp_isolation_canary_positive_control_ok", "gauge",
                           "1 when the canary tenant reached its own data on this surface in the newest run.",
                           1 if ok else 0, tenant=tenant, surface=surface)

        # -- Strata Cache (strata/cache; docs/runbooks/strata-cache.md). From the control plane's rows:
        # the cache's own numbers (memory, clients) come from its exporter (job strata-cache).
        from .models import StrataCache
        from .strata.cache.service import offered as cache_offered

        on = cache_offered(s)
        out.metric("cp_strata_cache_offered", "gauge", "1 when Strata Cache is offered (CP_STRATA_CACHE=on).",
                   1 if on else 0)
        by_state = dict(db.execute(select(StrataCache.acl_state, func.count()).group_by(StrataCache.acl_state)).all())
        for state in ("on", "over_quota", "off", "none"):
            out.metric("cp_strata_cache_projects", "gauge", "Projects with a cache, by their cache user's state.",
                       by_state.get(state, 0), state=state)
        out.metric("cp_strata_cache_used_bytes", "gauge", "Memory the projects' keys use, as last metered.",
                   db.scalar(select(func.coalesce(func.sum(StrataCache.used_bytes), 0))) or 0)
        out.metric("cp_strata_cache_errors", "gauge",
                   "Projects whose cache user the control plane couldn't bring to its desired state.",
                   db.scalar(select(func.count()).select_from(StrataCache)
                             .where(StrataCache.last_error.is_not(None))) or 0)
        oldest = db.scalar(select(func.min(StrataCache.measured_at)))
        out.metric("cp_strata_cache_meter_age_seconds", "gauge",
                   "Seconds since the least recently metered project's cache was measured (0: none, or not offered).",
                   max(0.0, (now - clock.as_utc(oldest)).total_seconds()) if (on and oldest is not None) else 0.0)

        # -- size (context for every other number)
        out.metric("cp_tenants", "gauge", "Tenants not deleted.",
                   db.scalar(select(func.count()).select_from(Tenant).where(Tenant.state != "deleted")) or 0)
        out.metric("cp_projects", "gauge", "Projects not deleted.",
                   db.scalar(select(func.count()).select_from(Project).where(Project.deleted_at.is_(None))) or 0)
        for kind, state, n in db.execute(select(Resource.kind, Resource.state, func.count())
                                         .where(Resource.deleted_at.is_(None), Resource.kind.in_(("endpoint", "branch")))
                                         .group_by(Resource.kind, Resource.state)):
            out.metric("cp_resources", "gauge", "Branches and endpoints, by state.", n, kind=kind, state=state)

    out.metric("cp_metrics_generated_timestamp_seconds", "gauge", "When these numbers were read.",
               now.astimezone(timezone.utc).timestamp())
    return out.text()


def _backups_overdue(platform, db, now: datetime) -> tuple[int, int]:
    """Branches automatic backups cover, and how many have had no backup (and no creation) within
    twice their plan's interval: the same rule the controller schedules by, with slack."""
    from .billing import effective
    from .models import Backup, Project, Resource, Tenant

    from .controller import GONE_TENANT_STATES, branch_computes, unchanged_since_backup

    plans = {pid: effective(pplan or tplan, paid) for pid, pplan, tplan, paid in db.execute(
        select(Project.id, Project.plan, Tenant.plan, Tenant.paid_opt_in)
        .join(Tenant, Tenant.id == Project.tenant_id)
        .where(Project.deleted_at.is_(None), Tenant.state.notin_(GONE_TENANT_STATES)))}
    last = dict(db.execute(select(Backup.resource_id, func.max(Backup.created_at))
                           .where(Backup.state == "ready", Backup.deleted_at.is_(None))
                           .group_by(Backup.resource_id)).all())
    compute = branch_computes(db)
    covered = overdue = 0
    for rid, pid, service, created, observed, changed in db.execute(
            select(Resource.id, Resource.project_id, Resource.service, Resource.created_at, Resource.observed,
                   Resource.state_changed_at)
            .where(Resource.deleted_at.is_(None), Resource.kind == "branch", Resource.state == "ready")):
        if (observed or {}).get("sealed"):
            continue  # sealed at a customer-key cutoff: it can't be backed up until the key is back
        plan = plans.get(pid)
        try:
            adapter = platform.registry.get(service)
        except Exception:  # noqa: BLE001 - an unknown service isn't backed up
            continue
        if plan is None or not adapter.manifest.backup_coverage:
            continue
        covered += 1
        if unchanged_since_backup(changed, compute.get(rid), last.get(rid)):
            continue  # idle since its last backup: nothing new to back up (the sweep skips it too)
        since = clock.as_utc(last.get(rid) or created)
        if (now - since).total_seconds() > 2 * plan.backup_interval_s:
            overdue += 1
    return overdue, covered
