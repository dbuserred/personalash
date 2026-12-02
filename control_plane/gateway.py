"""The data-plane gateway: the connection layer in front of engine endpoints (HA-03, HA-04).

It never reads the control plane's stores. The control plane pushes it what it needs, ahead of
time:
  * endpoint credentials (as SHA-256) and state,
  * a revocation list, pushed synchronously: a revocation is not complete until the gateway has it,
  * allowances issued in advance per tenant, carved out of the tenant's regional allowance.

So while the regional control plane is impaired, running workloads keep accepting existing and
new connections, revocations accepted before the impairment cut affected sessions within the
published bound, and a suspended project can still resume from its allowance: a free project
never beyond it, a paid one by at most the published overrun bound. Usage incurred meanwhile is
reconciled once when the control plane returns.
"""
from __future__ import annotations

import hashlib
import math
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from pydantic import BaseModel, Field
from starlette.requests import Request  # resolved from module globals by the gateway app's routes

from . import clock, errors

REVOCATION_BOUND_S = 60  # HA-03 (proposed, pending Security approval)
PAID_OVERRUN_BOUND_CU_S = 1800.0  # HA-04: what a paid tenant may exceed its budget by before the next check
RESUME_WINDOW_S = 300  # allowance taken per offline resume


def sha(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


@dataclass
class EndpointView:
    endpoint_id: str
    tenant_id: str
    project_id: str
    workspace_id: str
    service: str
    region: str
    isolation: str
    user: str
    password_sha256: str
    state: str
    start_cu: float
    snapshot: object = None  # adapter Snapshots, for engine-level resume
    parent: object = None
    capacity_cu: float = 1.0
    # Its project is paused for inactivity (strata/inactivity.py): refused, never resumed offline.
    paused: bool = False


@dataclass
class TenantAllowance:
    tenant_id: str
    remaining_cu_s: float
    paid: bool
    overrun_used_cu_s: float = 0.0
    period: str = ""


@dataclass
class Session:
    id: str
    endpoint_id: str
    password_sha256: str
    opened_at: datetime


@dataclass
class Gateway:
    region: str
    registry: object  # adapter registry: engine-level actions, no control-plane store
    endpoints: dict[str, EndpointView] = field(default_factory=dict)
    revoked: dict[str, datetime] = field(default_factory=dict)
    allowances: dict[str, TenantAllowance] = field(default_factory=dict)
    sessions: dict[str, Session] = field(default_factory=dict)
    offline_resumed: dict[str, datetime] = field(default_factory=dict)
    pending_usage: list[dict] = field(default_factory=list)
    work: dict[str, tuple[str, str, float]] = field(default_factory=dict)  # work id -> (endpoint, class, cu)
    reachable: bool = True  # tests and drills cut the control plane -> gateway path
    cut_tenants: set = field(default_factory=set)  # CMP-02: tenants whose key is refused
    synced_at: datetime | None = None
    # When each project last had a connection accepted: handed to the control plane at each sync, as
    # the project's activity (strata/inactivity.py).
    activity: dict[str, datetime] = field(default_factory=dict)

    def __post_init__(self):
        self._lock = threading.RLock()

    # -- pushed by the control plane ---------------------------------------------------------------
    def apply_snapshot(self, endpoints: list[EndpointView], allowances: list[TenantAllowance],
                       cut_tenants: set | None = None) -> None:
        self._reachable()
        with self._lock:
            if cut_tenants is not None:
                self.cut_tenants = set(cut_tenants)  # a restarted gateway relearns them
            live = {e.endpoint_id: e for e in endpoints}
            for eid in list(self.endpoints):
                if eid not in live and eid not in self.offline_resumed:
                    self.endpoints.pop(eid)
            for e in endpoints:
                if e.endpoint_id in self.offline_resumed:
                    continue  # we resumed it offline; reconciliation tells the control plane first
                self.endpoints[e.endpoint_id] = e
            for a in allowances:
                cur = self.allowances.get(a.tenant_id)
                if cur is not None and cur.period == a.period:
                    a.overrun_used_cu_s = cur.overrun_used_cu_s
                self.allowances[a.tenant_id] = a
            self.synced_at = clock.now()

    def apply_changes(self, changed: list[EndpointView], removed: set, allowances: list[TenantAllowance],
                      cut_tenants: set | None = None) -> None:
        """An incremental sync: only the endpoints that changed or went away (apply_snapshot's
        rules for each), so a sync of a big fleet doesn't copy every endpoint each time."""
        self._reachable()
        with self._lock:
            if cut_tenants is not None:
                self.cut_tenants = set(cut_tenants)
            for eid in removed:
                if eid not in self.offline_resumed:
                    self.endpoints.pop(eid, None)
            for e in changed:
                if e.endpoint_id in self.offline_resumed:
                    continue
                self.endpoints[e.endpoint_id] = e
            for a in allowances:
                cur = self.allowances.get(a.tenant_id)
                if cur is not None and cur.period == a.period:
                    a.overrun_used_cu_s = cur.overrun_used_cu_s
                self.allowances[a.tenant_id] = a
            self.synced_at = clock.now()

    def revoke(self, password_hashes: list[str]) -> None:
        """Synchronous push. Raises if the gateway can't be reached: the caller must not treat
        the revocation as accepted until this returns."""
        self._reachable()
        with self._lock:
            for h in password_hashes:
                self.revoked[h] = clock.now()

    def cut_tenant(self, tenant_id: str) -> None:
        """CMP-02: synchronous push when a tenant's key is refused. Its sessions are dropped and new
        connections refused until the key is accepted again, control plane reachable or not."""
        self._reachable()
        with self._lock:
            self.cut_tenants.add(tenant_id)
            gone = {e for e, v in self.endpoints.items() if v.tenant_id == tenant_id}
            for sid in [s for s, sess in self.sessions.items() if sess.endpoint_id in gone]:
                self.sessions.pop(sid)

    def restore_tenant(self, tenant_id: str) -> None:
        self._reachable()
        with self._lock:
            self.cut_tenants.discard(tenant_id)

    def _reachable(self) -> None:
        if not self.reachable:
            raise errors.Unavailable("data-plane gateway unreachable", retry_after=5)

    # -- the data path -----------------------------------------------------------------------------
    def connect(self, endpoint_id: str, user: str, password: str) -> dict:
        h = sha(password)
        with self._lock:
            ep = self.endpoints.get(endpoint_id)
            if ep is None or ep.user != user or ep.password_sha256 != h or h in self.revoked:
                raise errors.Unauthorized("authentication failed")
            if ep.tenant_id in self.cut_tenants:
                from .keys import unavailable

                raise unavailable(ep.tenant_id)
            if ep.paused:
                from .strata.inactivity import PAUSED_MESSAGE

                raise errors.ProjectPaused(PAUSED_MESSAGE, scope=ep.project_id, auto_paused=True,
                                           next_step="Restore it from the Strata dashboard.")
            if ep.state == "suspended":
                self._resume_offline(ep)
            elif ep.state != "ready":
                raise errors.Unavailable(f"endpoint is {ep.state}", retry_after=1)
            s = Session(uuid.uuid4().hex, endpoint_id, h, clock.now())
            self.sessions[s.id] = s
            if ep.project_id:
                self.activity[ep.project_id] = s.opened_at
            return {"status": "ready", "session_id": s.id, "endpoint_id": endpoint_id}

    def _resume_offline(self, ep: EndpointView) -> None:
        """HA-04: resume against allowance issued before the impairment. Admission never waits on
        the control plane; a refusal allocates nothing."""
        al = self.allowances.get(ep.tenant_id)
        need = ep.start_cu * RESUME_WINDOW_S
        if al is None:
            raise errors.AdmissionDenied("no allowance issued for this tenant", scope=f"tenant:{ep.tenant_id}",
                                         next_step="Retry when the control plane is available.")
        headroom = al.remaining_cu_s + ((PAID_OVERRUN_BOUND_CU_S - al.overrun_used_cu_s) if al.paid else 0.0)
        if need > headroom:
            raise errors.AdmissionDenied(
                "resume refused: allowance issued for use during an impairment is exhausted",
                scope=f"tenant:{ep.tenant_id}/region:{self.region}",
                next_step="Resume becomes possible when the control plane recovers"
                          + ("." if al.paid else "; free plans never exceed their cap."),
                remaining_cu_s=round(al.remaining_cu_s, 3), requested_cu_s=need)
        from_allowance = min(need, al.remaining_cu_s)
        al.remaining_cu_s -= from_allowance
        al.overrun_used_cu_s += need - from_allowance
        adapter = self.registry.get(ep.service)
        from .adapters.base import ActionRequest

        req = ActionRequest(f"dp-resume:{ep.endpoint_id}:{int(clock.now().timestamp())}", "resume", ep.snapshot,
                            ep.parent, "free" if not al.paid else "payg", {})
        adapter.apply(req)  # engine-level: the gateway reaches the engine, not the control plane
        ep.state = "ready"
        self.offline_resumed[ep.endpoint_id] = clock.now()

    def take_activity(self) -> dict[str, datetime]:
        """The projects that had connections since the last call, and when the latest was."""
        with self._lock:
            out, self.activity = self.activity, {}
        return out

    def admit_work(self, endpoint_id: str, cls: str, cu: float) -> dict:
        """LIM-03: admit work against its class's reservation on this resource. Background classes
        never take serving's share, so one tenant's builds can't starve its own queries."""
        if not (isinstance(cu, (int, float)) and math.isfinite(cu) and cu > 0):
            raise errors.InvalidRequest("cu must be a positive number", next_step="Send the work's CU, > 0.")
        with self._lock:
            ep = self.endpoints.get(endpoint_id)
            if ep is None:
                raise errors.NotFound("not found")
            classes = self.registry.get(ep.service).manifest.workload_classes
            if cls not in classes:
                raise errors.InvalidRequest(f"unknown workload class '{cls}'", next_step=f"One of {sorted(classes)}.")
            used = {c: 0.0 for c in classes}
            for (eid, c, amount) in self.work.values():
                if eid == endpoint_id:
                    used[c] += amount
            capacity = ep.capacity_cu
            if cls == "serving":
                limit = capacity - sum(v for c, v in used.items() if c != "serving")
            else:
                limit = classes[cls] * capacity
            if used[cls] + cu > limit + 1e-9:
                raise errors.QuotaExceeded(
                    f"{cls} work limit reached on this resource ({used[cls]:g}+{cu:g} > {limit:g} CU)",
                    scope=f"endpoint:{endpoint_id}/class:{cls}", retry_after=5,
                    next_step=("Retry when current work finishes; serving keeps its reserved share."
                               if cls != "serving" else "Retry shortly, or raise max_cu."),
                    workload_class=cls, limit_cu=round(limit, 3), in_use_cu=round(used[cls], 3), retry_helps=True)
            wid = uuid.uuid4().hex
            self.work[wid] = (endpoint_id, cls, cu)
            return {"work_id": wid, "class": cls, "admitted_cu": cu, "class_limit_cu": round(limit, 3)}

    def finish_work(self, work_id: str) -> None:
        with self._lock:
            self.work.pop(work_id, None)

    def meter(self, until: datetime | None = None) -> None:
        """Account compute for endpoints resumed while the control plane was away."""
        until = until or clock.now()
        with self._lock:
            for eid, since in list(self.offline_resumed.items()):
                ep = self.endpoints.get(eid)
                if ep is None or until <= since:
                    continue
                qty = ep.start_cu * (until - since).total_seconds()
                self.pending_usage.append({
                    "event_id": f"dp:{eid}:{since.timestamp():.3f}-{until.timestamp():.3f}", "tenant_id": ep.tenant_id,
                    "workspace_id": ep.workspace_id, "project_id": ep.project_id, "service": ep.service,
                    "resource_id": eid, "unit": "compute.cu_s", "quantity": qty, "region": ep.region,
                    "isolation": ep.isolation, "occurred_at": until})
                self.offline_resumed[eid] = until

    def enforce(self) -> list[str]:
        """Close sessions whose credentials were revoked. Runs every few seconds, well inside the
        revocation bound; it never calls the control plane."""
        with self._lock:
            closed = [sid for sid, s in self.sessions.items() if s.password_sha256 in self.revoked]
            for sid in closed:
                self.sessions.pop(sid)
            return closed

    def drain(self) -> tuple[list[dict], dict[str, datetime]]:
        """Hand usage and offline resumes to the recovered control plane, once."""
        self._reachable()
        with self._lock:
            self.meter()
            usage, self.pending_usage = self.pending_usage, []
            resumed, self.offline_resumed = dict(self.offline_resumed), {}
            return usage, resumed

    def requeue(self, usage: list[dict], resumed: dict[str, datetime]) -> None:
        """Take back what drain() handed over when the control plane could not record it: the next
        reconciliation hands it over again (usage events are recorded once, by event ID)."""
        with self._lock:
            self.pending_usage = usage + self.pending_usage
            for eid, since in resumed.items():
                self.offline_resumed.setdefault(eid, since)

    def has_offline_work(self) -> bool:
        with self._lock:
            return bool(self.offline_resumed or self.pending_usage)


# ---- control-plane side ---------------------------------------------------------------------------------

def issue_slice(plan) -> float:
    """How much of a tenant's allowance the gateway holds for use during an impairment."""
    return 3600.0 if not plan.paid else 4 * 3600.0


_HASHES: dict[int, dict] = {}  # per platform: (tenant, secret ref with version) -> password hash
_VIEWS: dict[int, dict] = {}  # per platform: endpoint id -> (updated_at, EndpointView)
_MARKS: dict[int, dict] = {}  # per platform: when the last sync, and the last full one, read the store
# A change committed after a sync started can carry an updated_at from before it: each incremental
# sync reads this far back as well (and a full one runs every gateway_full_sync_every_s).
SYNC_LOOKBACK = timedelta(seconds=120)


def _prime(db, platform, cache: dict, endpoints: list) -> None:
    """Load the secrets not yet hashed in batches, not one query each."""
    from sqlalchemy import select

    from .models import Secret

    if not platform.vault.available:
        return  # read_secret below reports the impairment
    want = {}
    for r in endpoints:
        ref = r.outputs.get("secret_refs", {}).get("password")
        if ref and (r.tenant_id, ref) not in cache and r.state in ("ready", "suspended"):
            want[ref.split("/")[-1].split("#")[0]] = (r.tenant_id, ref)
    ids = list(want)
    for i in range(0, len(ids), 1000):
        for sec in db.scalars(select(Secret).where(Secret.id.in_(ids[i:i + 1000]))):
            tid, ref = want[sec.id]
            if sec.deleted_at is None and sec.tenant_id == tid:
                cache[(tid, ref)] = sha(platform.vault.decrypt_str(sec.value_enc))


def sync(platform) -> None:
    """Push endpoint state and allowances to the gateway. Runs on every controller pass."""
    from sqlalchemy import select

    from .crypto import read_secret
    from .metering import issue_allowances, period_of, tenant_plan
    from .models import Resource, Tenant
    from .operations import W
    from .workflows import start_cu

    gw = platform.gateway
    if gw is None:
        return
    with platform.sessions() as db:
        cache = _HASHES.setdefault(id(platform), {})
        views = _VIEWS.setdefault(id(platform), {})
        mark = _MARKS.setdefault(id(platform), {"since": None, "full_at": None})
        # Incremental: only endpoints changed since the last sync are loaded and rebuilt (at 100,000
        # endpoints a full rebuild costs seconds); unchanged views are reused. Which ones changed is
        # read from (kind, updated_at), with a look-back for transactions that committed late, and
        # every gateway_full_sync_every_s every endpoint is read again, as at the first sync.
        now = clock.now()
        every = platform.settings.gateway_full_sync_every_s
        full = (mark["since"] is None or every <= 0 or mark["full_at"] is None
                or (now - mark["full_at"]).total_seconds() >= every)
        live: dict[str, EndpointView] = {}
        changed = []
        if full:
            rows = db.execute(select(Resource.id, Resource.updated_at, Resource.state, Resource.deleted_at).where(
                Resource.deleted_at.is_(None), Resource.kind == "endpoint"))
        else:
            live = {rid: hit[1] for rid, hit in views.items()}
            rows = db.execute(select(Resource.id, Resource.updated_at, Resource.state, Resource.deleted_at).where(
                Resource.kind == "endpoint", Resource.updated_at >= mark["since"] - SYNC_LOOKBACK))
        for rid, upd, state, deleted in rows:
            if deleted is not None or state not in ("ready", "suspended"):
                live.pop(rid, None)
                continue
            hit = views.get(rid)
            if hit is not None and hit[0] == upd:
                live[rid] = hit[1]
            else:
                live.pop(rid, None)
                changed.append(rid)
        mark["since"] = now
        if full:
            mark["full_at"] = now
        endpoints = []
        for i in range(0, len(changed), 1000):
            endpoints.extend(db.scalars(select(Resource).where(Resource.id.in_(changed[i:i + 1000]))))
        _prime(db, platform, cache, endpoints)
        from .strata.inactivity import REFUSED, A as Activity

        paused_projects = set()
        pids = list({r.project_id for r in endpoints if r.project_id})
        for i in range(0, len(pids), 1000):
            paused_projects.update(db.scalars(select(Activity.project_id).where(
                Activity.project_id.in_(pids[i:i + 1000]), Activity.state.in_(REFUSED))))
        parent_ids = list({r.parent_id for r in endpoints if r.parent_id})
        parents = {}
        for i in range(0, len(parent_ids), 1000):
            parents.update({x.id: x for x in db.scalars(select(Resource).where(Resource.id.in_(parent_ids[i:i + 1000])))})
        rebuilt: list[EndpointView] = []
        for r in endpoints:
            ref = r.outputs.get("secret_refs", {}).get("password")
            if not ref:
                continue
            # The ref names the secret's version, so a rotation is a new key: unchanged secrets are not
            # decrypted again on every sync.
            hashed = cache.get((r.tenant_id, ref))
            if hashed is None:
                try:
                    hashed = sha(read_secret(db, platform.vault, ref, tenant_id=r.tenant_id))
                except errors.ControlPlaneError:
                    return  # secret store impaired: the gateway keeps its last pushed state (HA-06)
                cache[(r.tenant_id, ref)] = hashed
            w = W(db, None, platform)
            view = EndpointView(r.id, r.tenant_id, r.project_id, r.workspace_id, r.service, r.region, r.isolation,
                                r.outputs.get("user", ""), hashed, r.state, start_cu(r.spec), w.snapshot(r),
                                w.snapshot(parents.get(r.parent_id)) if r.parent_id else None,
                                max(r.current_cu, float(r.spec.get("max_cu", 1))),
                                paused=r.project_id in paused_projects)
            views[r.id] = (r.updated_at, view)
            live[r.id] = view
            rebuilt.append(view)
        removed = {k for k in views if k not in live}
        for rid in removed:
            views.pop(rid)
        # Each view is pushed as a copy: the gateway changes its own (an offline resume marks it ready).
        # A full sync pushes them all; an incremental one only what changed.
        import copy

        eps = [copy.copy(v) for v in (live.values() if full else rebuilt)]
        period = period_of(clock.now())
        allowances = []
        from .metering import AllowanceBook

        book = AllowanceBook(db, period)
        for t in db.scalars(select(Tenant).where(Tenant.state == "ready")):
            plan = tenant_plan(t)
            issue_allowances(db, t, platform.settings, period, book=book)
            al = book.row(db, t.id, t.home_region)
            held = dict(t.policy.get("dp_allowance") or {})
            prev = held.get("issued_cu_s", 0.0) if held.get("period") == period else 0.0
            free = al.granted_cu_s - al.consumed_cu_s - (al.reserved_cu_s - prev)
            target = max(0.0, min(issue_slice(plan), free))
            if abs(target - prev) > 1e-9 or held.get("period") != period:  # write only what changed
                al.reserved_cu_s += target - prev  # carved out, so the control plane can't spend it twice
                t.policy = {**t.policy, "dp_allowance": {"period": period, "issued_cu_s": target}}
            allowances.append(TenantAllowance(t.id, target, plan.paid, period=period))
        from .models import TenantKey

        cut = set(db.scalars(select(TenantKey.tenant_id).where(TenantKey.state.in_(("revoked", "sealing", "sealed",
                                                                                    "restoring")))))
        try:
            if full:
                gw.apply_snapshot(eps, allowances, cut)
            else:
                gw.apply_changes(eps, removed, allowances, cut)
        except errors.ControlPlaneError:
            db.rollback()
            return
        db.commit()
    _record_activity(platform, gw)


def _record_activity(platform, gw) -> None:
    """Connections the gateway accepted since the last sync are their projects' activity."""
    take = getattr(gw, "take_activity", None)
    seen = take() if take is not None else {}
    if not seen:
        return
    from .strata.inactivity import record

    try:
        with platform.sessions() as db:
            for pid, at in seen.items():
                record(db, pid, "postgres", at)
            db.commit()
    except Exception:  # noqa: BLE001 - bookkeeping: the next connection records it again
        import logging

        logging.getLogger(__name__).warning("recording the gateway's connections as activity failed", exc_info=True)


def reconcile(platform) -> dict:
    """After an impairment: record the gateway's usage once, and adopt its offline resumes. The
    controller calls it on each pass that finds the gateway reachable with any of either; what the
    control plane fails to record goes back to the gateway for the next pass."""
    gw = platform.gateway
    if gw is None:
        return {}
    usage, resumed = gw.drain()
    try:
        return _reconcile(platform, gw, usage, resumed)
    except BaseException:
        gw.requeue(usage, resumed)  # nothing was recorded: the next pass hands it over again
        raise


def _reconcile(platform, gw: Gateway, usage: list[dict], resumed: dict) -> dict:
    from .models import Resource, Tenant
    from .states import transition

    recorded = 0
    with platform.sessions() as db:
        from .metering import allowance_row, period_of

        for u in usage:
            if platform.ledger.record(db, **u):
                recorded += 1
                al = allowance_row(db, u["tenant_id"], u["region"], period_of(u["occurred_at"]))
                al.reserved_cu_s = max(0.0, al.reserved_cu_s - u["quantity"])  # issued slice -> consumed
            t = db.get(Tenant, u["tenant_id"])
            held = dict(t.policy.get("dp_allowance") or {})
            if held:
                held["issued_cu_s"] = max(0.0, held.get("issued_cu_s", 0.0) - u["quantity"])
                t.policy = {**t.policy, "dp_allowance": held}
        adopted = []
        for eid, since in resumed.items():
            r = db.get(Resource, eid)
            if r is None or r.state != "suspended":
                continue
            transition(r, "resuming", "resumed by the data plane during a control-plane impairment")
            platform.capacity.allocate(db, r, gw.endpoints[eid].start_cu,
                                       software_version=r.placement.get("software_version", ""), recovery=True)
            transition(r, "ready", "resumed by the data plane during a control-plane impairment")
            r.metered_until = clock.now()  # the gateway metered until now
            r.last_activity_at = clock.now()
            adopted.append(eid)
        db.commit()
    return {"usage_recorded": recorded, "usage_received": len(usage), "adopted_resumes": adopted}


class ConnectIn(BaseModel):
    endpoint_id: str
    user: str
    password: str


class WorkIn(BaseModel):
    endpoint_id: str
    workload_class: str
    cu: float = Field(gt=0, allow_inf_nan=False)  # negative work would free share that isn't free


def create_gateway_app(gw: Gateway, dataplane_token: str = ""):
    """The gateway as its own service: it has no route to the control plane's stores. /connect
    checks the endpoint's password; /work takes the data-plane credential (`dataplane_token`), and
    without one configured it admits nothing."""
    from fastapi import FastAPI
    from fastapi.responses import JSONResponse

    from .crypto import bearer_is

    app = FastAPI(title="Data-plane gateway")

    @app.exception_handler(errors.ControlPlaneError)
    async def _err(_, exc: errors.ControlPlaneError):
        return JSONResponse(exc.body(), status_code=exc.status_code)

    @app.post("/connect")
    def connect(body: ConnectIn):
        return gw.connect(body.endpoint_id, body.user, body.password)

    @app.post("/work")
    def work(body: WorkIn, request: Request):
        if not bearer_is(request, dataplane_token):
            raise errors.Unauthorized("data-plane credential required")
        return gw.admit_work(body.endpoint_id, body.workload_class, body.cu)

    @app.get("/health")
    def health():
        return {"region": gw.region, "endpoints": len(gw.endpoints), "sessions": len(gw.sessions),
                "synced_at": gw.synced_at.isoformat() if gw.synced_at else None}

    return app
