"""Phase 1 platform surface: regional recovery, data-plane independence, safe change,
availability and drills."""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field
from sqlalchemy import select

from .. import clock, errors
from ..authz import require_platform
from ..gateway import WorkIn  # one request shape, cu > 0, for both hosts of /work
from ..models import ReplicationWatermark, WriterLease
from ..tiers import published as published_tiers
from .deps import CTX, DB

router = APIRouter(prefix="/v1")


def _p(request: Request):
    return request.app.state.platform


# ---- regional recovery (HA-05, REC-01) ----------------------------------------------------------------

class PromoteIn(BaseModel):
    served_by: str


def _admin_token(request: Request) -> None:
    """The standby has no request path through get_ctx, so check the bootstrap credential here."""
    p = _p(request)
    from ..crypto import bearer_is

    if not bearer_is(request, p.settings.admin_token):
        raise errors.Forbidden("platform administrator required")


@router.post("/platform/failover:promote", tags=["platform"])
def promote(body: PromoteIn, request: Request):
    """Promote this standby to writer for its home region. Fences the old writer first."""
    from ..replication import promote as do_promote

    _admin_token(request)
    p = _p(request)
    if not p.standby:
        raise errors.Conflict("this control plane is already the writer", next_step="Nothing to do.")
    report = do_promote(p, body.served_by)
    from ..offboarding import enforce_tombstones

    report["tombstones"] = enforce_tombstones(p)
    request.app.state.controller._ensure_schedules()  # Tier 2 rebuilt from manifests
    if p.directory is not None:
        try:
            report["directory_tenants_moved"] = p.directory.fail_over(p.settings.region, body.served_by)
        except Exception as exc:  # noqa: BLE001 - the global layer is down (or unreachable)
            _keep_directory_move(p, body.served_by, exc)
            report["directory_tenants_moved"] = ("pending: global directory unavailable; each controller pass "
                                                 "retries the move until it is made")
    return report


def _keep_directory_move(p, served_by: str, exc: Exception) -> None:
    """Promotion has happened; only the directory is behind. Keep the move, for the controller to
    make once the directory is back (Controller._directory_moves)."""
    from ..models import DirectoryMove

    with p.sessions() as db:
        m = db.get(DirectoryMove, p.settings.region)
        if m is None:
            m = DirectoryMove(home_region=p.settings.region, to_region=served_by, attempts=0)
            db.add(m)
        m.to_region, m.requested_at = served_by, clock.now()
        m.attempts = (m.attempts or 0) + 1
        m.last_error = f"{exc.__class__.__name__}: {exc}"[:300]
        db.commit()


@router.get("/platform/regional-state", tags=["platform"])
def regional_state(request: Request, db: DB):
    _admin_token(request)
    p = _p(request)
    rep = p.replicator
    lease = None
    if rep is not None:
        with rep.replica.connect() as c:
            row = c.execute(select(WriterLease.__table__).where(
                WriterLease.home_region == p.settings.region)).mappings().first()
            lease = dict(row) if row else None
    else:
        row = db.get(WriterLease, p.settings.region)
        lease = {"home_region": row.home_region, "writer_region": row.writer_region, "epoch": row.epoch} if row else None
    now = clock.now()
    marks = {w.table_name: round((now - w.shipped_at).total_seconds(), 3)
             for w in db.scalars(select(ReplicationWatermark))}
    return {"region": p.settings.region, "recovery_region": p.settings.recovery_region or None,
            "role": "standby" if p.standby else ("fenced" if rep is not None and rep.fenced else "writer"),
            "writer_lease": {k: (v.isoformat() if hasattr(v, "isoformat") else v) for k, v in (lease or {}).items()},
            "has_recovery_pair": bool(p.settings.replica_url) or p.standby,
            "last_tier0_sync_ms": round(rep.last_sync_ms, 3) if rep else None,
            "shipping_lag_s": marks, "stores": published_tiers()}


@router.get("/directory/tenants/{key}", tags=["platform"])
def directory_lookup(key: str, request: Request, ctx: CTX):
    """Which regional control plane serves a tenant. Clients use it after a failover."""
    p = _p(request)
    if p.directory is None:
        raise errors.NotFound("no global directory configured")
    entry = p.directory.lookup(key)
    if not ctx.is_platform and ctx.tenant_id != entry["tenant_id"]:
        raise errors.NotFound("not found")
    return entry


__all__ = ["router", "require_platform"]


# ---- capacity (SUB-04, SUB-08) ---------------------------------------------------------------------------

class DesignMove(BaseModel):
    service: str
    kind: str
    design: str


@router.post("/platform/compute-designs:move", tags=["platform"])
def move_compute_design(body: DesignMove, request: Request, db: DB, ctx: CTX):
    """SUB-08: move a workload class between compute designs. API, project, endpoint and bill
    stay the same; only the internal placement changes."""
    from ..capacity import DESIGN_CONFIG, DESIGNS
    from ..models import CellConfig, Resource
    from ..states import ACTIVE_COMPUTE

    require_platform(ctx)
    if body.design not in DESIGNS:
        raise errors.InvalidRequest(f"unknown compute design {body.design}", next_step=f"One of {sorted(DESIGNS)}.")
    p = _p(request)
    row = db.get(CellConfig, DESIGN_CONFIG)
    if row is None:
        row = CellConfig(cell=DESIGN_CONFIG, version=0, config={})
        db.add(row)
    row.previous, row.config = dict(row.config), {**row.config, f"{body.service}/{body.kind}": body.design}
    row.version += 1
    db.flush()
    moved = []
    for r in db.scalars(select(Resource).where(Resource.service == body.service, Resource.kind == body.kind,
                                               Resource.deleted_at.is_(None), Resource.current_cu > 0,
                                               Resource.state.in_(tuple(ACTIVE_COMPUTE)))):
        p.meter(db, r)
        p.capacity.allocate(db, r, r.current_cu, software_version=r.placement.get("software_version", ""),
                            recovery=True)
        moved.append(r.id)
    db.commit()
    return {"workload_class": f"{body.service}/{body.kind}", "design": body.design, "moved": moved,
            "version": row.version}


@router.post("/dataplane/work", tags=["data-path"])
def admit_work(body: WorkIn, request: Request):
    """LIM-03 through the control-plane host; the gateway serves the same call on its own. Like
    the other data-plane routes it takes the data-plane credential: work admitted here holds an
    endpoint's class reservation, so anyone else could use up a tenant's share."""
    from ..crypto import dataplane_caller

    if not dataplane_caller(request):
        raise errors.Unauthorized("data-plane credential required")
    return _p(request).gateway.admit_work(body.endpoint_id, body.workload_class, body.cu)


# ---- degraded modes (HA-06) ------------------------------------------------------------------------------

class ImpairmentIn(BaseModel):
    dependency: str
    impaired: bool
    service: str | None = None  # for dependency == "engine"


def set_impairment(p, dependency: str, impaired: bool, service: str | None = None) -> list[str]:
    from ..degraded import DEPENDENCIES

    if dependency not in DEPENDENCIES:
        raise errors.InvalidRequest(f"unknown dependency {dependency}", next_step=f"One of {list(DEPENDENCIES)}.")
    key = f"engine:{service}" if dependency == "engine" else dependency
    (p.impaired.add if impaired else p.impaired.discard)(key)
    if dependency == "secrets":
        p.vault.available = not impaired
    elif dependency == "metering":
        p.ledger.impaired = impaired
    elif dependency == "global_directory" and p.directory is not None:
        p.directory.available = not impaired
    elif dependency == "recovery_store" and p.replicator is not None:
        p.replicator.available = not impaired
    return sorted(p.impaired)


@router.post("/platform/impairments", tags=["platform"])
def impair(body: ImpairmentIn, request: Request, ctx: CTX):
    """Impair a dependency (drills and tests). Behaviour follows the published degraded modes."""
    require_platform(ctx)
    return {"impaired": set_impairment(_p(request), body.dependency, body.impaired, body.service)}


@router.get("/platform/degraded-modes", tags=["platform"])
def degraded_modes(request: Request):
    from ..degraded import published

    return {"modes": published(), "impaired": sorted(_p(request).impaired)}


# ---- staged change (HA-07, HA-08) ----------------------------------------------------------------------

class RolloutIn(BaseModel):
    kind: str  # config | engine
    stages: list[list[str]]  # cells per stage, canary first
    config: dict | None = None  # kind=config
    service: str | None = None  # kind=engine
    to_version: str | None = None
    bake_s: int = 60


def _rollout_view(r) -> dict:
    return {"id": r.id, "kind": r.kind, "target": r.target, "state": r.state, "current_stage": r.current_stage,
            "stages": [{k: v for k, v in s.items() if k != "previous"} for s in r.stages], "history": r.history,
            "operation_id": r.operation_id}


@router.post("/platform/rollouts", status_code=202, tags=["platform"])
def start_rollout(body: RolloutIn, request: Request, db: DB, ctx: CTX):
    """Roll a change out in stages (canary cell first). Promotion stops automatically on failed
    health checks, and the stage it reached is rolled back."""
    from ..models import Rollout
    from ..operations import submit

    require_platform(ctx)
    p = _p(request)
    if body.kind not in ("config", "engine"):
        raise errors.InvalidRequest("kind must be config or engine")
    cells = {c for stage in body.stages for c in stage}
    if not body.stages or not cells <= set(p.settings.cells):
        raise errors.InvalidRequest(f"stages must name cells of this region {list(p.settings.cells)}")
    target = {"bake_s": body.bake_s}
    if body.kind == "config":
        if not body.config:
            raise errors.InvalidRequest("a config rollout needs config")
        target["config"] = body.config
    else:
        if not (body.service and body.to_version):
            raise errors.InvalidRequest("an engine rollout needs service and to_version")
        target.update(service=body.service, to_version=body.to_version)
    ro = Rollout(kind=body.kind, target=target, stages=[{"cells": s, "state": "pending"} for s in body.stages])
    db.add(ro)
    db.flush()
    op = submit(db, ctx, type="rollout.run", tenant_id=None, scope_id="platform", request={"rollout_id": ro.id},
                ttl_hours=p.settings.idempotency_ttl_hours, trigger="api")
    ro.operation_id = op.id
    db.commit()
    return _rollout_view(ro)


@router.get("/platform/rollouts/{rollout_id}", tags=["platform"])
def get_rollout(rollout_id: str, db: DB, ctx: CTX):
    from ..models import Rollout

    require_platform(ctx)
    r = db.get(Rollout, rollout_id)
    if r is None:
        raise errors.NotFound("not found")
    return _rollout_view(r)


# ---- availability (HA-01, HA-10) -------------------------------------------------------------------------

@router.get("/platform/availability", tags=["platform"])
def availability(request: Request, db: DB, ctx: CTX, month: str | None = None):
    """Measured availability per region and function class, with error budget (HA-01)."""
    from ..sli import report

    require_platform(ctx)
    request.app.state.sli.flush(db)
    db.commit()
    return report(db, _p(request).settings, month or clock.now().strftime("%Y-%m"))


@router.get("/tenants/{tenant_id}/availability", tags=["billing"])
def tenant_availability(tenant_id: str, request: Request, db: DB, ctx: CTX, month: str | None = None):
    """HA-10: the commitment that applies to this tenant's plan, and measured availability for its region."""
    from ..metering import tenant_plan
    from ..models import Tenant
    from ..sli import report

    t = db.get(Tenant, tenant_id)
    if t is None or (ctx.tenant_id != tenant_id and not ctx.is_platform):
        raise errors.NotFound("not found")
    if ctx.kind == "publishable":  # TM-ACCESS-1: it ships inside client apps; the plan isn't theirs to read
        raise errors.Forbidden("a publishable key cannot read the tenant's plan or availability", scope=tenant_id,
                               next_step="Use a member's credential.")
    request.app.state.sli.flush(db)
    db.commit()
    r = report(db, _p(request).settings, month or clock.now().strftime("%Y-%m"))
    return {"tenant_id": t.id, "plan": tenant_plan(t).name, "commitment": tenant_plan(t).availability,
            "region": r["region"], "month": r["month"],
            "measured": {cls: {"availability": v["availability"], "target": v["target"]} for cls, v in r["classes"].items()},
            "note": r["note"]}


# ---- recovery drills (HA-09) ------------------------------------------------------------------------------

class DrillIn(BaseModel):
    scenario: str


def _drill_view(r) -> dict:
    return {"id": r.id, "region": r.region, "scenario": r.scenario, "started_at": r.started_at.isoformat(),
            "duration_s": r.duration_s, "passed": r.passed, "targets": r.targets, "measured": r.measured,
            "details": r.details}


@router.post("/platform/drills", tags=["platform"])
def run_drill(body: DrillIn, request: Request, ctx: CTX):
    from ..drills import run_drill as go

    require_platform(ctx)
    return _drill_view(go(_p(request), body.scenario))


class RestoreDrillIn(BaseModel):
    passed: bool
    rto_s: float
    measured: dict = {}
    details: dict = {}


@router.post("/platform/restore-drills", tags=["platform"])
def restore_drill(body: RestoreDrillIn, request: Request, ctx: CTX):
    """A restore drill's result, as deploy/aws/k8s/restore_drill.py reports it: the engine's newest
    backup restored into a throwaway cluster, its canary checked, and the time that took (the RTO)."""
    import json

    from ..drills import record_restore

    require_platform(ctx)
    if body.rto_s < 0 or len(json.dumps(body.measured)) + len(json.dumps(body.details)) > 8000:
        raise errors.InvalidRequest("rto_s must not be negative, and measured and details must be small",
                                    next_step="Send the drill's own result (deploy/aws/k8s/restore_drill.py).")
    return _drill_view(record_restore(_p(request), body.passed, body.rto_s, body.measured, body.details))


class IsolationProbeIn(BaseModel):
    probe: str = Field(max_length=80)
    direction: str = Field(max_length=8)
    surface: str = Field(max_length=40)
    outcome: Literal["refused", "breach", "inconclusive"]


class IsolationControlIn(BaseModel):
    tenant: str = Field(max_length=8)
    surface: str = Field(max_length=40)
    ok: bool


class IsolationBreachIn(BaseModel):
    probe: str = Field(max_length=80)
    direction: str = Field(max_length=8)
    reason: str = Field(max_length=200)


class IsolationCanaryIn(BaseModel):
    passed: bool
    duration_s: float = Field(ge=0)
    engine: bool = True
    probes: list[IsolationProbeIn] = Field(max_length=500)
    positive_controls: list[IsolationControlIn] = Field(max_length=100)
    breaches: list[IsolationBreachIn] = Field(default_factory=list, max_length=500)


@router.post("/platform/isolation-canary", tags=["platform"])
def isolation_canary(body: IsolationCanaryIn, request: Request, ctx: CTX):
    """A tenant isolation canary run's result (control_plane/isolation_canary.py): every probe's
    outcome and each positive control. It becomes cp_isolation_canary_* on /metrics; any breach
    pages (CPIsolationBreach, docs/runbooks/isolation-breach.md)."""
    from ..drills import record_isolation_canary

    require_platform(ctx)
    rec = record_isolation_canary(_p(request), body.model_dump())
    return {"id": rec.id, "passed": rec.passed, "breaches": len(body.breaches),
            "breaches_total": rec.details.get("breaches_total", 0)}


@router.get("/platform/recovery-tests", tags=["platform"])
def recovery_tests(request: Request, db: DB, ctx: CTX):
    from ..drills import record
    from ..isolation_canary import SCENARIO
    from ..models import RecoveryTest

    require_platform(ctx)
    # The isolation canary records a run every five minutes: listed apart (cp_isolation_canary_*).
    rows = db.scalars(select(RecoveryTest).where(RecoveryTest.scenario != SCENARIO)
                      .order_by(RecoveryTest.started_at.desc()).limit(100))
    return {"record": record(db, _p(request).settings.region), "items": [_drill_view(r) for r in rows]}


# ---- offboarding (TEN-05, CX-10) ----------------------------------------------------------------------------

@router.get("/tenants/{tenant_id}/offboarding-plan", tags=["tenants"])
def offboarding_plan(tenant_id: str, db: DB, ctx: CTX):
    from ..authz import require_tenant_admin
    from ..models import Tenant
    from ..offboarding import plan

    t = db.get(Tenant, tenant_id)
    if t is None:
        raise errors.NotFound("not found")
    if not ctx.is_platform:
        require_tenant_admin(db, ctx, tenant_id, "tenant.offboarding_plan")
    return plan(db, t)


@router.get("/exports/{token}", tags=["tenants"])
def download_export(token: str, request: Request, db: DB):
    """Audit and usage export, reachable after offboarding revokes every credential (CX-10)."""
    from ..offboarding import read_export

    return read_export(_p(request), db, token)


# ---- residency and compliance (CMP-03, CMP-04) --------------------------------------------------------------

@router.get("/projects/{project_id}/residency", tags=["security"])
def project_residency(project_id: str, request: Request, db: DB, ctx: CTX):
    """Where this project's data, backups, logs and usage are kept, against its approved locations."""
    from ..authz import VIEWER, authorize
    from ..compliance import residency
    from .common import get_project

    p = get_project(db, project_id)
    authorize(db, ctx, "residency.read", VIEWER, tenant_id=p.tenant_id, workspace_id=p.workspace_id, project_id=p.id)
    return residency(db, _p(request).settings, p)


@router.get("/platform/compliance/controls", tags=["platform"])
def compliance_controls(ctx: CTX):
    from ..compliance import mapping

    require_platform(ctx)
    return {"frameworks": ["SOC 2 (2017 TSC)", "ISO/IEC 27001:2022 Annex A"], "controls": mapping()}


@router.get("/platform/compliance/evidence", tags=["platform"])
def compliance_evidence(db: DB, ctx: CTX, control: str | None = None):
    """Evidence for each control, collected from audit and operations records on request."""
    from ..compliance import evidence

    require_platform(ctx)
    return {"generated_at": clock.now().isoformat(), "items": evidence(db, control)}
