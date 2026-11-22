"""Phase 1 platform surface: regional recovery, data-plane independence, safe change,
availability and drills."""
from __future__ import annotations

from fastapi import APIRouter, Request
from pydantic import BaseModel
from sqlalchemy import select

from .. import clock, errors
from ..authz import require_platform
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
    auth = request.headers.get("authorization", "")
    if not p.settings.admin_token or auth != f"Bearer {p.settings.admin_token}":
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
    request.app.state.controller._ensure_schedules()  # Tier 2 rebuilt from manifests
    if p.directory is not None:
        try:
            report["directory_tenants_moved"] = p.directory.fail_over(p.settings.region, body.served_by)
        except errors.ControlPlaneError:
            report["directory_tenants_moved"] = "pending: global directory unavailable"
    return report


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
