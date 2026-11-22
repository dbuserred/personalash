"""Regional capacity in product units (SUB-01, SUB-07) and placement records (SUB-06).

Customers and engines ask for compute units (CU). Hosts exist only inside placement records and
are never returned by the public API. A share of each region's shared pool is held back for
recovery: new requests can never consume it, recovery operations can.
"""
from __future__ import annotations

import hashlib

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import clock, errors
from .config import Settings
from .models import Resource
from .states import ACTIVE_COMPUTE

HOST_CU = 100.0
HOLDING = tuple(ACTIVE_COMPUTE | {"resuming", "creating"})


class Capacity:
    def __init__(self, settings: Settings):
        self.total = float(settings.capacity_units)
        self.reserve = self.total * settings.recovery_reserve
        self.hosts = max(1, int(self.total // HOST_CU))

    def allocated(self, db: Session, region: str, exclude: str | None = None, host: str | None = None) -> float:
        stmt = select(func.coalesce(func.sum(Resource.current_cu), 0.0)).where(
            Resource.region == region, Resource.isolation == "shared", Resource.deleted_at.is_(None),
            Resource.state.in_(HOLDING), Resource.current_cu > 0)
        if exclude:
            stmt = stmt.where(Resource.id != exclude)
        total = float(db.scalar(stmt) or 0.0)
        if host is None:
            return total
        rows = db.scalars(select(Resource).where(Resource.region == region, Resource.isolation == "shared",
                                                 Resource.deleted_at.is_(None), Resource.state.in_(HOLDING),
                                                 Resource.current_cu > 0, Resource.id != (exclude or ""))).all()
        return sum(r.current_cu for r in rows if r.placement.get("host") == host)

    def available(self, db: Session, region: str, *, recovery: bool = False, exclude: str | None = None) -> float:
        free = self.total - self.allocated(db, region, exclude=exclude)
        return free if recovery else free - self.reserve

    def allocate(self, db: Session, res: Resource, cu: float, *, software_version: str,
                 recovery: bool = False, avoid_host: str | None = None) -> None:
        if res.isolation == "dedicated":
            host = "dh-" + hashlib.sha256(res.tenant_id.encode()).hexdigest()[:8]
        else:
            if cu > self.available(db, res.region, recovery=recovery, exclude=res.id):
                raise errors.CapacityExhausted(
                    f"no compliant shared capacity for {cu:g} CU in {res.region}", scope=res.region,
                    next_step="Retry in a few minutes, request a smaller size, or choose another region.",
                    retry_after=60)
            host = self._pick_host(db, res, avoid_host)
        res.current_cu = cu
        res.placement = {"region": res.region, "isolation": res.isolation, "cell": f"{res.region}-cell-1",
                         "host": host, "software_version": software_version,
                         "placed_at": clock.now().isoformat()}

    def _pick_host(self, db: Session, res: Resource, avoid: str | None) -> str:
        current = res.placement.get("host")
        if current and current != avoid:
            return current  # resume and resize keep their host when it is healthy
        loads = {f"h{i}": self.allocated(db, res.region, exclude=res.id, host=f"h{i}") for i in range(self.hosts)}
        loads.pop(avoid, None)
        return min(loads, key=lambda h: (loads[h], h))

    def release(self, res: Resource) -> None:
        res.current_cu = 0.0
