"""Regional capacity in product units (SUB-01, SUB-07), placement records (SUB-06), isolation
(SUB-02), priority classes (SUB-04), compute designs (SUB-08) and zones (HA-02, HA-11).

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
from .models import CellConfig, Project, Resource
from .states import ACTIVE_COMPUTE

HOST_CU = 100.0
HOLDING = tuple(ACTIVE_COMPUTE | {"resuming", "creating"})
ZONES = ("a", "b", "c")

# SUB-04: when shared capacity is under pressure, lower classes give way first, in this order.
PRIORITY_ORDER = ("background", "development", "standard", "production")
PRIORITY_DESCRIPTION = {
    "background": "analytics sessions, builds and maintenance",
    "development": "endpoints on non-main branches",
    "standard": "free-plan main endpoints",
    "production": "paid-plan main endpoints",
}

# SUB-08: compute designs behind the same product contract.
DESIGNS = {
    "substrate": {"description": "microVMs on shared hosts", "host_prefix": "h"},
    "dedicated-instances": {"description": "instances dedicated to one workload", "host_prefix": "di"},
}
DESIGN_CONFIG = "__compute_designs__"


def zone_of(region: str, host: str) -> str:
    try:
        idx = int(host.lstrip("abcdefghijklmnopqrstuvwxyz-"))
    except ValueError:
        idx = int(hashlib.sha256(host.encode()).hexdigest(), 16)
    return f"{region}{ZONES[idx % len(ZONES)]}"


def priority_of(db: Session, res: Resource) -> str:
    from .metering import project_plan

    if res.kind == "session":
        return "background"
    parent = db.get(Resource, res.parent_id) if res.parent_id else None
    if parent is not None and parent.kind == "branch" and parent.name != "main":
        return "development"
    proj = db.get(Project, res.project_id) if res.project_id else None
    if proj is not None and project_plan(db, proj).paid:
        return "production"
    return "standard"


def design_for(db: Session, res: Resource) -> str:
    row = db.get(CellConfig, DESIGN_CONFIG)
    return (row.config if row else {}).get(f"{res.service}/{res.kind}", "substrate")


class Capacity:
    def __init__(self, settings: Settings):
        self.total = float(settings.capacity_units)
        self.reserve = self.total * settings.recovery_reserve
        self.hosts = max(1, int(self.total // HOST_CU))
        self.lost_hosts: set[tuple[str, str]] = set()  # (region, host) currently failed

    def _holding(self, db: Session, region: str, exclude: str | None):
        stmt = select(Resource).where(Resource.region == region, Resource.isolation == "shared",
                                      Resource.deleted_at.is_(None), Resource.state.in_(HOLDING),
                                      Resource.current_cu > 0)
        if exclude:
            stmt = stmt.where(Resource.id != exclude)
        return list(db.scalars(stmt))

    def allocated(self, db: Session, region: str, exclude: str | None = None, host: str | None = None) -> float:
        if host is None:
            stmt = select(func.coalesce(func.sum(Resource.current_cu), 0.0)).where(
                Resource.region == region, Resource.isolation == "shared", Resource.deleted_at.is_(None),
                Resource.state.in_(HOLDING), Resource.current_cu > 0)
            if exclude:
                stmt = stmt.where(Resource.id != exclude)
            return float(db.scalar(stmt) or 0.0)
        return sum(r.current_cu for r in self._holding(db, region, exclude) if r.placement.get("host") == host)

    def available(self, db: Session, region: str, *, recovery: bool = False, exclude: str | None = None) -> float:
        lost = sum(1 for (r, _) in self.lost_hosts if r == region) * HOST_CU
        free = self.total - lost - self.allocated(db, region, exclude=exclude)
        return free if recovery else free - self.reserve

    def preemptable(self, db: Session, res: Resource, need: float) -> list[Resource]:
        """Lower-priority workloads that could give way, in the published order (SUB-04). Empty if
        even all of them would not make room."""
        mine = PRIORITY_ORDER.index(priority_of(db, res))
        candidates = [(PRIORITY_ORDER.index(priority_of(db, r)), r.last_activity_at or r.state_changed_at, r)
                      for r in self._holding(db, res.region, res.id) if r.state in ("ready", "degraded")]
        victims, freed = [], self.available(db, res.region, exclude=res.id)
        for rank, _, r in sorted(candidates, key=lambda x: (x[0], x[1])):
            if rank >= mine or freed >= need:
                break
            victims.append(r)
            freed += r.current_cu
        return victims if freed >= need else []

    def allocate(self, db: Session, res: Resource, cu: float, *, software_version: str,
                 recovery: bool = False, avoid_host: str | None = None, avoid_zone: str | None = None) -> None:
        design = design_for(db, res)
        if res.isolation == "dedicated":
            host = "dh-" + hashlib.sha256(res.tenant_id.encode()).hexdigest()[:8]
        else:
            if cu > self.available(db, res.region, recovery=recovery, exclude=res.id):
                raise errors.CapacityExhausted(
                    f"no compliant shared capacity for {cu:g} CU in {res.region}", scope=res.region,
                    next_step="Retry in a few minutes, request a smaller size, or choose another region.",
                    retry_after=60, priority_class=priority_of(db, res))
            host = self._pick_host(db, res, avoid_host, avoid_zone, design)
        res.current_cu = cu
        res.placement = {"region": res.region, "isolation": res.isolation, "cell": f"{res.region}-cell-1",
                         "zone": zone_of(res.region, host), "host": host, "compute_design": design,
                         "priority_class": priority_of(db, res), "software_version": software_version,
                         "placed_at": clock.now().isoformat()}

    def _pick_host(self, db: Session, res: Resource, avoid: str | None, avoid_zone: str | None, design: str) -> str:
        prefix = DESIGNS[design]["host_prefix"]
        current = res.placement.get("host")
        if current and current != avoid and current.startswith(prefix) and \
                (res.region, current) not in self.lost_hosts and zone_of(res.region, current) != avoid_zone:
            return current  # resume and resize keep their host when it is healthy
        hosts = [f"{prefix}{i}" for i in range(self.hosts)]
        hosts = [h for h in hosts if h != avoid and (res.region, h) not in self.lost_hosts
                 and zone_of(res.region, h) != avoid_zone]
        if not hosts:
            raise errors.CapacityExhausted("no healthy hosts", scope=res.region, retry_after=60)
        loads = dict.fromkeys(hosts, 0.0)  # every host's load from one read, not one read per host
        for r in self._holding(db, res.region, res.id):
            h = (r.placement or {}).get("host")
            if h in loads:
                loads[h] += r.current_cu
        return min(loads, key=lambda h: (loads[h], h))

    def release(self, res: Resource) -> None:
        res.current_cu = 0.0
