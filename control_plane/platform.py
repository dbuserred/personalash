"""The services every API handler and workflow step shares."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy.orm import Session, sessionmaker

from . import clock
from .adapters.base import AdapterRegistry
from .capacity import Capacity
from .config import Settings
from .crypto import Signer, Vault
from .metering import Admission, Ledger
from .models import Resource
from .states import ACTIVE_COMPUTE


@dataclass
class Platform:
    settings: Settings
    sessions: sessionmaker
    registry: AdapterRegistry
    capacity: Capacity
    admission: Admission
    ledger: Ledger
    vault: Vault
    signer: Signer
    # Phase 1
    replicator: object | None = None
    directory: object | None = None
    gateway: object | None = None
    standby: bool = False
    writer_region: str = ""
    impaired: set = field(default_factory=set)  # dependencies currently impaired (HA-06)
    # Public free tier
    billing: object | None = None  # BillingProvider (FIN-04)
    notifier: object | None = None  # alert delivery (OBS-04)
    keyring: object | None = None  # customer-managed keys (CMP-02)
    # Extra readiness checks an engine passes before it is ready, by service: fn(db, platform,
    # resource) -> an error message, or None (Strata: EC's attached Teradata system).
    engine_checks: dict = field(default_factory=dict)

    def compute_unit(self, res: Resource) -> str:
        meters = self.registry.get(res.service).manifest.meters
        return next((u for u in meters if u.endswith("cu_s")), "compute.cu_s")

    def is_compute(self, res: Resource) -> bool:
        kind = self.registry.get(res.service).manifest.kinds.get(res.kind)
        return bool(kind and kind.compute)

    @staticmethod
    def _claim_metering(db: Session, res: Resource, until: datetime) -> bool:
        """Moves metered_until forward only if no other process has since it was read: the API (a
        load report, a connect) and the controller (its pass, its express lane) meter the same
        running computes. Both read the same metered_until and both billed the overlap (or, the
        same instant, collided on the usage event's id and failed the controller's pass)."""
        from sqlalchemy import inspect as _inspect, update

        state = _inspect(res)
        if not state.persistent:
            return True  # not in the store yet: nobody else can meter it
        db.flush()
        seen = res.metered_until  # after the flush: the value this transaction read or wrote
        cond = Resource.metered_until.is_(None) if seen is None else Resource.metered_until == seen
        done = db.execute(update(Resource).where(Resource.id == res.id, cond).values(metered_until=until)
                          .execution_options(synchronize_session=False)).rowcount
        if not done:
            db.expire(res, ["metered_until"])  # re-read what the other process wrote
            return False
        return True

    def meter(self, db: Session, res: Resource, until: datetime | None = None) -> float:
        """Meter compute from `metered_until` to `until`. Suspended resources accrue nothing."""
        until = until or clock.now()
        since = res.metered_until or res.state_changed_at
        qty = 0.0
        if res.current_cu > 0 and res.state in ACTIVE_COMPUTE and since and until > since:
            if not self._claim_metering(db, res, until):
                return 0.0  # another process metered it meanwhile: that interval is billed there
            qty = res.current_cu * (until - since).total_seconds()
            self.ledger.record(
                db, event_id=f"{res.id}:{since.timestamp():.3f}-{until.timestamp():.3f}",
                tenant_id=res.tenant_id, workspace_id=res.workspace_id, project_id=res.project_id,
                service=res.service, resource_id=res.id, operation_id=res.last_operation_id,
                unit=self.compute_unit(res), quantity=qty, region=res.region, isolation=res.isolation,
                occurred_at=until)
            res.metered_until = until  # what _claim_metering wrote
        else:
            self._advance_mark(db, res, until)
        return qty

    @staticmethod
    def _advance_mark(db: Session, res: Resource, until: datetime) -> None:
        """Moves metered_until to `until` only forward. Written back unconditionally, an earlier
        `until` (a pass on a pod whose clock is behind, a cut at an earlier time) moved the mark back,
        and the next meter billed the overlap a second time."""
        from sqlalchemy import inspect as _inspect, or_, update

        until = clock.as_utc(until)
        if not _inspect(res).persistent:
            if res.metered_until is None or clock.as_utc(res.metered_until) < until:
                res.metered_until = until
            return
        db.flush()
        db.execute(update(Resource).where(Resource.id == res.id,
                                          or_(Resource.metered_until.is_(None), Resource.metered_until < until))
                   .values(metered_until=until).execution_options(synchronize_session=False))
        db.expire(res, ["metered_until"])
