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

    def meter(self, db: Session, res: Resource, until: datetime | None = None) -> float:
        """Meter compute from `metered_until` to `until`. Suspended resources accrue nothing."""
        until = until or clock.now()
        since = res.metered_until or res.state_changed_at
        qty = 0.0
        if res.current_cu > 0 and res.state in ACTIVE_COMPUTE and since and until > since:
            qty = res.current_cu * (until - since).total_seconds()
            self.ledger.record(
                db, event_id=f"{res.id}:{since.timestamp():.3f}-{until.timestamp():.3f}",
                tenant_id=res.tenant_id, workspace_id=res.workspace_id, project_id=res.project_id,
                service=res.service, resource_id=res.id, operation_id=res.last_operation_id,
                unit=self.compute_unit(res), quantity=qty, region=res.region, isolation=res.isolation,
                occurred_at=until)
        res.metered_until = until
        return qty
