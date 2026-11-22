"""Converges desired resource state (the DB) with actual state (the provisioner).

Safe to run on several replicas: each resource is claimed with a time-bounded lease via a
conditional UPDATE, so only one worker acts on it at a time, and a crashed worker's lease
simply expires.
"""
from __future__ import annotations

import logging
import socket
import uuid
from datetime import timedelta

from sqlalchemy import or_, select, update
from sqlalchemy.orm import Session, sessionmaker

from .config import Settings
from .models import Resource, ResourceStatus, Tenant, TenantStatus, utcnow
from .provisioner import ProvisionError, Provisioner, ResourceSnapshot
from .services import audit

log = logging.getLogger(__name__)

ACTOR = "system:reconciler"
WORKABLE = (ResourceStatus.pending, ResourceStatus.provisioning, ResourceStatus.updating,
            ResourceStatus.deleting)


class Reconciler:
    def __init__(self, sessions: sessionmaker, provisioner: Provisioner, settings: Settings,
                 lease_seconds: float = 60.0, batch_size: int = 50) -> None:
        self.sessions = sessions
        self.provisioner = provisioner
        self.settings = settings
        self.lease = timedelta(seconds=lease_seconds)
        self.batch_size = batch_size
        self.worker_id = f"{socket.gethostname()}:{uuid.uuid4().hex[:8]}"

    # -- public ----------------------------------------------------------------

    def run_once(self) -> int:
        """One pass. Returns the number of resources acted on."""
        worked = 0
        for rid in self._due_resource_ids():
            if self._claim(rid):
                worked += 1
                self._reconcile(rid)
        self._finalize_tenants()
        return worked

    def run_until_idle(self, max_passes: int = 20) -> None:
        """Mostly for tests/CLI: keep going while there is immediately-due work."""
        for _ in range(max_passes):
            if self.run_once() == 0:
                return

    # -- internals ---------------------------------------------------------------

    def _due_resource_ids(self) -> list[str]:
        now = utcnow()
        with self.sessions() as db:
            stmt = (
                select(Resource.id)
                .join(Tenant, Tenant.id == Resource.tenant_id)
                .where(
                    Resource.status.in_(WORKABLE),
                    or_(Resource.next_attempt_at.is_(None), Resource.next_attempt_at <= now),
                    or_(Resource.lease_until.is_(None), Resource.lease_until < now),
                    # Suspended tenants are frozen, except for deletion.
                    or_(Tenant.status != TenantStatus.suspended,
                        Resource.status == ResourceStatus.deleting),
                )
                .order_by(Resource.updated_at)
                .limit(self.batch_size)
            )
            return list(db.scalars(stmt))

    def _claim(self, rid: str) -> bool:
        now = utcnow()
        with self.sessions() as db:
            result = db.execute(
                update(Resource)
                .where(Resource.id == rid,
                       or_(Resource.lease_until.is_(None), Resource.lease_until < now))
                .values(lease_owner=self.worker_id, lease_until=now + self.lease)
                .execution_options(synchronize_session=False)
            )
            db.commit()
            return result.rowcount == 1

    def _release(self, db: Session, res: Resource) -> None:
        res.lease_owner = None
        res.lease_until = None

    def _reconcile(self, rid: str) -> None:
        with self.sessions() as db:
            res = db.get(Resource, rid)
            if res is None or res.lease_owner != self.worker_id:
                return
            snap = ResourceSnapshot(res.id, res.tenant_id, res.name, res.kind, res.size,
                                    dict(res.spec), res.generation)
            deleting = res.status == ResourceStatus.deleting
            if not deleting and res.status == ResourceStatus.pending:
                res.status = ResourceStatus.provisioning
            db.commit()

        # Call the data plane outside any DB transaction.
        outputs = None
        failure: ProvisionError | Exception | None = None
        try:
            if deleting:
                self.provisioner.destroy(snap)
            else:
                outputs = self.provisioner.apply(snap)
        except Exception as exc:  # noqa: BLE001 - provisioner errors are data, not crashes
            failure = exc
            log.warning("reconcile %s failed: %s", rid, exc)

        with self.sessions() as db:
            res = db.get(Resource, rid)
            if res is None:
                return
            if failure is None:
                self._on_success(db, res, snap, deleting, outputs)
            else:
                self._on_failure(db, res, failure)
            db.commit()

    def _on_success(self, db: Session, res: Resource, snap: ResourceSnapshot, deleting: bool,
                    outputs: dict | None) -> None:
        if deleting:
            audit(db, ACTOR, "resource.deleted", res.tenant_id, res.id, name=res.name)
            db.delete(res)
            return
        self._release(db, res)
        res.attempts = 0
        res.next_attempt_at = None
        res.status_message = None
        res.outputs = outputs or {}
        res.observed_generation = snap.generation
        if res.status == ResourceStatus.deleting:
            return  # delete requested while we were applying; next pass destroys it
        if res.generation == snap.generation:
            res.status = ResourceStatus.ready
            audit(db, ACTOR, "resource.ready", res.tenant_id, res.id, generation=snap.generation)
        else:
            res.status = ResourceStatus.updating  # spec changed mid-flight; go again

    def _on_failure(self, db: Session, res: Resource, exc: Exception) -> None:
        self._release(db, res)
        res.attempts += 1
        res.status_message = str(exc)[:500]
        permanent = isinstance(exc, ProvisionError) and exc.permanent
        deleting = res.status == ResourceStatus.deleting
        # Deletes always keep retrying: giving up would leak infrastructure.
        if not deleting and (permanent or res.attempts >= self.settings.max_attempts):
            res.status = ResourceStatus.failed
            res.next_attempt_at = None
            audit(db, ACTOR, "resource.failed", res.tenant_id, res.id, error=res.status_message,
                  attempts=res.attempts)
            return
        delay = min(self.settings.backoff_base * (2 ** (res.attempts - 1)), 300.0)
        res.next_attempt_at = utcnow() + timedelta(seconds=delay)

    def _finalize_tenants(self) -> None:
        with self.sessions() as db:
            tenants = db.scalars(select(Tenant).where(Tenant.status == TenantStatus.deleting)).all()
            for t in tenants:
                # Catch resources that slipped in concurrently with the delete request.
                db.execute(
                    update(Resource)
                    .where(Resource.tenant_id == t.id, Resource.status != ResourceStatus.deleting)
                    .values(status=ResourceStatus.deleting, attempts=0, next_attempt_at=None)
                    .execution_options(synchronize_session=False)
                )
                remaining = db.scalar(select(Resource.id).where(Resource.tenant_id == t.id).limit(1))
                if remaining is None:
                    t.status = TenantStatus.deleted
                    audit(db, ACTOR, "tenant.deleted", t.id, t.id)
            db.commit()
