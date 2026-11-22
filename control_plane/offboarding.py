"""Offboarding that stays offboarded (TEN-05, CX-10, DAT-05).

Before: list everything that depends on the tenant. During: revoke keys and delegations, delete
projects, export audit and usage to a link that keeps working after credentials are gone, release
snapshots to their retention, and record deletion tombstones in the global layer. After a
regional restore or rebuild: `enforce_tombstones` re-applies every recorded deletion, so a deleted
tenant or project can't come back with active credentials, routes, snapshots or billing.
"""
from __future__ import annotations

import json

from sqlalchemy import func, select, update

from . import clock, errors
from .models import (AuditEvent, Backup, Budget, Credential, Delegation, Operation, Principal, Project, Resource,
                     Tenant)

EXPORT_AUDIENCE = "cp-export"
EXPORT_TTL_S = 30 * 24 * 3600


def plan(db, tenant: Tenant) -> dict:
    """What offboarding will touch, listed before it starts."""
    def n(model, *conds):
        return int(db.scalar(select(func.count()).select_from(model).where(*conds)) or 0)

    projects = [{"id": p.id, "name": p.name, "region": p.region,
                 "services": sorted({r.service for r in db.scalars(select(Resource).where(
                     Resource.project_id == p.id, Resource.kind == "service", Resource.deleted_at.is_(None)))})}
                for p in db.scalars(select(Project).where(Project.tenant_id == tenant.id, Project.deleted_at.is_(None)))]
    return {
        "tenant_id": tenant.id,
        "projects": projects,
        "endpoints": n(Resource, Resource.tenant_id == tenant.id, Resource.kind == "endpoint", Resource.deleted_at.is_(None)),
        "workspace_resources": n(Resource, Resource.tenant_id == tenant.id, Resource.project_id.is_(None),
                                 Resource.deleted_at.is_(None)),
        "credentials": n(Credential, Credential.tenant_id == tenant.id, Credential.revoked_at.is_(None)),
        "delegations": n(Delegation, Delegation.tenant_id == tenant.id, Delegation.revoked_at.is_(None)),
        "backups": n(Backup, Backup.tenant_id == tenant.id, Backup.deleted_at.is_(None)),
        "backups_on_legal_hold": n(Backup, Backup.tenant_id == tenant.id, Backup.legal_hold.is_(True),
                                   Backup.deleted_at.is_(None)),
        "budgets": n(Budget, Budget.tenant_id == tenant.id),
        "operations_in_flight": n(Operation, Operation.tenant_id == tenant.id,
                                  Operation.state.in_(("accepted", "running", "awaiting_approval"))),
        "next_step": "POST /v1/tenants/{id}:offboard. Exports of audit and usage stay downloadable for 30 days.",
    }


def export_bundle(db, tenant_id: str) -> dict:
    from .metering import summary

    audit = [{"id": e.id, "action": e.action, "requester_id": e.requester_id, "on_behalf_of": e.on_behalf_of,
              "actor_id": e.actor_id, "resource_id": e.resource_id, "decision": e.decision, "result": e.result,
              "at": e.created_at.isoformat()}
             for e in db.scalars(select(AuditEvent).where(AuditEvent.tenant_id == tenant_id).order_by(AuditEvent.id))]
    return {"tenant_id": tenant_id, "generated_at": clock.now().isoformat(), "audit": audit,
            "usage": summary(db, tenant_id)}


def export_link(platform, db, tenant_id: str) -> str:
    token = platform.signer.sign(db, {"sub": tenant_id, "aud": EXPORT_AUDIENCE}, EXPORT_TTL_S)
    return f"/v1/exports/{token}"


def read_export(platform, db, token: str) -> dict:
    claims = platform.signer.verify(db, token, EXPORT_AUDIENCE)
    data = json.loads(json.dumps(export_bundle(db, claims["sub"]), default=str))
    return data


def enforce_tombstones(platform) -> dict:
    """Re-apply recorded deletions after a restore, rebuild or promotion."""
    from .crypto import new_publishable_key
    from .states import TERMINAL

    d = platform.directory
    if d is None:
        return {"enforced": 0, "note": "no global directory: deletion tombstones need the global layer"}
    try:
        tombs = d.deletions()
    except errors.ControlPlaneError:
        return {"enforced": 0, "note": "global directory unavailable; will retry"}
    now = clock.now()
    fixed = 0
    with platform.sessions() as db:
        for kind, id_, tenant_id in tombs:
            if kind == "tenant":
                t = db.get(Tenant, id_)
                if t is not None and t.state != TERMINAL:
                    t.state, t.state_reason, t.state_changed_at = TERMINAL, "deleted (tombstone re-applied)", now
                    fixed += 1
                db.execute(update(Credential).where(Credential.tenant_id == id_, Credential.revoked_at.is_(None))
                           .values(revoked_at=now))
                db.execute(update(Delegation).where(Delegation.tenant_id == id_, Delegation.revoked_at.is_(None))
                           .values(revoked_at=now))
                db.execute(update(Principal).where(Principal.tenant_id == id_).values(status="disabled"))
                project_ids = list(db.scalars(select(Project.id).where(Project.tenant_id == id_)))
            else:
                project_ids = [id_]
            for pid in project_ids:
                p = db.get(Project, pid)
                if p is None:
                    continue
                if p.deleted_at is None:
                    p.state, p.deleted_at, p.uniq_key = TERMINAL, now, None
                    p.publishable_key = new_publishable_key()  # no route answers to the old key
                    fixed += 1
                for r in db.scalars(select(Resource).where(Resource.project_id == pid, Resource.deleted_at.is_(None))):
                    r.state, r.deleted_at, r.uniq_key, r.current_cu = TERMINAL, now, None, 0.0
                    fixed += 1
        db.commit()
    return {"enforced": fixed, "tombstones": len(tombs)}
