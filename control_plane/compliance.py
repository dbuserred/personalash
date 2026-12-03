"""Residency evidence (CMP-03) and the compliance control mapping (CMP-04).

Each control maps to SOC 2 Trust Services Criteria and ISO/IEC 27001:2022 Annex A, names the code
that implements it, and produces its evidence on request from audit and operations records. The
SOC 2 Type II observation period itself is calendar time and an auditor's work, not software.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from sqlalchemy import func, select

from .models import (AuditEvent, Backup, LedgerEntry, LogEntry, OperatorGrant, Project, RecoveryTest, Resource,
                     RoleBinding, Rollout, Secret, SigningKey)


# ---- residency (CMP-03) ------------------------------------------------------------------------------------

def residency(db, settings, project: Project) -> dict:
    approved = sorted({project.region, *( [settings.recovery_region] if settings.recovery_region else [])})
    data = sorted({r.region for r in db.scalars(select(Resource).where(Resource.project_id == project.id))})
    backups = sorted({b.region for b in db.scalars(select(Backup).where(Backup.project_id == project.id))})
    logs = sorted(set(db.scalars(select(LogEntry.region).where(LogEntry.project_id == project.id).distinct())))
    usage = sorted(set(db.scalars(select(LedgerEntry.region).where(LedgerEntry.project_id == project.id).distinct())))
    replicas = [settings.recovery_region] if settings.recovery_region else []
    evidence = {"data": data, "backups": backups, "logs": logs, "usage": usage, "control_plane_replicas": replicas}
    compliant = all(set(v) <= set(approved) for v in evidence.values())
    return {"project_id": project.id, "home_region": project.region, "approved_locations": approved,
            "kept_in": evidence, "compliant": compliant}


# ---- controls (CMP-04) ---------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Control:
    id: str
    title: str
    soc2: tuple[str, ...]
    iso27001: tuple[str, ...]
    implemented_by: tuple[str, ...]
    evidence: Callable


def _count(db, model, *conds) -> int:
    return int(db.scalar(select(func.count()).select_from(model).where(*conds)) or 0)


def _audit(db, *actions: str, limit: int = 20) -> list[dict]:
    rows = db.scalars(select(AuditEvent).where(AuditEvent.action.in_(actions))
                      .order_by(AuditEvent.id.desc()).limit(limit))
    return [{"id": e.id, "action": e.action, "tenant_id": e.tenant_id, "requester_id": e.requester_id,
             "decision": e.decision, "policy": e.policy, "at": e.created_at.isoformat()} for e in rows]


def _denials(db, limit: int = 5) -> list[dict]:
    rows = db.scalars(select(AuditEvent).where(AuditEvent.decision == "deny").order_by(AuditEvent.id.desc()).limit(limit))
    return [{"action": e.action, "policy": e.policy, "requester_id": e.requester_id, "at": e.created_at.isoformat()}
            for e in rows]


CONTROLS = (
    Control("CP-AC-1", "Management access is authorized per tenant, workspace, project and action; denials logged",
            ("CC6.1", "CC6.3"), ("A.5.15", "A.8.3"), ("control_plane/authz.py",),
            lambda db: {"role_bindings": _count(db, RoleBinding),
                        "denials_logged": _count(db, AuditEvent, AuditEvent.decision == "deny"),
                        "sample_denials": _denials(db)}),
    Control("CP-AC-2", "Access is removed promptly: member removal, key revocation, delegation revocation",
            ("CC6.2", "CC6.3"), ("A.5.18", "A.8.5"), ("control_plane/api/tenancy.py",),
            lambda db: {"events": _audit(db, "member.remove", "delegation.revoke", "token.create")}),
    Control("CP-AC-3", "Operator access is time-limited, scoped to one tenant and logged with a reason",
            ("CC6.1", "CC6.2"), ("A.8.2",), ("control_plane/api/projects.py: grant_operator",),
            lambda db: {"grants": [{"id": g.id, "tenant_id": g.tenant_id, "role": g.role, "reason": g.reason,
                                    "expires_at": g.expires_at.isoformat()} for g in db.scalars(select(OperatorGrant))]}),
    Control("CP-CR-1", "Secrets, signing keys and backups are encrypted at rest; signing keys rotate",
            ("CC6.1", "CC6.7"), ("A.8.24",), ("control_plane/crypto.py",),
            lambda db: {"secrets_encrypted": _count(db, Secret), "signing_keys": _count(db, SigningKey),
                        "rotated_or_revoked": _count(db, SigningKey, SigningKey.active.is_(False)),
                        "backups_encrypted": _count(db, Backup, Backup.encrypted.is_(True)),
                        "backups_unencrypted": _count(db, Backup, Backup.encrypted.is_(False))}),
    Control("CP-LG-1", "Every management change is audited with requester, decision, resource and result",
            ("CC7.2",), ("A.8.15", "A.8.16"), ("control_plane/authz.py: audit",),
            lambda db: {"audit_events": _count(db, AuditEvent), "latest": _audit(db, "project.create", "resource.create",
                                                                                   "service.enable", limit=5)}),
    Control("CP-CM-1", "Changes roll out in stages, stop on failed health checks and roll back",
            ("CC8.1",), ("A.8.32",), ("control_plane/workflows.py: rollout.run",),
            lambda db: {"rollouts": [{"id": r.id, "kind": r.kind, "state": r.state, "history": r.history}
                                     for r in db.scalars(select(Rollout).order_by(Rollout.created_at.desc()).limit(10))]}),
    Control("CP-BC-1", "Project data is backed up automatically by plan; restore is an audited operation",
            ("A1.2",), ("A.8.13",), ("control_plane/controller.py: _backups", "control_plane/workflows.py: backup.*"),
            lambda db: {"backups": _count(db, Backup), "restores": _audit(db, "backup.restore", "backup.restore.overwrite")}),
    Control("CP-BC-2", "Recovery is tested before launch and at least quarterly; results recorded against targets",
            ("A1.3", "CC7.5"), ("A.5.30",), ("control_plane/drills.py",),
            lambda db: {"tests": [{"scenario": r.scenario, "passed": r.passed, "at": r.started_at.isoformat()}
                                  for r in db.scalars(select(RecoveryTest).where(RecoveryTest.scenario != "isolation_canary")
                                                     .order_by(RecoveryTest.started_at.desc()).limit(20))]}),
    Control("CP-DL-1", "Deleted tenants and projects are tracked; backups deleted after retention unless on legal hold",
            ("C1.2", "P4.3"), ("A.8.10",), ("control_plane/offboarding.py", "control_plane/controller.py: _prune_backups"),
            lambda db: {"offboardings": _audit(db, "tenant.offboard", "tenant.offboard.completed"),
                        "backups_deleted": _count(db, Backup, Backup.deleted_at.is_not(None)),
                        "legal_holds": _count(db, Backup, Backup.legal_hold.is_(True))}),
    Control("CP-TI-1", "Tenants are isolated: cross-tenant access returns not-found and is logged as a denial",
            ("CC6.1", "CC6.6"), ("A.8.3", "A.8.22"), ("control_plane/authz.py", "control_plane/adapters/mercury.py"),
            lambda db: {"cross_tenant_denials": _count(db, AuditEvent, AuditEvent.policy == "tenant-boundary")}),
)


def mapping() -> list[dict]:
    return [{"id": c.id, "title": c.title, "soc2": list(c.soc2), "iso27001": list(c.iso27001),
             "implemented_by": list(c.implemented_by)} for c in CONTROLS]


def evidence(db, control_id: str | None = None) -> list[dict]:
    out = []
    for c in CONTROLS:
        if control_id and c.id != control_id:
            continue
        out.append({"control": c.id, "soc2": list(c.soc2), "iso27001": list(c.iso27001), "evidence": c.evidence(db)})
    return out
