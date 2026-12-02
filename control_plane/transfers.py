"""Project transfer between tenants (PRJ-07), for example from a developer's personal tenant to
their company's.

An administrator of the source tenant offers the project; an administrator of the destination
accepts it into one of its workspaces. The move is one durable operation:

  1. cut and move (one transaction)
              running compute is metered up to a recorded instant T, under the source tenant;
              the project, its resources, secrets, backups, environments and settings change owner;
              compute admitted from T on is the destination's;
  2. revoke   the source tenant's access ends: project grants, data grants and project-bound
              service identities are removed, the publishable key and every endpoint password are
              replaced, and the data plane drops the old passwords;
  3. finish   the offer is completed and both tenants' audit logs record it.

Usage up to T stays on the source tenant's ledger; from T it is the destination's. Every interval
is metered once, so there is no gap and no duplicate.
"""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import select

from . import clock, errors
from .authz import SYSTEM, audit
from .models import (AlertRule, Backup, Credential, Delegation, Environment, Principal, Project, ProjectTransfer,
                     Resource, RoleBinding, Secret, Tenant, TelemetryExport)
from .operations import Step, W, workflow
from .states import ACTIVE_COMPUTE

OFFER_TTL_S = 7 * 24 * 3600


def view(x: ProjectTransfer) -> dict:
    return {"id": x.id, "project_id": x.project_id, "from_tenant_id": x.from_tenant_id,
            "to_tenant_id": x.to_tenant_id, "to_workspace_id": x.to_workspace_id, "state": x.state,
            "offered_by": x.offered_by, "accepted_by": x.accepted_by, "expires_at": x.expires_at.isoformat(),
            "transferred_at": x.transferred_at.isoformat() if x.transferred_at else None,
            "operation_id": x.operation_id, "result": x.result, "created_at": x.created_at.isoformat()}


def check_destination(db, platform, x: ProjectTransfer, proj: Project, dest: Tenant) -> None:
    """Everything the destination must allow, checked before anything moves."""
    from .limits import check, count_live, override
    from .metering import tenant_plan

    if dest.state != "ready":
        raise errors.Conflict(f"the destination tenant is {dest.state}", scope=dest.id)
    allowed = dest.policy.get("allowed_regions") or [dest.home_region]
    if proj.region not in allowed:
        raise errors.Forbidden(f"the destination tenant does not allow region {proj.region}", scope=dest.id,
                               next_step="Allow the region in the destination tenant's policy first.")
    plan = tenant_plan(dest)
    if proj.isolation not in plan.isolation:
        raise errors.Forbidden(f"the destination's {plan.name} plan does not offer {proj.isolation} isolation",
                               scope=dest.id)
    services = {r.service for r in db.scalars(select(Resource).where(
        Resource.project_id == proj.id, Resource.kind == "service", Resource.deleted_at.is_(None)))}
    missing = services - set(plan.services)
    if missing:
        raise errors.Forbidden(f"the destination's {plan.name} plan does not include {sorted(missing)}",
                               scope=dest.id)
    check(count_live(db, Project, Project.tenant_id == dest.id, Project.deleted_at.is_(None)),
          override(dest, "max_projects", plan.max_projects), name="projects", scope=f"tenant:{dest.id}",
          plan=plan.name)
    clash = db.scalars(select(Project.id).where(Project.tenant_id == dest.id, Project.uniq_key == proj.name)).first()
    if clash:
        raise errors.Conflict(f"the destination already has a project named {proj.name}", scope=dest.id,
                              next_step="Rename one of them, then accept again.")
    if proj.state not in ("ready", "suspended"):
        raise errors.Conflict(f"the project is {proj.state}", scope=proj.id,
                              next_step="Wait until the project is ready or suspended.")


# ---- workflow ------------------------------------------------------------------------------------------

def _x(w: W) -> ProjectTransfer:
    return w.db.get(ProjectTransfer, w.op.request["transfer_id"])


def _compute(w: W, proj_id: str) -> list[Resource]:
    return [r for r in w.db.scalars(select(Resource).where(Resource.project_id == proj_id,
                                                           Resource.deleted_at.is_(None)))
            if w.p.is_compute(r)]


def _cut_and_move(w: W):
    """One transaction, so nothing can meter the project between the cut and the change of owner."""
    out = _cut(w)
    _move(w)
    return out


def _cut(w: W):
    x = _x(w)
    if x.transferred_at is None:
        x.transferred_at = clock.now()
        x.state = "accepted"
    at: datetime = x.transferred_at
    proj = w.db.get(Project, x.project_id)
    if proj.tenant_id == x.from_tenant_id:
        for r in _compute(w, proj.id):
            if r.current_cu > 0 and r.state in ACTIVE_COMPUTE:
                w.p.meter(w.db, r, until=at)  # the source pays up to T, not a moment after
            w.p.admission.release(w.db, r)  # and its allowance is no longer held for this project
    return {"transferred_at": at.isoformat()}


def _move(w: W):
    from .metering import issue_allowances

    x = _x(w)
    proj = w.db.get(Project, x.project_id)
    if proj.tenant_id == x.to_tenant_id:
        return None  # already moved by an earlier attempt
    src, dst = x.from_tenant_id, x.to_tenant_id
    proj.tenant_id, proj.workspace_id = dst, x.to_workspace_id
    for r in w.db.scalars(select(Resource).where(Resource.project_id == proj.id)):
        r.tenant_id, r.workspace_id = dst, x.to_workspace_id
        refs = r.outputs.get("secret_refs")
        if refs:
            r.outputs = {**r.outputs, "secret_refs": {k: v.replace(f"/{src}/", f"/{dst}/") for k, v in refs.items()}}
    for sec in w.db.scalars(select(Secret).where(Secret.project_id == proj.id, Secret.tenant_id == src)):
        sec.tenant_id = dst
    for model in (Backup, Environment, AlertRule, TelemetryExport):
        for row in w.db.scalars(select(model).where(model.project_id == proj.id)):
            row.tenant_id = dst
            if hasattr(row, "workspace_id"):
                row.workspace_id = x.to_workspace_id
    for exp in w.db.scalars(select(TelemetryExport).where(TelemetryExport.project_id == proj.id)):
        if exp.headers_ref:
            sec = w.db.get(Secret, exp.headers_ref.split("/")[-1].split("#")[0])
            if sec is not None:
                sec.tenant_id = dst
    w.db.flush()
    issue_allowances(w.db, w.db.get(Tenant, dst), w.p.settings)
    # From T on, the destination admits and pays for the running compute.
    need = w.p.settings.admission_window_s
    for r in _compute(w, proj.id):
        if r.current_cu > 0 and r.state in ACTIVE_COMPUTE:
            w.p.admission.reserve(w.db, r, r.current_cu * need)
    return None


def _revoke(w: W):
    from .crypto import new_publishable_key
    from .workflows import _push_revocation

    x = _x(w)
    proj = w.db.get(Project, x.project_id)
    now = clock.now()
    resource_ids = list(w.db.scalars(select(Resource.id).where(Resource.project_id == proj.id)))
    removed = 0
    for rb in w.db.scalars(select(RoleBinding).where(RoleBinding.tenant_id == x.from_tenant_id)):
        if (rb.scope_type == "project" and rb.scope_id == proj.id) or \
                (rb.scope_type == "data_endpoint" and rb.scope_id in resource_ids):
            w.db.delete(rb)
            removed += 1
    disabled = 0
    for sp in w.db.scalars(select(Principal).where(Principal.project_id == proj.id,
                                                   Principal.tenant_id == x.from_tenant_id)):
        sp.status = "disabled"
        for c in w.db.scalars(select(Credential).where(Credential.principal_id == sp.id,
                                                       Credential.revoked_at.is_(None))):
            c.revoked_at = now
        disabled += 1
    for d in w.db.scalars(select(Delegation).where(Delegation.tenant_id == x.from_tenant_id,
                                                   Delegation.revoked_at.is_(None))):
        if proj.id in (d.scopes or []):
            rest = [s for s in d.scopes if s != proj.id]
            if rest:
                d.scopes = rest
            else:
                d.revoked_at = now
    if not x.result.get("publishable_key_replaced"):
        proj.publishable_key = new_publishable_key()
    rotated = list(x.result.get("rotated", []))
    for r in w.db.scalars(select(Resource).where(Resource.project_id == proj.id, Resource.deleted_at.is_(None))):
        if r.id in rotated or "password" not in r.outputs.get("secret_refs", {}):
            continue
        kind = w.adapter(r).manifest.kinds.get(r.kind)
        if kind is None or "rotate_credentials" not in kind.actions:
            continue
        _push_revocation(w, r)  # the data plane drops the old password before it changes
        w.apply(r, "rotate_credentials")
        rotated.append(r.id)
        w.emit("credentials.rotated", r)
    x.result = {**x.result, "publishable_key_replaced": True, "rotated": rotated, "grants_removed": removed,
                "service_identities_disabled": disabled}
    return None


def _finish(w: W):
    x = _x(w)
    proj = w.db.get(Project, x.project_id)
    x.state = "completed"
    for tid, role in ((x.from_tenant_id, "source"), (x.to_tenant_id, "destination")):
        audit(w.db, SYSTEM, "project.transfer.completed", tenant_id=tid, project_id=proj.id, operation_id=w.op.id,
              result="ok", transfer_id=x.id, role=role, transferred_at=x.transferred_at.isoformat(),
              from_tenant=x.from_tenant_id, to_tenant=x.to_tenant_id)
    w.log(f"project transferred from tenant {x.from_tenant_id} to {x.to_tenant_id} at "
          f"{x.transferred_at.isoformat()}")
    return {"project_id": proj.id, "transferred_at": x.transferred_at.isoformat()}


def _failed(w: W, exc: Exception):
    x = w.db.get(ProjectTransfer, w.op.request.get("transfer_id"))
    if x is not None and x.state != "completed":
        x.state = "failed"
        x.result = {**x.result, "error": str(exc)[:500]}


def withdraw_unstarted(db, op) -> None:
    """A transfer operation cancelled before the project moved ends its offer as `cancelled`, so the
    project is not held by an `accepted` offer forever and a new offer can be made."""
    x = db.get(ProjectTransfer, op.request.get("transfer_id"))
    if x is None or x.state != "accepted":
        return
    proj = db.get(Project, x.project_id)
    if proj is not None and proj.tenant_id != x.from_tenant_id:
        return  # it moved: the cancel cannot undo that
    x.state, x.transferred_at = "cancelled", None
    x.result = {**x.result, "cancelled": "the transfer operation was cancelled before the project moved"}


workflow("project.transfer_tenant", Step("cut_and_move", _cut_and_move), Step("revoke", _revoke),
         Step("finish", _finish), on_fail=_failed, on_cancel=lambda w: withdraw_unstarted(w.db, w.op))
