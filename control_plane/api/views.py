"""Public representations. Placement, hosts and instance types never appear (SUB-01)."""
from __future__ import annotations

from sqlalchemy.orm import Session

from .. import clock
from ..metering import operation_actual, project_plan, tenant_plan
from ..models import Backup, Operation, Project, Resource, Tenant, Workspace


def _ts(dt):
    return dt.isoformat() if dt else None


def tenant_view(t: Tenant) -> dict:
    plan = tenant_plan(t)
    return {"id": t.id, "slug": t.slug, "name": t.name, "home_region": t.home_region, "plan": t.plan,
            "effective_plan": plan.name, "paid_opt_in": t.paid_opt_in, "state": t.state,
            "state_reason": t.state_reason, "verified": t.verified,
            "availability_commitment": plan.availability,
            "policy": {k: v for k, v in t.policy.items() if k != "limit_requests"},
            "onboarding_checks": t.onboarding_checks, "created_at": _ts(t.created_at)}


def workspace_view(w: Workspace) -> dict:
    return {"id": w.id, "tenant_id": w.tenant_id, "name": w.name, "owner_id": w.owner_id,
            "is_default": w.is_default, "created_at": _ts(w.created_at)}


def project_view(db: Session, p: Project) -> dict:
    plan = project_plan(db, p)
    v = {"id": p.id, "tenant_id": p.tenant_id, "workspace_id": p.workspace_id, "name": p.name, "region": p.region,
         "isolation": p.isolation, "plan": plan.name, "state": p.state, "state_reason": p.state_reason,
         "state_changed_at": _ts(p.state_changed_at), "publishable_key": p.publishable_key,
         "regulated": p.regulated, "availability_commitment": plan.availability,
         "policy": p.policy, "template": p.template or None,
         "created_at": _ts(p.created_at), "updated_at": _ts(p.updated_at)}
    if p.state == "suspended":
        # CX-08: suspended, why, and that the next connection resumes it.
        v["suspension"] = {"reason": p.state_reason, "since": _ts(p.state_changed_at),
                           "resumes_on_next_connection": not (p.state_reason or "").startswith("cap"),
                           "next_step": ("Connect to an endpoint or call :resume." if not (p.state_reason or "").startswith("cap")
                                         else "Compute cap reached: opt in to paid use or wait for the next period. "
                                              "Data export remains available.")}
    from ..strata.inactivity import paused_error, view as auto_pause_view

    settings = db.info.get("platform_settings")
    if settings is None:
        from ..config import Settings

        settings = Settings()
    v["auto_pause"] = auto_pause_view(db, p, settings)  # inactive Free projects are paused (Strata)
    if v["auto_pause"]["state"] in ("pausing", "paused", "restoring", "expired") and "suspension" in v:
        from ..models import StrataProjectActivity

        row = db.get(StrataProjectActivity, p.id)
        err = paused_error(row)
        v["suspension"].update(resumes_on_next_connection=False, paused_for_inactivity=True,
                               next_step=err.next_step)
    return v



def resource_view(r: Resource) -> dict:
    now = clock.now()
    outputs = {k: v for k, v in r.outputs.items()}
    v = {"id": r.id, "tenant_id": r.tenant_id, "workspace_id": r.workspace_id, "project_id": r.project_id,
         "parent_id": r.parent_id, "service": r.service, "kind": r.kind, "name": r.name,
         "state": r.state, "state_reason": r.state_reason, "state_changed_at": _ts(r.state_changed_at),
         # API-08: requested and observed side by side, with how fresh the observation is (CX-04).
         "requested": r.spec, "observed": r.observed, "observed_at": _ts(r.observed_at),
         "observed_age_s": round((now - r.observed_at).total_seconds(), 3) if r.observed_at else None,
         "generation": r.generation, "observed_generation": r.observed_generation,
         "change_in_flight": r.generation != r.observed_generation,
         "region": r.region, "isolation": r.isolation, "environment_id": r.environment_id, "outputs": outputs,
         "expires_at": _ts(r.expires_at), "created_at": _ts(r.created_at), "updated_at": _ts(r.updated_at),
         "deleted_at": _ts(r.deleted_at)}
    if r.kind in ("endpoint", "session"):
        v["capacity"] = {"min_cu": r.spec.get("min_cu", 0), "max_cu": r.spec.get("max_cu", 1),
                         "current_cu": r.current_cu, "suspend_when_idle": r.spec.get("suspend_when_idle", True)}
    if r.state == "suspended":
        v["suspension"] = {"reason": r.state_reason, "resumes_on_next_connection":
                           not (r.state_reason or "").startswith("cap")}
    return v


def operation_view(db: Session, op: Operation, replayed: bool = False) -> dict:
    v = {"id": op.id, "type": op.type, "state": op.state, "progress": op.progress,
         "steps": [{"name": s["name"], "state": s["state"], "attempts": s["attempts"],
                    **({"waiting_for": s["waiting_for"]} if s.get("state") == "waiting" and s.get("waiting_for") else {}),
                    **({"last_error": s["last_error"]} if s.get("state") in ("error", "retrying") or
                       (op.state == "failed" and i == op.current_step) else {}),
                    **({"started_at": s["started_at"]} if s.get("started_at") else {}),
                    **({"finished_at": s["finished_at"]} if s.get("finished_at") else {})}
                   for i, s in enumerate(op.steps)],
         # The step a customer is waiting on: running, waiting, or where a failed operation stopped.
         "pending_step": (op.steps[op.current_step]["name"]
                          if op.state not in ("succeeded", "cancelled") and op.current_step < len(op.steps) else None),
         "tenant_id": op.tenant_id, "workspace_id": op.workspace_id, "project_id": op.project_id,
         "resource_id": op.resource_id, "trigger": op.trigger, "requester_id": op.requester_id,
         "on_behalf_of": op.on_behalf_of, "actor_id": op.actor_id, "delegation_id": op.delegation_id,
         "client": op.client, "correlation_id": op.correlation_id, "idempotency_key": op.idempotency_key,
         "failure": ({"class": op.failure_class, "reason": op.failure_reason, "next_step": op.next_step}
                     if op.state in ("failed", "cancelled") else None),
         "result": op.result, "estimate": op.estimate or None,
         "actual": operation_actual(db, op.id) if op.estimate else None,
         "created_at": _ts(op.created_at), "updated_at": _ts(op.updated_at), "finished_at": _ts(op.finished_at)}
    if op.estimate:
        v["actual"]["reconciled"] = op.state in ("succeeded", "failed", "cancelled")
    return v


def mutation(db: Session, op: Operation, replayed: bool, **objects) -> dict:
    body = {"operation": operation_view(db, op), "replayed": replayed, **objects}
    if replayed:
        # CX-03: a retry that returns an existing operation says so.
        body["message"] = (f"This request was already accepted as operation {op.id}; no new work started.")
    return body


def backup_view(b: Backup) -> dict:
    return {"id": b.id, "project_id": b.project_id, "resource_id": b.resource_id, "service": b.service,
            "kind": b.kind, "state": b.state, "region": b.region, "size_bytes": b.size_bytes,
            "encrypted": b.encrypted, "legal_hold": b.legal_hold, "expires_at": _ts(b.expires_at),
            "created_at": _ts(b.created_at), "deleted_at": _ts(b.deleted_at)}
