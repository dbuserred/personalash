"""Project environments (PRJ-06).

An environment is a branch with its own endpoints, secrets, service identities and limits. Every
project starts with `production` (its main branch and endpoint); `development`, `staging` or
previews are added beside it, copied from another environment's data or empty.

Separation holds on both paths:
  * data path: each environment's endpoints have their own database roles and passwords and may
    reach only their own branch, so a development credential cannot connect to production;
  * management path: a service identity bound to an environment sees and changes only that
    environment's resources and secrets (authz.ENV_ACTIONS, api.common.get_resource).

Usage carries the environment it was used in, so each environment's usage is reported apart.
"""
from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import clock, errors
from .models import Environment, LedgerEntry, Project, Resource, Secret
from .operations import Step, W, workflow

TIERS = ("development", "staging", "preview", "production")
DEFAULT = "production"


def branch_name(env_name: str) -> str:
    return f"env-{env_name}"[:63]


def ensure_default(db: Session, proj: Project) -> Environment | None:
    """The project's main branch and endpoint are its production environment."""
    env = db.scalars(select(Environment).where(Environment.project_id == proj.id,
                                               Environment.uniq_key == DEFAULT)).first()
    if env is not None:
        return env
    br = db.scalars(select(Resource).where(Resource.project_id == proj.id, Resource.kind == "branch",
                                           Resource.name == "main", Resource.service == "mercury",
                                           Resource.deleted_at.is_(None))).first()
    if br is None:
        return None
    ep = db.scalars(select(Resource).where(Resource.parent_id == br.id, Resource.kind == "endpoint",
                                           Resource.name == "main-rw", Resource.deleted_at.is_(None))).first()
    env = Environment(tenant_id=proj.tenant_id, workspace_id=proj.workspace_id, project_id=proj.id, name=DEFAULT,
                      tier="production", branch_id=br.id, endpoint_id=ep.id if ep else None, state="ready",
                      uniq_key=DEFAULT)
    db.add(env)
    db.flush()
    _tag(db, br, env.id)
    return env


def _tag(db: Session, root: Resource, env_id: str) -> None:
    """Mark a branch and everything below it, and their secrets, as this environment's."""
    stack = [root]
    while stack:
        r = stack.pop()
        r.environment_id = env_id
        for ref in r.outputs.get("secret_refs", {}).values():
            sec = db.get(Secret, ref.split("/")[-1].split("#")[0])
            if sec is not None:
                sec.environment_id = env_id
        stack.extend(db.scalars(select(Resource).where(Resource.parent_id == r.id, Resource.deleted_at.is_(None))))


def get_env(db: Session, proj: Project, env_id_or_name: str) -> Environment:
    ensure_default(db, proj)
    env = db.get(Environment, env_id_or_name)
    if env is None:
        env = db.scalars(select(Environment).where(Environment.project_id == proj.id,
                                                   Environment.uniq_key == env_id_or_name)).first()
    if env is None or env.project_id != proj.id or env.deleted_at is not None:
        raise errors.NotFound("environment not found")
    return env


def check_spec(env: Environment | None, spec: dict) -> None:
    """An environment's max_cu bounds every endpoint in it."""
    if env is None:
        return
    cap = env.limits.get("max_cu")
    if cap is not None and float(spec.get("max_cu", 1)) > float(cap):
        raise errors.InvalidRequest(f"max_cu {spec.get('max_cu', 1)} exceeds the {env.name} environment's "
                                    f"limit of {cap}", scope=env.id,
                                    next_step="Lower max_cu or raise the environment's limit.")


def env_compute_used(db: Session, env_id: str, period: str) -> float:
    return float(db.scalar(select(func.coalesce(func.sum(LedgerEntry.quantity), 0.0)).where(
        LedgerEntry.environment_id == env_id, LedgerEntry.period == period,
        LedgerEntry.unit.like("%cu_s"))))


def check_cap(db: Session, env_id: str | None, need_cu_s: float, what: str) -> None:
    """Admission against an environment's own compute cap, beside the tenant's (PRJ-06)."""
    from .metering import period_of

    if not env_id:
        return
    env = db.get(Environment, env_id)
    cap = env.limits.get("compute_cap_cu_s") if env is not None else None
    if cap is None:
        return
    period = period_of(clock.now())
    used = env_compute_used(db, env.id, period)
    reserved = float(db.scalar(select(func.coalesce(func.sum(Resource.reserved_cu_s), 0.0)).where(
        Resource.environment_id == env.id, Resource.deleted_at.is_(None))))
    if used + reserved + need_cu_s > float(cap):
        raise errors.AdmissionDenied(f"{what} refused: the {env.name} environment's compute cap for {period} "
                                     f"is reached", scope=f"environment:{env.id}",
                                     next_step="Raise the environment's compute_cap_cu_s or wait for the next period.",
                                     cap_cu_s=cap, used_cu_s=round(used, 3), reserved_cu_s=round(reserved, 3))


def view(db: Session, env: Environment) -> dict:
    from .metering import period_of, summary

    resources = [{"id": r.id, "kind": r.kind, "name": r.name, "state": r.state}
                 for r in db.scalars(select(Resource).where(Resource.environment_id == env.id,
                                                            Resource.deleted_at.is_(None))
                                     .order_by(Resource.created_at))]
    ep = db.get(Resource, env.endpoint_id) if env.endpoint_id else None
    return {"id": env.id, "project_id": env.project_id, "name": env.name, "tier": env.tier, "state": env.state,
            "branch_id": env.branch_id, "endpoint_id": env.endpoint_id,
            "endpoint": ep.outputs.get("host") if ep is not None else None,
            "limits": env.limits, "resources": resources,
            "usage": summary(db, env.tenant_id, period_of(clock.now()), env.project_id, environment_id=env.id),
            "created_at": env.created_at.isoformat()}


# ---- workflows ------------------------------------------------------------------------------------------

def _env(w: W) -> Environment:
    env = w.db.get(Environment, w.op.request["environment_id"])
    if env is None:
        raise errors.PermanentStepError("environment no longer exists", "not_found")
    return env


def _branch(w: W):
    from .workflows import bring_up, ensure_child

    env = _env(w)
    svc = ensure_child(w, parent=None, service="mercury", kind="service", name="mercury", spec={})
    db_ = ensure_child(w, parent=svc, service="mercury", kind="database", name="main", spec={})
    spec = {}
    src = w.op.request.get("from_branch_id")
    if src:
        spec["from_branch"] = src
    br = ensure_child(w, parent=db_, service="mercury", kind="branch", name=branch_name(env.name), spec=spec)
    br.environment_id = env.id
    env.branch_id = br.id
    return bring_up(w, br)


def _endpoint(w: W):
    from .workflows import bring_up, ensure_child

    env = _env(w)
    br = w.resource(env.branch_id)
    cap = env.limits.get("max_cu")
    spec = {"mode": "read_write", "min_cu": 0, "max_cu": min(1, cap) if cap else 1, "suspend_when_idle": True}
    ep = ensure_child(w, parent=br, service="mercury", kind="endpoint", name=f"{env.name}-rw"[:63], spec=spec)
    ep.environment_id = env.id
    env.endpoint_id = ep.id
    out = bring_up(w, ep)
    if out is None:
        ep.last_activity_at = clock.now()
        for ref in ep.outputs.get("secret_refs", {}).values():
            sec = w.db.get(Secret, ref.split("/")[-1].split("#")[0])
            if sec is not None:
                sec.environment_id = env.id
    return out


def _ready(w: W):
    from .workflows import sync_project_state

    env = _env(w)
    env.state = "ready"
    sync_project_state(w, w.project())
    w.log(f"environment {env.name} is ready")
    return {"environment_id": env.id}


def _failed(w: W, exc: Exception):
    env = w.db.get(Environment, w.op.request.get("environment_id"))
    if env is not None and env.state == "creating":
        env.state = "failed"


def _delete(w: W):
    from .workflows import descendants, sync_project_state, tear_down

    env = _env(w)
    if env.branch_id:
        br = w.db.get(Resource, env.branch_id)
        if br is not None and br.deleted_at is None:
            for child in descendants(w, br):
                tear_down(w, child)
            tear_down(w, br)
    for sec in w.db.scalars(select(Secret).where(Secret.environment_id == env.id, Secret.deleted_at.is_(None))):
        sec.deleted_at = clock.now()
    env.state, env.deleted_at, env.uniq_key = "deleted", clock.now(), None
    sync_project_state(w, w.project())
    w.log(f"environment {env.name} deleted")


workflow("environment.create", Step("branch", _branch), Step("endpoint", _endpoint), Step("ready", _ready),
         on_fail=_failed)
workflow("environment.delete", Step("delete", _delete))
