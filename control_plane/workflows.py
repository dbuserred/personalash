"""Workflow definitions. Each step is idempotent: it checks what is already done before acting,
and engine calls are keyed by operation ID (API-04, API-06)."""
from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select, update

from . import clock, errors
from .authz import SYSTEM, audit
from .metering import issue_allowances, project_plan
from .models import Backup, Credential, Delegation, Principal, Project, Resource, RoleBinding, Secret
from .observability import raise_alert
from .operations import Step, W, Wait, workflow
from .states import ACTIVE_COMPUTE, TERMINAL
from .templates import apply_step as _apply_template

# ---- helpers ------------------------------------------------------------------------------------


def uniq_key(scope_id: str, parent_id: str | None, kind: str, name: str) -> str:
    return f"{scope_id}/{parent_id or '-'}/{kind}/{name}"


def start_cu(spec: dict) -> float:
    lo, hi = float(spec.get("min_cu", 0)), float(spec.get("max_cu", 1))
    return max(lo, min(hi, 1.0))


def admit_compute(w: W, res: Resource, what: str, *, recovery: bool = False, avoid_host: str | None = None,
                  avoid_zone: str | None = None) -> None:
    """Check limits and allowance, then take capacity, before any compute starts (SUB-03, FIN-02)."""
    if res.current_cu > 0 and not recovery:
        return  # already admitted by an earlier attempt of this step
    cu = start_cu(res.spec)
    need = cu * w.p.settings.admission_window_s
    if not recovery:
        from .models import Tenant

        w.p.admission.check(w.db, tenant=w.db.get(Tenant, res.tenant_id), project=w.db.get(Project, res.project_id),
                            region=res.region, need_cu_s=need, what=what, environment_id=res.environment_id,
                            resource=res)
    adapter = w.adapter(res)
    try:
        w.p.capacity.allocate(w.db, res, cu, software_version=adapter.manifest.version, recovery=recovery,
                              avoid_host=avoid_host, avoid_zone=avoid_zone)
    except errors.CapacityExhausted:
        # SUB-04: under pressure, lower priority classes give way first, in the published order.
        victims = [] if recovery else w.p.capacity.preemptable(w.db, res, cu)
        if not victims:
            raise
        from .capacity import priority_of

        mine = priority_of(w.db, res)
        for v in victims:
            suspend_one(w, v, f"preempted under capacity pressure: {priority_of(w.db, v)} work gives way to "
                              f"{mine}; data is kept and the next connection resumes it when capacity returns")
            sync_project_state(w, w.db.get(Project, v.project_id))
        w.p.capacity.allocate(w.db, res, cu, software_version=adapter.manifest.version, recovery=recovery,
                              avoid_host=avoid_host, avoid_zone=avoid_zone)
    if not recovery:
        w.p.admission.reserve(w.db, res, need)
    res.metered_until = clock.now()


def release_compute(w: W, res: Resource) -> None:
    w.p.meter(w.db, res)
    w.p.capacity.release(res)
    w.p.admission.release(w.db, res)


def bring_up(w: W, res: Resource):
    """Create-to-ready for one resource. Safe to repeat."""
    if res.state == "ready":
        return None
    from .templates import reference_problem

    # Whatever path stored the spec (the API, a template, an environment, a retry after a change),
    # the engine copies only from a live branch of the same database (TM-MGMT-1, TM-MGMT-2).
    problem = reference_problem(w.db, tenant_id=res.tenant_id, project_id=res.project_id, kind=res.kind,
                                parent_id=res.parent_id, spec=res.spec or {}, self_id=res.id)
    if problem:
        raise errors.PermanentStepError(problem, "validation")
    if w.p.is_compute(res):
        admit_compute(w, res, "create")
    w.apply(res, "create")
    obs = w.observe(res)
    state = w.published(res, obs.internal_state)
    if state == "failed":
        raise errors.PermanentStepError(obs.detail or "engine reported a failed create", "engine")
    if not obs.ready:
        return Wait(1, f"{res.kind} {res.name} not yet query-ready")
    w.transition(res, "ready")
    res.observed_generation = res.generation
    w.emit("resource.created", res, kind=res.kind)
    w.log(f"{res.kind} {res.name} is ready", res=res)
    return None


def ensure_child(w: W, *, parent: Resource | None, service: str, kind: str, name: str, spec: dict) -> Resource:
    proj = w.project()
    key = uniq_key(proj.id, parent.id if parent else None, kind, name)
    res = w.db.scalars(select(Resource).where(Resource.tenant_id == proj.tenant_id,
                                              Resource.uniq_key == key)).first()
    if res is None:
        res = Resource(tenant_id=proj.tenant_id, workspace_id=proj.workspace_id, project_id=proj.id,
                       parent_id=parent.id if parent else None, service=service, kind=kind, name=name,
                       spec=spec, region=proj.region, isolation=proj.isolation, uniq_key=key,
                       adapter_version=w.p.registry.get(service).manifest.version,
                       environment_id=parent.environment_id if parent else None)
        w.db.add(res)
        w.db.flush()
    return res


def descendants(w: W, res: Resource) -> list[Resource]:
    """Deepest first, so endpoints go before branches before databases."""
    out = []
    for child in w.children(res):
        out.extend(descendants(w, child))
        out.append(child)
    return out


def tear_down(w: W, res: Resource) -> None:
    if res.state == TERMINAL:
        return
    if res.state in ("scaling", "resuming", "suspending"):
        raise errors.StepError(f"{res.kind} {res.name} is {res.state}; deleting once that finishes", "conflict")
    if res.state != "deleting":
        w.transition(res, "deleting")
    if w.p.is_compute(res):
        release_compute(w, res)
    _push_revocation(w, res)
    w.apply(res, "delete")
    for name, ref in res.outputs.get("secret_refs", {}).items():
        sec = w.db.get(Secret, ref.split("/")[-1].split("#")[0])
        if sec is not None and sec.deleted_at is None:
            sec.deleted_at = clock.now()
    res.state, res.state_changed_at = TERMINAL, clock.now()
    res.deleted_at = clock.now()
    res.uniq_key = None
    w.emit("resource.deleted", res, kind=res.kind)
    w.log(f"{res.kind} {res.name} deleted", res=res)


def sync_project_state(w: W, proj: Project | None) -> None:
    """A project with compute is suspended when all its compute is suspended (CX-08)."""
    if proj is None or proj.state not in ("ready", "suspended", "suspending", "resuming"):
        return
    compute = [r for r in w.db.scalars(select(Resource).where(Resource.project_id == proj.id,
                                                              Resource.deleted_at.is_(None)))
               if w.p.is_compute(r)]
    if not compute:
        return
    if all(r.state == "suspended" for r in compute):
        if proj.state == "ready":
            w.transition(proj, "suspending")
        if proj.state in ("suspending", "resuming"):
            reason = compute[0].state_reason or "suspended"
            w.transition(proj, "suspended", reason)
    elif any(r.state in ACTIVE_COMPUTE for r in compute):
        if proj.state == "suspended":
            w.transition(proj, "resuming")
        if proj.state in ("resuming", "suspending"):
            w.transition(proj, "ready")


def suspend_one(w: W, res: Resource, reason: str) -> None:
    if res.state == "suspended":
        return
    if res.state in ("ready", "degraded"):
        w.transition(res, "suspending")
    w.apply(res, "suspend")
    release_compute(w, res)
    w.transition(res, "suspended", reason)
    w.emit("resource.suspended", res, reason=reason)
    w.log(f"{res.kind} {res.name} suspended: {reason}", res=res)


def resume_one(w: W, res: Resource):
    if res.state == "ready":
        return None
    if res.state == "suspended":
        w.transition(res, "resuming")
    try:
        admit_compute(w, res, "resume")
    except errors.ResumesBusy:
        return Wait(1, "waiting for a resume slot")  # in arrival order: see Admission.check

    w.apply(res, "resume")
    obs = w.observe(res)
    if not obs.ready:
        return Wait(0.5, "resuming")
    w.transition(res, "ready")
    res.last_activity_at = clock.now()
    w.emit("resource.resumed", res)
    return None


def _fail_resource(w: W, exc: Exception) -> None:
    if not w.op.resource_id:
        return
    res = w.db.get(Resource, w.op.resource_id)
    if res is None or res.state == TERMINAL:
        return
    if w.p.is_compute(res) and res.current_cu > 0 and res.state not in ACTIVE_COMPUTE:
        release_compute(w, res)
    reason = f"{getattr(exc, 'failure_class', 'error')}: {exc}"
    if res.state == "resuming" and getattr(exc, "failure_class", None) in ("admission", "quota", "capacity"):
        release_compute(w, res)
        w.transition(res, "suspended", f"resume refused: {exc}")  # nothing allocated
    elif res.state in ("creating", "updating", "scaling", "resuming", "suspending", "deleting"):
        if w.p.is_compute(res):
            release_compute(w, res)
        w.transition(res, "failed", reason[:500])


# ---- resource workflows ------------------------------------------------------------------------

workflow("resource.create",
         Step("create", lambda w: bring_up(w, w.resource())),
         Step("finish", lambda w: sync_project_state(w, w.project())),
         on_fail=_fail_resource)


def _update(w: W):
    res = w.resource()
    if w.p.is_compute(res) and res.current_cu > 0:
        lo, hi = float(res.spec.get("min_cu", 0)), float(res.spec.get("max_cu", 1))
        target = max(lo, min(hi, res.current_cu))
        if target != res.current_cu:
            w.p.meter(w.db, res)
            w.p.capacity.allocate(w.db, res, target, software_version=w.adapter(res).manifest.version)
    w.apply(res, "update")
    obs = w.observe(res)
    if not obs.ready:
        return Wait(1, "applying update")
    res.observed_generation = res.generation
    if res.state in ("updating", "scaling"):
        w.transition(res, w.op.request.get("return_to", "ready"))
    w.emit("resource.updated", res, generation=res.generation)
    return None


workflow("resource.update", Step("apply", _update), on_fail=_fail_resource)
workflow("resource.suspend",
         Step("suspend", lambda w: suspend_one(w, w.resource(), w.op.request.get("reason", "suspended on request"))),
         Step("finish", lambda w: sync_project_state(w, w.project())),
         on_fail=_fail_resource)
workflow("resource.resume",
         Step("resume", lambda w: resume_one(w, w.resource())),
         Step("finish", lambda w: sync_project_state(w, w.project())),
         on_fail=_fail_resource)


def _delete(w: W):
    res = w.resource()
    for child in descendants(w, res):
        tear_down(w, child)
    tear_down(w, res)
    sync_project_state(w, w.project())


workflow("resource.delete", Step("delete", _delete), on_fail=_fail_resource)


def _push_revocation(w: W, res: Resource) -> None:
    """HA-03: a revocation is accepted only once the data plane has it, so it holds even if the
    control plane is impaired right afterwards."""
    from .crypto import read_secret
    from .gateway import sha

    ref = res.outputs.get("secret_refs", {}).get("password")
    gw = w.p.gateway
    if not ref or gw is None:
        return
    try:
        old = read_secret(w.db, w.p.vault, ref, tenant_id=res.tenant_id)
    except errors.NotFound:
        return
    gw.revoke([sha(old)])  # raises Unavailable if unreachable: the step retries


def _rotate(w: W):
    res = w.resource()
    _push_revocation(w, res)
    w.apply(res, "rotate_credentials")
    w.emit("credentials.rotated", res)
    w.log(f"credentials rotated for {res.kind} {res.name}", res=res)


workflow("credentials.rotate", Step("rotate", _rotate))


def _recover(w: W):
    """Failure-triggered (HA-11, API-06): restart elsewhere with the same endpoint identity."""
    res = w.resource()
    if res.state == "ready" and res.placement.get("host") != w.op.request.get("host") and \
            res.placement.get("zone") != w.op.request.get("zone"):
        return None
    lost = w.op.request.get("host")
    lost_zone = w.op.request.get("zone")
    if res.state not in ("unavailable",):
        w.transition(res, "unavailable", f"{'zone' if lost_zone else 'host'} failure: "
                                         f"{w.op.request.get('reason', 'lost')}")
    w.p.meter(w.db, res)
    admit_compute(w, res, "recover", recovery=True, avoid_host=lost, avoid_zone=lost_zone)
    w.apply(res, "recover", lost_host=lost)
    obs = w.observe(res)
    if not obs.ready:
        return Wait(1, "recovering")
    w.transition(res, "ready", "recovered after host failure")
    res.metered_until = clock.now()
    raise_alert(w.db, tenant_id=res.tenant_id, project_id=res.project_id, resource_id=res.id, kind="recovery",
                severity="warning", reason=f"{res.kind} {res.name} restarted after a host failure; "
                                           f"endpoint unchanged", action_required=None,
                dedupe_key=f"recover:{w.op.id}")
    w.log(f"{res.kind} {res.name} recovered on new capacity after host failure; endpoint unchanged",
          level="warning", res=res)
    return None


workflow("resource.recover", Step("recover", _recover))


def _adapter_workflow(w: W):
    req = w.op.request
    res = w.db.get(Resource, req["resource_id"]) if req.get("resource_id") else None
    if res is not None and res.state == TERMINAL:
        return {"skipped": "resource deleted"}
    out = w.p.registry.get(req["service"]).run_workflow(req["workflow"], w.snapshot(res), req.get("params", {}))
    if out.get("expire") and res is not None:
        for child in descendants(w, res):
            tear_down(w, child)
        tear_down(w, res)
    return {"workflow_result": out}


workflow("adapter.workflow", Step("run", _adapter_workflow))


# ---- services -------------------------------------------------------------------------------

def _check_dependencies(w: W):
    _check_dependencies_of(w, w.resource())


def _check_dependencies_of(w: W, res: Resource) -> None:
    for dep in w.adapter(res).manifest.dependencies:
        dep_res = w.db.scalars(select(Resource).where(
            Resource.project_id == res.project_id, Resource.kind == "service", Resource.service == dep,
            Resource.deleted_at.is_(None))).first()
        if dep_res is None or dep_res.state != "ready":
            raise errors.PermanentStepError(f"{res.service} needs {dep} to be enabled and ready", "dependency",
                                            next_step=f"Enable {dep} first.")


# ---- cross-engine orchestration (a durable, Temporal-style workflow) -----------------------------
#
# Enabling an engine starts the engines it depends on first, in the declared order, under the one
# operation: one step per engine ("ec: start", "vector: start"), then a readiness check of them all.
# Each step is durable: a crash, restart or lost lease resumes at the step it reached, and a failed
# operation can be retried under the same ID from the step that failed (POST /operations/{id}:retry).
# A step that already completed is never run again, so a retry reuses the EC allocation it made, and
# the allocation charge is recorded once (keyed by the allocation).

READY_CHECK = "all engines: readiness check"


def engine_chain_steps(chain: list[str]) -> list[str]:
    return [f"{svc}: start" for svc in chain] + [READY_CHECK]


def _plan_enable(db, req: dict) -> list[str]:
    return engine_chain_steps(req.get("chain") or [req["service"]])


def _service_resource(w: W, svc: str) -> Resource:
    res = w.db.scalars(select(Resource).where(
        Resource.project_id == w.op.project_id, Resource.kind == "service", Resource.service == svc,
        Resource.deleted_at.is_(None))).first()
    if res is None:
        raise errors.PermanentStepError(f"{svc} is no longer enabled in this project", "not_found",
                                        next_step=f"Enable {svc} again.")
    return res


def _start_engine(w: W, svc: str):
    """Start one engine of the chain and wait until it passes its readiness check."""
    res = _service_resource(w, svc)
    if res.state == "ready":
        return None  # already running (a dependency enabled earlier, or a retried step)
    if res.state == "failed":
        w.transition(res, "creating", "retrying setup")
    for dep in w.adapter(res).manifest.dependencies:
        dep_res = _service_resource(w, dep)
        if dep_res.state != "ready":
            raise errors.PermanentStepError(f"{svc} needs {dep} to be ready first", "dependency",
                                            next_step=f"Retry the operation once {dep} is ready.")
        if dep == "ec":  # engines that run on EC are placed on the project's allocation
            res.spec = {**res.spec, "ec_allocation_id": dep_res.outputs.get("allocation_id")}
    if res.internal_state not in ("booting",) or res.observed.get("error"):
        res.observed = {**res.observed, "error": None}
        w.apply(res, "create")
    obs = w.observe(res)
    if w.published(res, obs.internal_state) == "failed":
        raise errors.PermanentStepError(obs.detail or f"{svc} setup failed", "engine",
                                        next_step="Retry the operation; completed engines are kept.")
    if not obs.ready:
        return Wait(1, f"{svc}: {obs.detail or 'readiness check pending'}")
    extra_check = (getattr(w.p, "engine_checks", None) or {}).get(svc)
    if extra_check is not None:
        # A product's own check on top of the engine's (Strata: EC's attached Teradata system
        # must answer SELECT 1). It fails the step with the check's reason.
        err = extra_check(w.db, w.p, res)
        if err:
            raise errors.PermanentStepError(err, "engine", next_step="Fix the connection, then retry the operation.")
    w.transition(res, "ready")
    res.observed_generation = res.generation
    w.emit("resource.created", res, kind=res.kind)
    w.log(f"{svc} is ready", res=res)
    out = {"engines": {**w.op.result.get("engines", {}), svc: {"resource_id": res.id, "state": "ready"}}}
    if svc == "ec":
        alloc = res.outputs.get("allocation_id")
        # The allocation is charged once: the event is keyed by it, so a replay is not billed again.
        w.p.ledger.record(w.db, event_id=f"ec.allocation:{alloc}", tenant_id=res.tenant_id,
                          workspace_id=res.workspace_id, project_id=res.project_id, service="ec",
                          resource_id=res.id, operation_id=w.op.id, unit="ec.allocation", quantity=1.0,
                          region=res.region, isolation=res.isolation, occurred_at=clock.now())
        out["engines"]["ec"]["allocation_id"] = alloc
    return out


def _check_chain_ready(w: W):
    """Ready only when every engine in the chain passes its readiness check now."""
    chain = w.op.request.get("chain") or [w.op.request["service"]]
    for svc in chain:
        res = _service_resource(w, svc)
        obs = w.observe(res)
        if res.state != "ready" or not obs.ready:
            return Wait(1, f"{svc}: readiness check pending")
    return {"ready": chain}


def _resolve_enable(name: str) -> Step:
    if name == "dependencies":  # operations accepted before steps were planned per engine
        return Step(name, _check_dependencies)
    if name == "enable":
        return Step(name, lambda w: bring_up(w, w.resource()))
    if name == READY_CHECK:
        return Step(name, _check_chain_ready)
    svc = name.split(": ", 1)[0]
    return Step(name, lambda w: _start_engine(w, svc), max_waits=300)


def _fail_chain(w: W, exc: Exception) -> None:
    """The engine that failed is marked failed; engines already ready stay ready (and charged once)
    for the retry to reuse."""
    chain = w.op.request.get("chain") or [w.op.request.get("service")]
    i = w.op.current_step
    name = w.op.steps[i]["name"] if i < len(w.op.steps) else ""
    svc = name.split(": ", 1)[0] if name.endswith(": start") else None
    for s in chain:
        res = w.db.scalars(select(Resource).where(
            Resource.project_id == w.op.project_id, Resource.kind == "service", Resource.service == s,
            Resource.deleted_at.is_(None))).first()
        if res is not None and res.state == "creating" and (s == svc or res.id == w.op.resource_id):
            w.transition(res, "failed", f"{getattr(exc, 'failure_class', 'error')}: {exc}"[:500])


def _retry_chain(w: W) -> None:
    for s in w.op.request.get("chain") or [w.op.request.get("service")]:
        res = w.db.scalars(select(Resource).where(
            Resource.project_id == w.op.project_id, Resource.kind == "service", Resource.service == s,
            Resource.deleted_at.is_(None))).first()
        if res is not None and res.state == "failed":
            w.transition(res, "creating", "retrying setup")


workflow("service.enable", plan=_plan_enable, resolve=_resolve_enable, on_fail=_fail_chain,
         on_retry=_retry_chain)
workflow("service.disable", Step("disable", _delete), on_fail=_fail_resource)


# ---- projects ---------------------------------------------------------------------------------

def _place(w: W):
    proj = w.project()
    t = w.tenant()
    allowed = t.policy.get("allowed_regions") or [t.home_region]
    if proj.region not in allowed:
        raise errors.PermanentStepError(f"region {proj.region} is not allowed by tenant policy", "policy")
    return {"placement": {"region": proj.region, "isolation": proj.isolation}}


def _mercury(w: W):
    return bring_up(w, ensure_child(w, parent=None, service="mercury", kind="service", name="mercury", spec={}))


def _database(w: W):
    svc = ensure_child(w, parent=None, service="mercury", kind="service", name="mercury", spec={})
    return bring_up(w, ensure_child(w, parent=svc, service="mercury", kind="database", name="main", spec={}))


def _branch(w: W):
    svc = ensure_child(w, parent=None, service="mercury", kind="service", name="mercury", spec={})
    db_ = ensure_child(w, parent=svc, service="mercury", kind="database", name="main", spec={})
    return bring_up(w, ensure_child(w, parent=db_, service="mercury", kind="branch", name="main", spec={}))


def _endpoint(w: W):
    svc = ensure_child(w, parent=None, service="mercury", kind="service", name="mercury", spec={})
    db_ = ensure_child(w, parent=svc, service="mercury", kind="database", name="main", spec={})
    br = ensure_child(w, parent=db_, service="mercury", kind="branch", name="main", spec={})
    spec = {"mode": "read_write", "min_cu": 0, "max_cu": 1, "suspend_when_idle": True}
    ep = ensure_child(w, parent=br, service="mercury", kind="endpoint", name="main-rw", spec=spec)
    out = bring_up(w, ep)
    if out is None:
        ep.last_activity_at = clock.now()
    return out


def _project_ready(w: W):
    from .environments import ensure_default

    proj = w.project()
    ensure_default(w.db, proj)
    if proj.state in ("creating", "failed"):  # failed: a retried create that now succeeded
        w.transition(proj, "ready")
    w.log("project is ready: Postgres is query-ready")
    return {"project_id": proj.id}


def _project_failed(w: W, exc: Exception):
    proj = w.project()
    for r in w.db.scalars(select(Resource).where(Resource.project_id == proj.id, Resource.deleted_at.is_(None))):
        if w.p.is_compute(r) and r.current_cu > 0:
            release_compute(w, r)
        if r.state in ("creating",):
            w.transition(r, "failed", str(exc)[:500])
    if proj.state == "creating":
        w.transition(proj, "failed", f"{getattr(exc, 'failure_class', 'error')}: {exc}"[:500])


workflow("project.create",
         Step("place", _place, cancellable=True),
         Step("enable_mercury", _mercury),
         Step("create_database", _database),
         Step("create_branch", _branch),
         Step("create_endpoint", _endpoint),
         Step("apply_template", _apply_template),
         Step("ready", _project_ready),
         on_fail=_project_failed,
         on_cancel=lambda w: _discard_project(w.project()),
         on_retry=lambda w: _retry_project(w))


def _retry_project(w: W) -> None:
    """A retried create is creating again, not failed, while it runs."""
    proj = w.project()
    if proj is not None and proj.state == "failed":
        w.transition(proj, "creating", "retrying creation")


def _discard_project(proj: Project) -> None:
    """A create cancelled before provisioning leaves only a lineage record."""
    proj.state, proj.state_reason = TERMINAL, "cancelled before provisioning"
    proj.deleted_at, proj.uniq_key = clock.now(), None


def _project_compute(w: W) -> list[Resource]:
    return [r for r in w.db.scalars(select(Resource).where(Resource.project_id == w.op.project_id,
                                                           Resource.deleted_at.is_(None)))
            if w.p.is_compute(r)]


def _project_suspend(w: W):
    for r in _project_compute(w):
        if r.state in ("ready", "degraded", "suspending"):
            suspend_one(w, r, w.op.request.get("reason", "suspended on request; the next connection resumes it"))
    sync_project_state(w, w.project())


def _project_resume(w: W):
    for r in _project_compute(w):
        if r.state in ("suspended", "resuming"):
            out = resume_one(w, r)
            if out is not None:
                return out
    sync_project_state(w, w.project())


workflow("project.suspend", Step("suspend", _project_suspend))
workflow("project.resume", Step("resume", _project_resume), on_fail=lambda w, e: _resume_refused(w, e))


def _resume_refused(w: W, exc: Exception):
    for r in _project_compute(w):
        if r.state == "resuming":
            release_compute(w, r)
            w.transition(r, "suspended", f"resume refused: {exc}")
    proj = w.project()
    if proj.state == "resuming":
        w.transition(proj, "suspended", f"resume refused: {exc}")


def _project_delete(w: W):
    proj = w.project()
    roots = list(w.db.scalars(select(Resource).where(Resource.project_id == proj.id, Resource.parent_id.is_(None),
                                                     Resource.deleted_at.is_(None))))
    for root in roots:
        for child in descendants(w, root):
            tear_down(w, child)
        tear_down(w, root)
    return None


def _project_finalize(w: W):
    from .crypto import new_publishable_key

    proj = w.project()
    if w.p.directory is not None:
        w.p.directory.tombstone("project", proj.id, proj.tenant_id)
    plan = project_plan(w.db, proj)
    proj.publishable_key = new_publishable_key()  # the old publishable key stops working
    for sid in w.db.scalars(select(Principal.id).where(Principal.project_id == proj.id)):
        w.db.execute(update(Principal).where(Principal.id == sid).values(status="disabled"))
        w.db.execute(update(Credential).where(Credential.principal_id == sid, Credential.revoked_at.is_(None))
                     .values(revoked_at=clock.now()))
    # Backups outlive the project only for the published retention period, unless on legal hold (DAT-05).
    for b in w.db.scalars(select(Backup).where(Backup.project_id == proj.id, Backup.deleted_at.is_(None))):
        if not b.legal_hold:
            b.expires_at = min(b.expires_at or clock.now() + timedelta(seconds=plan.backup_retention_s),
                               clock.now() + timedelta(seconds=plan.backup_retention_s))
    w.db.execute(update(RoleBinding).where(RoleBinding.scope_type == "project", RoleBinding.scope_id == proj.id)
                 .values(role="viewer"))
    from .strata.dataplane import purge

    purge(w.db, w.p, proj)  # Strata: the project's API-key secret and stored files
    from .strata.cache.service import purge as purge_cache

    purge_cache(w.db, w.p, proj.id)  # Strata Cache: its row (keys and ACL user went with the resource)
    from .notify import retire_project_rules

    # Its alert rules go with it, and their open alerts are resolved (the channels told), since
    # nothing would ever evaluate them again.
    retire_project_rules(w.db, proj.id)
    proj.state, proj.state_changed_at = TERMINAL, clock.now()
    proj.deleted_at, proj.uniq_key = clock.now(), None
    w.emit("project.deleted")
    return {"deleted": True}


workflow("project.delete", Step("delete_resources", _project_delete), Step("finalize", _project_finalize))


# ---- tenants ------------------------------------------------------------------------------------

def _onboard_permissions(w: W):
    t = w.tenant()
    owners = w.db.scalars(select(RoleBinding).where(RoleBinding.tenant_id == t.id, RoleBinding.scope_type == "tenant",
                                                    RoleBinding.role == "owner")).all()
    if not owners:
        raise errors.StepError("first administrator not yet bound", "dependency")
    t.onboarding_checks = {**t.onboarding_checks, "permissions": "pass"}


def _onboard_audit(w: W):
    t = w.tenant()
    audit(w.db, SYSTEM, "tenant.onboarding.audit_check", tenant_id=t.id, result="pass")
    t.onboarding_checks = {**t.onboarding_checks, "audit": "pass"}


def _onboard_metering(w: W):
    t = w.tenant()
    issue_allowances(w.db, t, w.p.settings)
    t.onboarding_checks = {**t.onboarding_checks, "metering": "pass"}


def _onboard_quotas(w: W):
    from .plans import PLANS

    t = w.tenant()
    if t.plan not in PLANS:
        raise errors.PermanentStepError(f"unknown plan {t.plan}", "validation")
    t.onboarding_checks = {**t.onboarding_checks, "quotas": "pass"}
    if t.state == "onboarding":
        t.state, t.state_changed_at = "ready", clock.now()
    return {"tenant_state": t.state}


workflow("tenant.onboard",
         Step("permissions", _onboard_permissions),
         Step("audit", _onboard_audit),
         Step("metering", _onboard_metering),
         Step("quotas", _onboard_quotas))


def _offboard_revoke(w: W):
    t = w.tenant()
    now = clock.now()
    if t.state != "offboarding":
        t.state, t.state_changed_at = "offboarding", now
    w.db.execute(update(Credential).where(Credential.tenant_id == t.id, Credential.revoked_at.is_(None))
                 .values(revoked_at=now))
    w.db.execute(update(Delegation).where(Delegation.tenant_id == t.id, Delegation.revoked_at.is_(None))
                 .values(revoked_at=now))
    # A customer-managed key is retired with its tenant: nobody checks it again, and a key that was
    # cut off no longer counts as a live cutoff. The record (and its history) stays for audit.
    from .keys import _note
    from .models import TenantKey

    k = w.db.get(TenantKey, t.id)
    if k is not None and k.state != "retired":
        previous = k.state
        k.state, k.state_reason = "retired", "the tenant was offboarded"
        _note(k, "retired", previous=previous)
        w.p.keyring.purge(t.id)


def _offboard_projects(w: W):
    t = w.tenant()
    deleted = []
    for proj in w.db.scalars(select(Project).where(Project.tenant_id == t.id, Project.deleted_at.is_(None))):
        roots = list(w.db.scalars(select(Resource).where(Resource.project_id == proj.id, Resource.parent_id.is_(None),
                                                         Resource.deleted_at.is_(None))))
        for root in roots:
            for child in descendants(w, root):
                tear_down(w, child)
            tear_down(w, root)
        from .strata.cache.service import purge as purge_cache

        purge_cache(w.db, w.p, proj.id)  # Strata Cache: its row (keys and ACL user went with the resource)
        # As deleting the project alone does (_project_finalize): its Strata data (API-key secret,
        # stored files, connections and their secrets, ...) and its alert rules. Both idempotent, so
        # a retried step does them again harmlessly.
        from .notify import retire_project_rules
        from .strata.dataplane import purge

        purge(w.db, w.p, proj)
        retire_project_rules(w.db, proj.id)
        proj.state, proj.deleted_at, proj.uniq_key = TERMINAL, clock.now(), None
        deleted.append(proj.id)
    from .strata.assistant import purge_tenant as purge_assistant

    purge_assistant(w.db, t.id)  # Strata: the assistant's conversations in the organization
    return {"deleted_projects": deleted}


def _offboard_report(w: W):
    from .metering import summary
    from .offboarding import export_link

    t = w.tenant()
    if w.p.directory is not None:
        w.p.directory.tombstone("tenant", t.id, t.id)  # global: survives a regional restore
        for pid in w.op.result.get("deleted_projects", []):
            w.p.directory.tombstone("project", pid, t.id)
    link = export_link(w.p, w.db, t.id)
    backups = w.db.scalars(select(Backup).where(Backup.tenant_id == t.id, Backup.deleted_at.is_(None))).all()
    retained = [{"backup_id": b.id, "until": (b.expires_at.isoformat() if b.expires_at else None),
                 "legal_hold": b.legal_hold} for b in backups]
    t.state, t.state_changed_at = TERMINAL, clock.now()
    return {"report": {
        "deleted": {"projects": w.op.result.get("deleted_projects", []), "credentials": "all revoked",
                    "delegations": "all revoked"},
        "retained": {"backups": retained, "audit": "kept for the compliance retention period",
                     "usage": "kept for invoicing"},
        "settled": {"usage_summary": summary(w.db, t.id)},
        "exports": {"audit_and_usage": link, "valid_for_days": 30},
        "deletion_tracking": {"tombstones_recorded": w.p.directory is not None,
                              "backups_pending_deletion": [b["backup_id"] for b in retained if not b["legal_hold"]]},
        "notice": ("Still works: audit and usage export for 30 days. Final: projects, credentials and "
                   "endpoints are deleted. Retained: backups until their retention ends (or legal hold), "
                   "audit and usage records."),
    }}


workflow("tenant.offboard",
         Step("revoke_access", _offboard_revoke),
         Step("delete_projects", _offboard_projects),
         Step("report", _offboard_report))


# ---- backups ---------------------------------------------------------------------------------------

def _backup(w: W):
    return take_backup(w, w.db.get(Backup, w.op.request["backup_id"]))


def take_backup(w: W, b: Backup):
    """Take backup `b` of its branch (idempotent: a ready one is left as it is). The backup.create
    workflow's step, and the backup a project paused for inactivity keeps (strata/inactivity.py)."""
    if b.state == "ready":
        return None
    res = w.db.get(Resource, b.resource_id)
    if res is None or res.deleted_at is not None or res.state in ("deleting", TERMINAL):
        # Deleted (or being deleted) after the backup was scheduled: nothing left to back up. Not a
        # failure: the canary creates and deletes a project every five minutes, and its first
        # automatic backup often loses that race.
        b.state = "skipped"
        w.log(f"backup {b.id} skipped: its branch was deleted", res=res)
        return {"backup_id": b.id, "skipped": "branch deleted"}
    if (res.observed or {}).get("sealed"):
        # Sealed at a customer-key cutoff: the database was dumped, encrypted under the customer's
        # key and dropped, and the data key purged. Nothing can be read until the key is back.
        raise errors.KeyUnavailable("this branch is sealed because the tenant's customer-managed key is "
                                    "unavailable, so it can't be backed up",
                                    next_step="Restore the control plane's access to the key; backups resume "
                                              "on schedule.")
    artifact = w.adapter(res).backup(w.snapshot(res), b.id)
    b.artifact, b.size_bytes, b.state = artifact, int(artifact.get("size_bytes", 0)), "ready"
    w.log(f"backup {b.id} of {res.kind} {res.name} completed ({b.size_bytes} bytes, encrypted)", res=res)
    w.p.ledger.record(w.db, event_id=f"backup:{b.id}", tenant_id=b.tenant_id, workspace_id=b.workspace_id,
                      project_id=b.project_id, service=res.service, resource_id=res.id, operation_id=w.op.id,
                      unit="backup.byte_hour", quantity=float(b.size_bytes), region=b.region,
                      isolation=res.isolation, occurred_at=clock.now())
    return {"backup_id": b.id}


def _backup_failed(w: W, exc):
    b = w.db.get(Backup, w.op.request["backup_id"])
    if b is not None:
        b.state = "failed"


workflow("backup.create", Step("snapshot", _backup), on_fail=_backup_failed)


def _restore(w: W):
    b = w.db.get(Backup, w.op.request["backup_id"])
    target = w.resource()
    if target.state == "ready" and target.observed.get("restored_from") == b.id:
        return None
    result = w.adapter(target).restore(b.artifact, w.snapshot(target), w.op.id)
    w._store(target, w.adapter(target), result)
    target.observed = {**target.observed, "restored_from": b.id}
    if target.state in ("creating", "updating"):
        w.transition(target, "ready")
    target.observed_generation = target.generation
    w.log(f"restored backup {b.id} into {target.kind} {target.name}", res=target)
    return {"restored_into": target.id}


workflow("backup.restore", Step("restore", _restore), on_fail=_fail_resource)


def _restore_to_point(w: W):
    """DAT-02: the newest backup before the target time, plus the journal up to it."""
    from datetime import datetime

    req = w.op.request
    target, source = w.resource(), w.resource(req["source_id"])
    if target.state == "ready" and target.observed.get("restored_to") == req["at"]:
        return None
    base = w.db.get(Backup, req["base_backup_id"])
    if base is None or base.deleted_at is not None:
        raise errors.PermanentStepError("the base backup is no longer available", "not_found",
                                        next_step="Choose a later restore time.")
    until = datetime.fromisoformat(req["at"])
    result = w.adapter(target).restore_to_point(base.artifact, w.snapshot(source), w.snapshot(target), until, w.op.id)
    w._store(target, w.adapter(target), result)
    if target.state in ("creating", "updating"):
        w.transition(target, "ready")
    target.observed_generation = target.generation
    w.log(f"restored {source.kind} {source.name} to {req['at']} into {target.kind} {target.name} "
          f"(base {base.id}, {result.observed.get('replayed_changes', 0)} changes replayed)", res=target)
    return {"restored_into": target.id, "base_backup_id": base.id, "at": req["at"]}


workflow("backup.restore_to_point", Step("restore", _restore_to_point), on_fail=_fail_resource)


# ---- staged change (HA-07, HA-08) ---------------------------------------------------------------------

def _rollout_resources(w: W, cells: list[str], service: str) -> list[Resource]:
    from .models import Tenant

    tenants = set(w.db.scalars(select(Tenant.id).where(Tenant.cell.in_(cells))))
    kinds = [k for k, v in w.p.registry.get(service).manifest.kinds.items() if "upgrade" in v.actions]
    return [r for r in w.db.scalars(select(Resource).where(Resource.service == service, Resource.kind.in_(kinds),
                                                           Resource.deleted_at.is_(None)))
            if r.tenant_id in tenants and r.state in ("ready", "degraded")]


def _apply_stage(w: W, ro, stage: dict) -> str | None:
    """Apply the change to one stage. Returns why it failed validation, or None."""
    from .models import CellConfig

    if ro.kind == "config":
        for cell in stage["cells"]:
            cfg = w.db.get(CellConfig, cell)
            if cfg is None:
                cfg = CellConfig(cell=cell, version=0, config={})
                w.db.add(cfg)
            cfg.previous, cfg.config = dict(cfg.config), {**cfg.config, **ro.target["config"]}
            cfg.version += 1
        return None
    service, to_version = ro.target["service"], ro.target["to_version"]
    previous: dict[str, str] = {}
    stage["previous"] = previous  # recorded before each upgrade, so rollback knows exactly what moved
    for r in _rollout_resources(w, stage["cells"], service):
        previous[r.id] = r.observed.get("engine_version") or r.adapter_version
        try:
            w.apply(r, "upgrade", to_version=to_version)
        except errors.StepError as exc:
            if r.state == "ready":
                w.transition(r, "degraded", f"engine upgrade to {to_version} failed validation")
            return f"{r.name}: {exc}"
        r.adapter_version = to_version
        r.placement = {**r.placement, "software_version": to_version}
    return None


def _stage_healthy(w: W, ro, stage: dict) -> tuple[bool, str]:
    from datetime import datetime

    from .models import Operation, Tenant

    since = datetime.fromisoformat(stage["applied_at"])
    tenants = set(w.db.scalars(select(Tenant.id).where(Tenant.cell.in_(stage["cells"]))))
    failed = [o for o in w.db.scalars(select(Operation).where(Operation.state == "failed",
                                                              Operation.finished_at >= since))
              if o.tenant_id in tenants and o.failure_class not in ("admission", "quota", "validation")]
    if failed:
        return False, f"{len(failed)} operation(s) failed in {', '.join(stage['cells'])} since the change"
    if ro.kind == "engine":
        bad = [r.id for r in _rollout_resources(w, stage["cells"], ro.target["service"])
               if r.adapter_version == ro.target["to_version"] and not w.observe(r).ready]
        if bad:
            return False, f"{len(bad)} upgraded resource(s) not ready"
    return True, "healthy"


def _rollback_stage(w: W, ro, stage: dict, why: str) -> None:
    from .models import CellConfig

    if ro.kind == "config":
        for cell in stage["cells"]:
            cfg = w.db.get(CellConfig, cell)
            if cfg is not None:
                cfg.config, cfg.version = dict(cfg.previous), cfg.version + 1
    else:
        for rid, version in (stage.get("previous") or {}).items():
            r = w.db.get(Resource, rid)
            if r is None:
                continue
            w.apply(r, "upgrade", to_version=version)
            r.adapter_version = version
            r.placement = {**r.placement, "software_version": version}
            if r.state == "degraded":
                w.transition(r, "ready", "rolled back to the previous engine version")
    stage["state"] = "rolled_back"
    ro.state = "rolled_back"
    ro.history = [*ro.history, {"at": clock.now().isoformat(), "event": "rolled_back", "cells": stage["cells"],
                                "reason": why}]


def _rollout_step(w: W):
    from .models import Rollout

    ro = w.db.get(Rollout, w.op.request["rollout_id"])
    if ro.state in ("completed", "rolled_back"):
        return {"rollout": ro.state}
    stages = [dict(s) for s in ro.stages]
    stage = stages[ro.current_stage]
    if stage.get("state", "pending") == "pending":
        ro.state = "running"
        failure = _apply_stage(w, ro, stage)
        if failure:
            return _stop(w, ro, stages, stage, f"validation failed: {failure}")
        stage.update(state="baking", applied_at=clock.now().isoformat())
        ro.history = [*ro.history, {"at": clock.now().isoformat(), "event": "applied", "cells": stage["cells"]}]
        ro.stages = stages
        return Wait(ro.target.get("bake_s", 60), f"baking {stage['cells']}")
    healthy, why = _stage_healthy(w, ro, stage)
    if not healthy:
        return _stop(w, ro, stages, stage, why)
    stage["state"] = "done"
    ro.history = [*ro.history, {"at": clock.now().isoformat(), "event": "promoted", "cells": stage["cells"]}]
    ro.current_stage += 1
    ro.stages = stages
    if ro.current_stage >= len(stages):
        ro.state = "completed"
        return {"rollout": "completed"}
    return Wait(0, "next stage")


def _stop(w: W, ro, stages: list, stage: dict, why: str) -> dict:
    """Stop promotion: the change stays within the stage it reached, which is rolled back."""
    _rollback_stage(w, ro, stage, why)
    ro.stages = stages
    w.log(f"rollout {ro.id} stopped in {stage['cells']}: {why}; rolled back", level="error")
    return {"rollout": "rolled_back", "reason": why, "stopped_at": stage["cells"]}


workflow("rollout.run", Step("advance", _rollout_step, max_waits=10_000))


# Public free tier workflows live with their features.
from . import environments as _environments  # noqa: E402,F401
from . import transfers as _transfers  # noqa: E402,F401
from .keys import register as _register_keys  # noqa: E402

_register_keys()
