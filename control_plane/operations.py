"""Operations and the durable workflow engine (API-02, API-03, API-06, CX-03, CX-06).

Every accepted mutation becomes an operation with a stable ID. A workflow is a list of steps;
each completed step is recorded before the next starts, so after an interruption (client
disconnect, controller restart, lease expiry) the workflow resumes from its last completed step.
A step may therefore run more than once, and every step is idempotent: engine calls are keyed by
the operation ID.
"""
from __future__ import annotations

import hashlib
import json
import logging
import socket
import uuid
from dataclasses import dataclass
from datetime import timedelta
from typing import Any, Callable

from sqlalchemy import or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import clock, errors
from .adapters.base import ActionRequest, Adapter, ApplyResult, Observation, Snapshot
from .authz import SYSTEM, Ctx, audit
from .crypto import put_secret, rotate_secret, secret_ref
from .models import Event, IdempotencyKey, Operation, Project, Resource, Secret, Tenant
from .observability import log as write_log
from .observability import public_error
from .observability import raise_alert
from .states import transition

logger = logging.getLogger(__name__)

TERMINAL_OPS = ("succeeded", "failed", "cancelled")


# ---- workflow definitions ---------------------------------------------------------------------

@dataclass(frozen=True)
class Wait:
    seconds: float
    reason: str = "waiting"


@dataclass(frozen=True)
class Step:
    name: str
    fn: Callable[["W"], Any]
    cancellable: bool = False
    max_waits: int = 120


@dataclass(frozen=True)
class Workflow:
    """A durable workflow (Temporal-style): an ordered list of steps whose progress is recorded
    before the next step starts, so it survives crashes, restarts and lost leases.

    Most workflows have fixed steps. One with `plan` decides its steps when it is submitted (one
    per engine, in dependency order, for an orchestration) and `resolve` maps each planned step
    name back to its function. Either way every step keeps a history of what happened to it, and
    a failed operation can be retried under the same ID from the step that failed (`retry`)."""
    type: str
    steps: tuple[Step, ...]
    on_fail: Callable[["W", Exception], None] | None = None
    on_cancel: Callable[["W"], None] | None = None
    plan: Callable[[Session, dict], list[str]] | None = None
    resolve: Callable[[str], Step] | None = None
    on_retry: Callable[["W"], None] | None = None

    def step(self, op: "Operation", i: int | None = None) -> Step:
        i = op.current_step if i is None else i
        if self.resolve is not None:
            return self.resolve(op.steps[i]["name"])
        return self.steps[i]


WORKFLOWS: dict[str, Workflow] = {}
# Workflow types the controller leaves alone: their steps need something only the API processes
# have (Strata's AWS identity, for strata/functions: TM-AWS-2 gives the controller none). The API
# runs them itself, right after accepting them and when they are retried (type -> runner(platform,
# operation id)); the operation is recorded, visible and retryable like any other.
API_RUN: dict[str, Callable[[Any, str], None]] = {}


def workflow(type: str, *steps: Step, on_fail=None, on_cancel=None, plan=None, resolve=None,
             on_retry=None) -> Workflow:
    wf = Workflow(type, tuple(steps), on_fail, on_cancel, plan, resolve, on_retry)
    WORKFLOWS[type] = wf
    return wf


HISTORY_LIMIT = 40  # events kept per step; the oldest are dropped first


def step_event(steps: list[dict], i: int, event: str, detail: str | None = None) -> None:
    """Append to a step's event history (the operation's timeline)."""
    h = list(steps[i].get("history", []))
    h.append({"at": clock.now().isoformat(), "event": event, **({"detail": detail[:300]} if detail else {})})
    steps[i]["history"] = h[-HISTORY_LIMIT:]


# ---- submission and idempotency ---------------------------------------------------------------------

def request_hash(type: str, request: dict) -> str:
    return hashlib.sha256(json.dumps({"type": type, "request": request}, sort_keys=True,
                                     default=str).encode()).hexdigest()


def find_replay(db: Session, *, tenant_scope: str, scope_id: str, key: str | None, type: str,
                request: dict) -> Operation | None:
    """Return the original operation for a retry, or None. Same key, different payload: reject."""
    if not key:
        return None
    row = db.scalars(select(IdempotencyKey).where(IdempotencyKey.tenant_scope == tenant_scope,
                                                  IdempotencyKey.scope_id == scope_id,
                                                  IdempotencyKey.key == key)).first()
    if row is None:
        return None
    if row.expires_at <= clock.now():
        db.delete(row)  # after the window, the same key starts a new operation
        db.flush()
        return None
    if row.request_hash != request_hash(type, request):
        raise errors.IdempotencyMismatch(
            "this idempotency key was already used with a different request", scope=scope_id,
            next_step="Use a new idempotency key for a different request.", operation_id=row.operation_id)
    return db.get(Operation, row.operation_id)


def submit(db: Session, ctx: Ctx, *, type: str, tenant_id: str | None, scope_id: str, request: dict,
           ttl_hours: float, workspace_id: str | None = None, project_id: str | None = None,
           resource_id: str | None = None, idempotency_key: str | None = None,
           estimate: dict | None = None, trigger: str = "api", requires_approval: bool = False,
           params: dict | None = None) -> Operation:
    """`request` is what the client sent: the idempotency key's hash covers exactly that, so a retry
    of the same request matches. `params` carries internal workflow data and is never hashed."""
    wf = WORKFLOWS[type]
    names = wf.plan(db, {**request, **(params or {})}) if wf.plan else [s.name for s in wf.steps]
    op = Operation(
        tenant_id=tenant_id, workspace_id=workspace_id, project_id=project_id, resource_id=resource_id,
        type=type, state="awaiting_approval" if requires_approval else "accepted",
        steps=[{"name": n, "state": "pending", "attempts": 0, "waits": 0} for n in names],
        request={**request, **(params or {})}, trigger=trigger, requester_id=ctx.principal_id,
        on_behalf_of=ctx.person_id if ctx.is_delegated else None, actor_id=ctx.agent_id,
        delegation_id=ctx.delegation_id, client=ctx.client,
        correlation_id=ctx.correlation_id or ctx.request_id, idempotency_key=idempotency_key,
        estimate=estimate or {})
    db.add(op)
    db.flush()
    if idempotency_key:
        db.add(IdempotencyKey(tenant_scope=tenant_id or "platform", scope_id=scope_id, key=idempotency_key,
                              request_hash=request_hash(type, request), operation_id=op.id,
                              expires_at=clock.now() + timedelta(hours=ttl_hours)))
    audit(db, ctx, type, tenant_id=tenant_id, workspace_id=workspace_id, project_id=project_id,
          resource_id=resource_id, operation_id=op.id, result=op.state, policy="accepted")
    return op


def commit_or_replay(db: Session, *, tenant_scope: str, scope_id: str, key: str | None, type: str,
                     request: dict) -> Operation | None:
    """Commit; if a concurrent request with the same key won the race, return its operation."""
    try:
        db.commit()
        return None
    except IntegrityError:
        db.rollback()
        op = find_replay(db, tenant_scope=tenant_scope, scope_id=scope_id, key=key, type=type, request=request)
        if op is None:
            raise
        return op


# ---- engine ----------------------------------------------------------------------------------------

class SimulatedCrash(Exception):
    """Raised by a test fault hook to model a controller dying mid-step."""


class W:
    """What a workflow step can see and do."""

    def __init__(self, db: Session, op: Operation, platform):
        self.db = db
        self.op = op
        self.p = platform

    # -- lookups
    def tenant(self) -> Tenant:
        return self.db.get(Tenant, self.op.tenant_id)

    def project(self) -> Project | None:
        return self.db.get(Project, self.op.project_id) if self.op.project_id else None

    def resource(self, rid: str | None = None) -> Resource:
        res = self.db.get(Resource, rid or self.op.resource_id)
        if res is None:
            raise errors.PermanentStepError("resource no longer exists", "not_found")
        return res

    def children(self, res: Resource) -> list[Resource]:
        return list(self.db.scalars(select(Resource).where(Resource.parent_id == res.id,
                                                           Resource.deleted_at.is_(None))))

    def adapter(self, res: Resource) -> Adapter:
        return self.p.registry.get(res.service)

    def snapshot(self, res: Resource | None) -> Snapshot | None:
        if res is None:
            return None
        return Snapshot(res.id, res.tenant_id, res.workspace_id, res.project_id, res.parent_id, res.service,
                        res.kind, res.name, dict(res.spec), dict(res.observed), dict(res.outputs), res.region,
                        res.isolation, res.current_cu, res.generation, dict(res.placement))

    def plan_name(self, res: Resource | None = None) -> str:
        """The plan governing `res` (or this operation's project). Platform operations such as
        rollouts belong to no tenant, so the resource decides."""
        from .metering import project_plan, tenant_plan

        proj = self.db.get(Project, res.project_id) if res is not None and res.project_id else self.project()
        if proj is not None:
            return project_plan(self.db, proj).name
        tenant = self.db.get(Tenant, res.tenant_id) if res is not None else self.tenant()
        return tenant_plan(tenant).name

    # -- engine calls
    def secret_seed(self, res: Resource) -> str:
        """Deterministic per (operation, resource): a retried apply reproduces the same secret."""
        return self.p.vault.derive(f"{self.op.id}:{res.id}")

    def apply(self, res: Resource, action: str, **params) -> ApplyResult:
        adapter = self.adapter(res)
        parent = self.db.get(Resource, res.parent_id) if res.parent_id else None
        from .models import CellConfig

        if self.p.impaired and f"engine:{res.service}" in self.p.impaired:
            raise errors.Unavailable(f"{res.service} engine API is impaired", retry_after=30)
        tenant = self.db.get(Tenant, res.tenant_id)
        cell_cfg = self.db.get(CellConfig, tenant.cell) if tenant and tenant.cell else None
        if getattr(adapter, "wants_branch_databases", False) and res.project_id:
            # An engine that lives inside the project's Postgres (Vector: pgvector) is told which
            # branch databases the project has, read in this same transaction.
            from .adapters.mercury import db_name

            params.setdefault("branch_databases", [db_name(i) for i in self.db.scalars(select(Resource.id).where(
                Resource.project_id == res.project_id, Resource.service == "mercury", Resource.kind == "branch",
                Resource.deleted_at.is_(None)))])
        req = ActionRequest(self.op.id, action, self.snapshot(res), self.snapshot(parent), self.plan_name(res),
                            {"secret_seed": self.secret_seed(res), "cell_config": dict(cell_cfg.config) if cell_cfg else {},
                             **params})
        result = adapter.apply(req)
        if result.unsupported:
            raise errors.PermanentStepError(result.unsupported, "unsupported",
                                            next_step="This action is not available for this service.")
        if result.internal_state and adapter.manifest.published_state(result.internal_state) == "failed":
            res.observed = {**res.observed, **result.observed}
            raise errors.PermanentStepError(result.observed.get("error") or f"{res.service} reported a failure",
                                            "engine", next_step="See the resource's state reason.")
        self._store(res, adapter, result)
        res.last_operation_id = self.op.id
        return result

    def _store(self, res: Resource, adapter: Adapter, result: ApplyResult) -> None:
        if result.secrets:
            refs = dict(res.outputs.get("secret_refs", {}))
            for name, value in result.secrets.items():
                existing = self.db.get(Secret, refs[name].split("/")[-1].split("#")[0]) if name in refs else None
                if existing is not None and existing.deleted_at is None:
                    rotate_secret(self.db, self.p.vault, existing, value)
                    refs[name] = secret_ref(existing)
                else:
                    sec = put_secret(self.db, self.p.vault, tenant_id=res.tenant_id, project_id=res.project_id,
                                     region=res.region, name=f"{res.id}/{name}", value=value,
                                     environment_id=res.environment_id)
                    refs[name] = secret_ref(sec)
            result.outputs = {**result.outputs, "secret_refs": refs}
        if result.outputs:
            res.outputs = {**res.outputs, **result.outputs}
        if result.observed:
            res.observed = {**res.observed, **result.observed}
        if result.internal_state:
            res.internal_state = result.internal_state
        res.observed_at = clock.now()

    def observe(self, res: Resource) -> Observation:
        obs = self.adapter(res).observe(self.snapshot(res))
        res.internal_state = obs.internal_state
        if obs.observed:
            res.observed = {**res.observed, **obs.observed}
        res.observed_at = clock.now()
        return obs

    def published(self, res: Resource, internal: str) -> str:
        return self.adapter(res).manifest.published_state(internal)

    def transition(self, obj, state: str, reason: str | None = None) -> None:
        transition(obj, state, reason)

    def emit(self, type: str, res: Resource | None = None, **payload) -> None:
        self.db.add(Event(tenant_id=self.op.tenant_id, project_id=self.op.project_id,
                          resource_id=res.id if res else self.op.resource_id,
                          service=res.service if res else None, type=type, payload=payload))

    def log(self, message: str, level: str = "info", res: Resource | None = None, **attrs) -> None:
        if not self.op.tenant_id:
            return
        region = (res.region if res else None) or (self.project().region if self.project() else self.p.settings.region)
        write_log(self.db, tenant_id=self.op.tenant_id, project_id=self.op.project_id, region=region,
                  service=res.service if res else "control-plane", resource_id=res.id if res else None,
                  request_id=self.op.correlation_id, message=message, level=level,
                  operation_id=self.op.id, **attrs)


class Engine:
    def __init__(self, sessions, platform, lease_s: float = 30.0, batch: int = 50,
                 cells: set[str] | None = None, handles_global: bool = True, types: frozenset[str] | None = None):
        self.sessions = sessions
        self.p = platform
        self.cells = cells  # HA-07: None = every cell
        self.handles_global = handles_global
        self.lease = timedelta(seconds=lease_s)
        self.batch = batch
        self.worker_id = f"{socket.gethostname()}:{uuid.uuid4().hex[:8]}"
        self.fault_hook: Callable[[Operation, str], None] | None = None
        self.api_runner = False  # True: an API process's engine for API_RUN operations
        self.types = types  # None: every type; else only these (the controller's express lane)

    # -- scheduling
    def runnable(self) -> list[str]:
        """Pick work fairly: each tenant gets slots in proportion to its operation limit, not
        to how many operations it has queued (LIM-01)."""
        from .metering import tenant_plan

        now = clock.now()
        with self.sessions() as db:
            rows = db.execute(
                select(Operation.id, Operation.tenant_id).where(
                    Operation.state.in_(("accepted", "running")),
                    or_(Operation.next_attempt_at.is_(None), Operation.next_attempt_at <= now),
                    or_(Operation.lease_until.is_(None), Operation.lease_until < now),
                    *([Operation.type.notin_(list(API_RUN))] if API_RUN and not self.api_runner else []),
                    *([Operation.type.in_(list(self.types))] if self.types is not None else []),
                ).order_by(Operation.created_at).limit(self.batch * 20)).all()
            by_tenant: dict[str | None, list[str]] = {}
            served = None
            if self.cells is not None:
                served = set(db.scalars(select(Tenant.id).where(Tenant.cell.in_(self.cells))))
            for oid, tid in rows:
                if tid is None and not self.handles_global:
                    continue
                if tid is not None and served is not None and tid not in served:
                    continue
                by_tenant.setdefault(tid, []).append(oid)
            weights = {}
            for tid in by_tenant:
                t = db.get(Tenant, tid) if tid else None
                weights[tid] = tenant_plan(t).max_concurrent_operations if t else 50
        floor = min(weights.values(), default=1)
        picked: list[str] = []
        while len(picked) < self.batch and any(by_tenant.values()):
            for tid, ids in by_tenant.items():
                take = max(1, weights[tid] // max(floor, 1))
                picked.extend(ids[:take])
                del ids[:take]
        return picked[: self.batch]

    def claim(self, op_id: str) -> bool:
        now = clock.now()
        with self.sessions() as db:
            r = db.execute(update(Operation).where(
                Operation.id == op_id, or_(Operation.lease_until.is_(None), Operation.lease_until < now),
                Operation.state.in_(("accepted", "running")),
            ).values(lease_owner=self.worker_id, lease_until=now + self.lease)
             .execution_options(synchronize_session=False))
            db.commit()
            return r.rowcount == 1

    def run_once(self) -> int:
        n = 0
        for oid in self.runnable():
            if self.claim(oid):
                n += 1
                self.execute(oid)
        return n

    # -- execution
    def execute(self, op_id: str) -> None:
        while True:
            with self.sessions() as db:
                op = db.get(Operation, op_id)
                if op is None or op.lease_owner != self.worker_id or op.state in TERMINAL_OPS:
                    return
                wf = WORKFLOWS[op.type]
                if op.state == "accepted":
                    op.state = "running"
                if op.cancel_requested:
                    self._cancel(db, op, wf)
                    return
                if op.current_step >= len(op.steps):
                    self._succeed(db, op)
                    return
                step = wf.step(op)
                if op.project_id and op.tenant_id and op.type != "project.transfer_tenant":
                    proj = db.get(Project, op.project_id)
                    if proj is not None and proj.tenant_id != op.tenant_id:
                        # An operation never runs on a project its tenant no longer owns (PRJ-07).
                        db.rollback()
                        self._handle_error(op_id, step, errors.PermanentStepError(
                            "the project was transferred to another tenant", "conflict",
                            next_step="Nothing to do: the project's new owner manages it now."))
                        return
                cur = op.steps[op.current_step]
                if cur["state"] in ("pending", "running", "retrying", "error"):
                    steps = [dict(x) for x in op.steps]
                    if cur["state"] == "running":  # it was running when its worker stopped
                        step_event(steps, op.current_step, "resumed", "the previous attempt was interrupted")
                    elif cur["state"] == "error":
                        step_event(steps, op.current_step, f"attempt {cur['attempts'] + 1}")
                    else:
                        step_event(steps, op.current_step, "started")
                    steps[op.current_step]["state"] = "running"
                    steps[op.current_step].setdefault("started_at", clock.now().isoformat())
                    op.steps = steps
                    db.commit()
                    op = db.get(Operation, op_id)
                w = W(db, op, self.p)
                try:
                    outcome = step.fn(w)
                    if self.fault_hook:
                        self.fault_hook(op, step.name)
                except SimulatedCrash:
                    raise  # the process "dies": nothing after the step's own effects is recorded
                except Exception as exc:  # noqa: BLE001 - classified below
                    db.rollback()
                    self._handle_error(op_id, step, exc)
                    return
                steps = [dict(s) for s in op.steps]
                if isinstance(outcome, Wait):
                    steps[op.current_step]["waits"] += 1
                    if steps[op.current_step]["waits"] > step.max_waits:
                        db.rollback()
                        self._handle_error(op_id, step, errors.PermanentStepError(
                            f"{step.name} timed out: {outcome.reason}", "timeout",
                            next_step="Retry the operation; if it persists, contact support."))
                        return
                    if steps[op.current_step]["state"] != "waiting" or \
                            steps[op.current_step].get("waiting_for") != outcome.reason:
                        step_event(steps, op.current_step, "waiting", outcome.reason)
                    steps[op.current_step]["state"] = "waiting"
                    steps[op.current_step]["waiting_for"] = outcome.reason
                    op.steps = steps
                    op.next_attempt_at = clock.now() + timedelta(seconds=outcome.seconds)
                    op.lease_owner = op.lease_until = None
                    db.commit()
                    return
                steps[op.current_step].update(state="done", finished_at=clock.now().isoformat())
                steps[op.current_step].pop("waiting_for", None)
                step_event(steps, op.current_step, "completed")
                if isinstance(outcome, dict):
                    op.result = {**op.result, **outcome}
                op.steps = steps
                op.current_step += 1
                op.progress = int(100 * op.current_step / len(op.steps))
                op.lease_until = clock.now() + self.lease
                db.commit()

    def _succeed(self, db: Session, op: Operation) -> None:
        op.state, op.progress, op.finished_at = "succeeded", 100, clock.now()
        op.lease_owner = op.lease_until = None
        audit(db, SYSTEM, f"{op.type}.completed", tenant_id=op.tenant_id, project_id=op.project_id,
              resource_id=op.resource_id, operation_id=op.id, result="succeeded")
        db.commit()

    def _cancel(self, db: Session, op: Operation, wf: Workflow) -> None:
        if wf.on_cancel:
            wf.on_cancel(W(db, op, self.p))
        op.state, op.finished_at, op.failure_class = "cancelled", clock.now(), "cancelled"
        op.lease_owner = op.lease_until = None
        audit(db, SYSTEM, f"{op.type}.cancelled", tenant_id=op.tenant_id, project_id=op.project_id,
              resource_id=op.resource_id, operation_id=op.id, result="cancelled")
        db.commit()

    def _handle_error(self, op_id: str, step: Step, exc: Exception) -> None:
        if isinstance(exc, errors.StepError):
            klass, retryable, nxt = exc.failure_class, exc.retryable, exc.next_step
        elif isinstance(exc, errors.ControlPlaneError):
            klass = {"capacity_exhausted": "capacity", "admission_denied": "admission",
                     "quota_exceeded": "quota", "illegal_transition": "conflict"}.get(exc.code, exc.code)
            retryable = exc.code in ("capacity_exhausted", "throttled", "unavailable")
            nxt = exc.next_step
        else:
            logger.exception("step %s of %s failed", step.name, op_id)
            klass, retryable, nxt = "internal", True, "Retrying automatically."
        with self.sessions() as db:
            op = db.get(Operation, op_id)
            steps = [dict(s) for s in op.steps]
            if isinstance(exc, errors.ControlPlaneError) and exc.code == "unavailable" \
                    and steps[op.current_step]["waits"] < step.max_waits:
                # A dependency is unreachable: wait for it rather than spend the step's failure budget.
                steps[op.current_step]["waits"] += 1
                steps[op.current_step]["state"] = "waiting"
                steps[op.current_step]["last_error"] = public_error(exc)[:500]
                steps[op.current_step]["waiting_for"] = f"dependency unavailable: {public_error(exc)}"[:300]
                step_event(steps, op.current_step, "waiting", steps[op.current_step]["waiting_for"])
                op.steps = steps
                op.lease_owner = op.lease_until = None
                op.next_attempt_at = clock.now() + timedelta(
                    seconds=min(5 * 2 ** min(steps[op.current_step]["waits"], 4), 60))
                db.commit()
                return
            steps[op.current_step]["attempts"] += 1
            steps[op.current_step]["state"] = "error"
            steps[op.current_step]["last_error"] = public_error(exc)[:500]
            will_retry = retryable and op.attempts + 1 < self.p.settings.max_attempts
            step_event(steps, op.current_step, "retry scheduled" if will_retry else "failed", public_error(exc))
            op.steps = steps
            op.attempts += 1
            op.lease_owner = op.lease_until = None
            if will_retry:
                op.next_attempt_at = clock.now() + timedelta(
                    seconds=min(self.p.settings.backoff_base * 2 ** (op.attempts - 1), 300))
                op.failure_reason = public_error(exc)[:1000]
                db.commit()
                return
            op.state, op.finished_at = "failed", clock.now()
            op.failure_class, op.failure_reason = klass, public_error(exc)[:1000]
            op.next_step = nxt or "Fix the reported problem and retry with a new idempotency key."
            wf = WORKFLOWS[op.type]
            w = W(db, op, self.p)
            if wf.on_fail:
                try:
                    wf.on_fail(w, exc)
                except Exception:  # noqa: BLE001
                    logger.exception("on_fail for %s", op_id)
            w.log(f"operation {op.type} failed: {exc}", level="error", failure_class=klass)
            if op.tenant_id and op.trigger == "api":
                raise_alert(db, tenant_id=op.tenant_id, project_id=op.project_id, resource_id=op.resource_id,
                            kind="deployment_failed", severity="error",
                            reason=f"{op.type} failed ({klass}): {str(exc)[:300]}",
                            action_required=op.next_step, dedupe_key=f"opfail:{op.id}")
            audit(db, SYSTEM, f"{op.type}.failed", tenant_id=op.tenant_id, project_id=op.project_id,
                  resource_id=op.resource_id, operation_id=op.id, result="failed", failure_class=klass)
            db.commit()


def retry(db: Session, op: Operation, platform) -> Operation:
    """Retry a failed operation under the same ID, from the step that failed (Temporal's "reset
    to the failed activity"). Completed steps are not run again, so what they did (an engine
    allocation, a charge) is reused, not repeated."""
    if op.state != "failed":
        raise errors.Conflict(f"only a failed operation can be retried; this one is {op.state}", scope=op.id,
                              next_step="Wait for it to finish, or read its steps.")
    wf = WORKFLOWS[op.type]
    i = min(op.current_step, len(op.steps) - 1)
    steps = [dict(s) for s in op.steps]
    steps[i].update(state="retrying", waits=0)
    step_event(steps, i, "retried", "retry requested; completed steps are kept")
    op.steps = steps
    op.state, op.finished_at, op.attempts = "running", None, 0
    op.failure_class = op.failure_reason = op.next_step = None
    op.next_attempt_at = op.lease_owner = op.lease_until = None
    op.result = {**op.result, "retries": int(op.result.get("retries", 0)) + 1}
    if wf.on_retry:
        wf.on_retry(W(db, op, platform))
    return op


def release_stale_keys(db: Session) -> int:
    from sqlalchemy import delete

    return db.execute(delete(IdempotencyKey).where(IdempotencyKey.expires_at <= clock.now())).rowcount
