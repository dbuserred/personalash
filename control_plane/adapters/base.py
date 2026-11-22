"""The adapter contract (API-04): the one way an engine, application or agent runtime joins.

An adapter declares, in its manifest, its capabilities, actions, shapes, isolation tiers,
readiness and resume targets, limits per plan, usage meters, workflow triggers, recovery support,
backup coverage and how its internal states map onto the published set (API-08). It implements
validate, plan, apply, observe, health and usage. Every apply is idempotent, keyed by operation
ID, because a durable workflow may retry a step that already took effect. Unsupported actions
return an explicit result rather than failing obscurely.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from ..states import PUBLISHED_STATES

CONTRACT_VERSION = "1.0"

COMPUTE_ACTIONS = frozenset({"create", "update", "delete", "suspend", "resume"})


@dataclass(frozen=True)
class EntityKind:
    name: str
    parent: str | None  # parent kind; "service" for top-level entities
    compute: bool = False  # holds capacity, scales to zero, metered per CU-second
    actions: frozenset[str] = frozenset({"create", "update", "delete"})
    expires: bool = False  # supports an expiry (branches, sessions)


@dataclass(frozen=True)
class Trigger:
    """`on` is `event:<type>`, `schedule:<seconds>` or `failure:<type>` (API-06)."""
    on: str
    workflow: str


@dataclass(frozen=True)
class Manifest:
    service: str
    display_name: str
    version: str
    contract_version: str
    kinds: dict[str, EntityKind]
    isolation_tiers: tuple[str, ...]  # shared-workload | shared-logical | dedicated
    readiness_target_s: float
    resume_target_s: float | None
    limits: dict[str, dict[str, int]]  # plan -> limit name -> value (LIM-02)
    meters: dict[str, str]  # unit -> description (FIN-01)
    triggers: tuple[Trigger, ...] = ()
    recovery: dict[str, Any] = field(default_factory=dict)  # rto_s, rpo_s (HA-11, DAT-06)
    backup_coverage: tuple[str, ...] = ()  # what backups cover; empty = not backed up (DAT-04)
    dependencies: tuple[str, ...] = ()  # services that must be enabled first (PRJ-02)
    state_map: dict[str, str] = field(default_factory=dict)  # internal -> published
    data_retention_on_disable: str = "All data held by the service is deleted."
    # LIM-03: classes of work and the share of a resource's capacity reserved for each.
    workload_classes: dict[str, float] = field(default_factory=lambda: {"serving": 1.0})

    def published_state(self, internal: str) -> str:
        state = self.state_map.get(internal, internal)
        if state not in PUBLISHED_STATES:
            raise ValueError(f"{self.service}: internal state '{internal}' maps to unpublished '{state}'")
        return state

    def public(self) -> dict:
        return {
            "service": self.service, "display_name": self.display_name, "version": self.version,
            "contract_version": self.contract_version,
            "kinds": {k: {"parent": v.parent, "compute": v.compute, "actions": sorted(v.actions),
                          "expires": v.expires} for k, v in self.kinds.items()},
            "isolation_tiers": list(self.isolation_tiers),
            "readiness_target_s": self.readiness_target_s, "resume_target_s": self.resume_target_s,
            "limits": self.limits, "meters": self.meters,
            "triggers": [{"on": t.on, "workflow": t.workflow} for t in self.triggers],
            "recovery": self.recovery, "backup_coverage": list(self.backup_coverage),
            "dependencies": list(self.dependencies), "state_map": self.state_map,
            "workload_classes": self.workload_classes,
        }


@dataclass(frozen=True)
class Snapshot:
    """What an adapter sees of a resource. No control-plane session or ORM object leaks out."""
    id: str
    tenant_id: str
    workspace_id: str
    project_id: str | None
    parent_id: str | None
    service: str
    kind: str
    name: str
    spec: dict
    observed: dict
    outputs: dict
    region: str
    isolation: str
    current_cu: float
    generation: int
    placement: dict


@dataclass(frozen=True)
class ActionRequest:
    operation_id: str
    action: str
    resource: Snapshot
    parent: Snapshot | None
    plan: str
    params: dict = field(default_factory=dict)


@dataclass
class ApplyResult:
    internal_state: str = "ready"
    observed: dict = field(default_factory=dict)
    outputs: dict = field(default_factory=dict)
    # Secret values to store in the regional secret store. Outputs receive references only.
    secrets: dict[str, str] = field(default_factory=dict)
    unsupported: str | None = None

    @classmethod
    def not_supported(cls, action: str, service: str) -> "ApplyResult":
        return cls(internal_state="", unsupported=f"{service} does not support '{action}'")


@dataclass
class PlanResult:
    # Estimated usage for the action's first hour, by unit (FIN-05).
    estimate: dict[str, float] = field(default_factory=dict)
    capacity_cu: float = 0.0


@dataclass
class Observation:
    internal_state: str
    observed: dict = field(default_factory=dict)
    ready: bool = True  # query-ready, not merely "created" (CX-04)
    healthy: bool = True
    detail: str | None = None


@dataclass
class UsageRecord:
    unit: str
    quantity: float
    occurred_at: datetime
    key: str  # stable per (resource, interval): the ledger records each once


class Adapter(ABC):
    manifest: Manifest

    def validate(self, req: ActionRequest) -> list[str]:
        """Return problems with the request; empty means valid. Must not change anything."""
        kind = self.manifest.kinds.get(req.resource.kind)
        if kind is None:
            return [f"{self.manifest.service} has no entity kind '{req.resource.kind}'"]
        return []

    def plan(self, req: ActionRequest) -> PlanResult:
        return PlanResult()

    @abstractmethod
    def apply(self, req: ActionRequest) -> ApplyResult: ...

    @abstractmethod
    def observe(self, res: Snapshot) -> Observation: ...

    def health(self) -> dict:
        return {"status": "healthy"}

    def usage(self, res: Snapshot, since: datetime, until: datetime) -> list[UsageRecord]:
        return []

    def backup(self, res: Snapshot, backup_id: str) -> dict:
        """Return an artifact description; raise NotImplementedError if unsupported."""
        raise NotImplementedError

    def restore(self, artifact: dict, target: Snapshot, operation_id: str) -> ApplyResult:
        raise NotImplementedError

    # Point-in-time restore (DAT-02). Optional: an engine that offers it records changes from the
    # moment `enable_pitr` is called, and `backup` artifacts then carry a `pitr_point`.
    supports_pitr = False

    def enable_pitr(self, res: Snapshot, on: bool = True) -> dict:
        raise NotImplementedError

    def restore_to_point(self, base: dict, source: Snapshot, target: Snapshot, until: datetime,
                         operation_id: str) -> ApplyResult:
        raise NotImplementedError

    def run_workflow(self, name: str, res: Snapshot | None, params: dict) -> dict:
        """Steps of adapter-declared workflows (API-06). Must be idempotent."""
        return {}


class IncompatibleAdapter(Exception):
    pass


class AdapterRegistry:
    def __init__(self) -> None:
        self._adapters: dict[str, Adapter] = {}

    def register(self, adapter: Adapter) -> None:
        m = adapter.manifest
        if m.contract_version.split(".")[0] != CONTRACT_VERSION.split(".")[0]:
            raise IncompatibleAdapter(
                f"{m.service} implements contract {m.contract_version}, platform is {CONTRACT_VERSION}")
        for internal in m.state_map:
            m.published_state(internal)  # every mapping must land in the published set
        self._adapters[m.service] = adapter

    def get(self, service: str) -> Adapter:
        a = self._adapters.get(service)
        if a is None:
            from ..errors import InvalidRequest

            raise InvalidRequest(f"unknown service '{service}'", next_step=f"One of: {', '.join(self.names())}")
        return a

    def compatible(self, service: str) -> bool:
        m = self.get(service).manifest
        return m.contract_version.split(".")[0] == CONTRACT_VERSION.split(".")[0]

    def names(self) -> list[str]:
        return sorted(self._adapters)

    def all(self) -> list[Adapter]:
        return list(self._adapters.values())
