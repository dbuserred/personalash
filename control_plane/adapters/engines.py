"""Elastic Compute (EC) and Vector search: two engines one depends on the other (cross-engine
orchestration).

EC is a dedicated compute allocation for a project, charged once when it is allocated. Vector
search runs on the project's EC allocation, so enabling Vector starts EC first (its manifest
declares the dependency), all under one operation, and Vector is ready only once both pass their
readiness checks.

Both data planes are simulated, like the developer services: an engine reports "ready" after a
few readiness probes, the way a real one does after booting. Test hooks let a test hold an engine
before it is ready, or make its next setup fail, to model an interruption.
"""
from __future__ import annotations

import threading

from .base import CONTRACT_VERSION, ActionRequest, Adapter, ApplyResult, EntityKind, Manifest, Observation, Snapshot

_STATES = {"provisioning": "creating", "booting": "creating", "ready": "ready", "deleting": "deleting",
           "error": "failed", "impaired": "degraded"}


class _SimulatedEngine(Adapter):
    probes_to_ready = 2  # readiness probes before the engine reports ready

    def __init__(self):
        self.fail_next: dict[str, str] = {}   # test hook: project_id -> error for the next setup
        self.hold: set[str] = set()           # test hook: project_ids whose engine stays not ready
        self.calls: list[tuple[str, str, str]] = []
        self._probes: dict[str, int] = {}
        self._lock = threading.Lock()

    def _outputs(self, req: ActionRequest) -> dict:
        return {}

    def apply(self, req: ActionRequest) -> ApplyResult:
        if req.action not in self.manifest.kinds[req.resource.kind].actions:
            return ApplyResult.not_supported(req.action, f"{self.manifest.service} {req.resource.kind}")
        with self._lock:
            self.calls.append((req.operation_id, req.resource.id, req.action))
            msg = self.fail_next.pop(req.resource.project_id or "", None)
        if msg:
            return ApplyResult("error", observed={"error": msg})
        if req.action == "delete":
            return ApplyResult("deleting")
        return ApplyResult("booting", observed={"error": None}, outputs=self._outputs(req))

    def observe(self, res: Snapshot) -> Observation:
        if res.observed.get("error"):
            return Observation("error", ready=False, healthy=False, detail=res.observed["error"])
        with self._lock:
            if res.project_id in self.hold:
                return Observation("booting", ready=False, detail="readiness check pending")
            n = self._probes[res.id] = self._probes.get(res.id, 0) + 1
        if n < self.probes_to_ready:
            return Observation("booting", ready=False, detail="readiness check pending")
        return Observation("ready")


class ElasticComputeAdapter(_SimulatedEngine):
    manifest = Manifest(
        service="ec", display_name="Elastic Compute", version="1.0", contract_version=CONTRACT_VERSION,
        kinds={"service": EntityKind("service", None)}, isolation_tiers=("dedicated",),
        readiness_target_s=60, resume_target_s=None,
        limits={"free": {"ec_vcpus": 2}, "payg": {"ec_vcpus": 32}, "committed": {"ec_vcpus": 256}},
        meters={"ec.allocation": "A dedicated compute allocation, charged once when it is made"},
        backup_coverage=(), state_map=_STATES,
        data_retention_on_disable="The compute allocation is released; engines running on it stop.")

    def _outputs(self, req: ActionRequest) -> dict:
        # One allocation per EC resource: the same ID however many times setup is retried.
        return {"allocation_id": f"eca_{req.resource.id[-12:]}",
                "vcpus": int(req.resource.spec.get("vcpus", 2))}


class VectorAdapter(_SimulatedEngine):
    manifest = Manifest(
        service="vector", display_name="Vector search", version="1.0", contract_version=CONTRACT_VERSION,
        kinds={"service": EntityKind("service", None)}, isolation_tiers=("dedicated",),
        readiness_target_s=60, resume_target_s=None,
        limits={"free": {"vector_dimensions": 1536}, "payg": {"vector_dimensions": 4096},
                "committed": {"vector_dimensions": 16000}},
        meters={"vector.queries": "Similarity queries served"},
        dependencies=("ec",), backup_coverage=("vector indexes",), state_map=_STATES,
        data_retention_on_disable="Vector indexes are deleted; the EC allocation stays.")

    def apply(self, req: ActionRequest) -> ApplyResult:
        if req.action == "create" and not req.resource.spec.get("ec_allocation_id"):
            return ApplyResult("error", observed={"error": "vector search needs an EC allocation to run on"})
        return super().apply(req)

    def _outputs(self, req: ActionRequest) -> dict:
        return {"ec_allocation_id": req.resource.spec.get("ec_allocation_id"),
                "query_url": f"https://{req.resource.project_id}.vector.{req.resource.region}.cp.example"}
