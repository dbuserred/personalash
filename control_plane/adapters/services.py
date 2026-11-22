"""Developer services enabled per project: Auth, Data API and Storage (PRJ-02).

Their implementations belong to the Developer Offering PRD. Here each is an adapter with the
same contract obligations as an engine: declared limits per plan (LIM-02), usage meters,
dependencies, readiness and backup coverage. The data plane they front is simulated.
"""
from __future__ import annotations

import threading

from .base import (CONTRACT_VERSION, ActionRequest, Adapter, ApplyResult, EntityKind, Manifest, Observation,
                   Snapshot)


class SimpleServiceAdapter(Adapter):
    def __init__(self, manifest: Manifest, outputs):
        self.manifest = manifest
        self._outputs = outputs
        self.fail_next: dict[str, str] = {}  # test hook: project_id -> error message
        self.calls: list[tuple[str, str, str]] = []
        self._lock = threading.Lock()

    def apply(self, req: ActionRequest) -> ApplyResult:
        kind = self.manifest.kinds[req.resource.kind]
        if req.action not in kind.actions:
            return ApplyResult.not_supported(req.action, f"{self.manifest.service} {req.resource.kind}")
        with self._lock:
            self.calls.append((req.operation_id, req.resource.id, req.action))
            msg = self.fail_next.pop(req.resource.project_id or "", None)
            if msg:
                return ApplyResult("error", observed={"error": msg})
        if req.action == "delete":
            return ApplyResult("deleting")
        return ApplyResult("ready", outputs=self._outputs(req.resource))

    def observe(self, res: Snapshot) -> Observation:
        if res.observed.get("error"):
            return Observation("error", ready=False, healthy=False, detail=res.observed["error"])
        return Observation("ready")


_STATES = {"provisioning": "creating", "ready": "ready", "deleting": "deleting", "error": "failed",
           "impaired": "degraded"}


def auth_adapter() -> SimpleServiceAdapter:
    m = Manifest(
        service="auth", display_name="Application Auth", version="1.0", contract_version=CONTRACT_VERSION,
        kinds={"service": EntityKind("service", None)}, isolation_tiers=("shared-logical",),
        readiness_target_s=10, resume_target_s=None,
        limits={"free": {"monthly_active_users": 50_000}, "payg": {"monthly_active_users": 1_000_000},
                "committed": {"monthly_active_users": 10_000_000}},
        meters={"auth.mau": "Monthly active app users"},
        backup_coverage=("app users", "auth configuration"), state_map=_STATES,
        data_retention_on_disable="App users and auth configuration are deleted; signing keys are revoked.")
    return SimpleServiceAdapter(m, lambda r: {"auth_url": f"https://{r.project_id}.auth.{r.region}.cp.example",
                                              "jwks_url": f"https://{r.project_id}.auth.{r.region}.cp.example/jwks"})


def data_api_adapter() -> SimpleServiceAdapter:
    m = Manifest(
        service="data_api", display_name="Data API (REST)", version="1.0", contract_version=CONTRACT_VERSION,
        kinds={"service": EntityKind("service", None)}, isolation_tiers=("shared-logical",),
        readiness_target_s=10, resume_target_s=None,
        limits={"free": {"requests_per_second": 50}, "payg": {"requests_per_second": 2000},
                "committed": {"requests_per_second": 20000}},
        meters={"data_api.requests": "REST requests served"},
        dependencies=("mercury",), backup_coverage=("API configuration",), state_map=_STATES,
        data_retention_on_disable="Only API configuration is removed; database data is unaffected.")
    return SimpleServiceAdapter(m, lambda r: {"rest_url": f"https://{r.project_id}.data.{r.region}.cp.example/rest/v1",
                                              "auth": "publishable key, plus app-user tokens for row access"})


def storage_adapter() -> SimpleServiceAdapter:
    m = Manifest(
        service="storage", display_name="Storage", version="1.0", contract_version=CONTRACT_VERSION,
        kinds={"service": EntityKind("service", None), "bucket": EntityKind("bucket", "service")},
        isolation_tiers=("shared-logical",), readiness_target_s=10, resume_target_s=None,
        limits={"free": {"storage_bytes": 1024 ** 3, "buckets": 5},
                "payg": {"storage_bytes": 0, "buckets": 100}, "committed": {"storage_bytes": 0, "buckets": 1000}},
        meters={"storage.byte_hour": "Stored bytes over time", "storage.egress_bytes": "Bytes served"},
        backup_coverage=("stored files",), state_map=_STATES,
        data_retention_on_disable="All buckets and stored files are deleted.")
    return SimpleServiceAdapter(m, lambda r: {"bucket_url": f"https://{r.project_id}.storage.{r.region}.cp.example/{r.name}"}
                                if r.kind == "bucket" else {"storage_url": f"https://{r.project_id}.storage.{r.region}.cp.example"})


WORKSPACE_KINDS = ("notebook", "sql_file", "dataset")


class WorkspaceAdapter(Adapter):
    """Workspace resources (TEN-07): exist without any project, same lifecycle, audit and metering."""

    manifest = Manifest(
        service="workspace", display_name="Workspace resources", version="1.0", contract_version=CONTRACT_VERSION,
        kinds={k: EntityKind(k, None) for k in WORKSPACE_KINDS}, isolation_tiers=("shared-logical",),
        readiness_target_s=2, resume_target_s=None,
        limits={"free": {"workspace_resources": 100}, "payg": {"workspace_resources": 10_000},
                "committed": {"workspace_resources": 100_000}},
        meters={"workspace.byte_hour": "Workspace resource storage"},
        state_map={"ready": "ready", "deleting": "deleting"})

    def apply(self, req: ActionRequest) -> ApplyResult:
        if req.action == "delete":
            return ApplyResult("deleting")
        content = req.resource.spec.get("content", "")
        return ApplyResult("ready", observed={"size_bytes": len(str(content).encode())})

    def observe(self, res: Snapshot) -> Observation:
        return Observation("ready")
