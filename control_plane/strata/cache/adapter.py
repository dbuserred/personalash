"""Strata Cache as a project service ("cache"): enabling it is service.enable (a durable operation,
like every engine), disabling it is service.disable, and deleting the project tears it down with
the rest.

The adapter's own part is small, because the cluster is shared and already running: `create`
reports the service booting; the readiness step (platform.engine_checks["cache"], service.py
provision_check) creates the project's row and ACL user and signs in as it, so the service is
"ready" only once the HTTP API can really use it. `delete` removes every key under the project's
prefix, its ACL user (closing its connections) and its proxy entry; it is idempotent, and a cache
that doesn't answer makes the step fail and be retried, never skipped.

The adapter is registered whether or not CP_STRATA_CACHE is on, so a project that had a cache can
still be deleted after the switch is turned off; the catalog hides it and enabling is refused.
"""
from __future__ import annotations

from ...adapters.base import (CONTRACT_VERSION, ActionRequest, Adapter, ApplyResult, EntityKind, Manifest,
                              Observation, Snapshot)
from ...errors import StepError
from ...plans import PLANS

_STATES = {"booting": "creating", "ready": "ready", "deleting": "deleting", "error": "failed",
           "impaired": "degraded"}


def _limits() -> dict:
    return {name: {"cache_memory_bytes": p.cache_memory_bytes, "cache_ops_per_s": p.cache_ops_per_s,
                   "cache_connections": p.cache_connections, "cache_request_bytes": p.cache_request_bytes}
            for name, p in PLANS.items()}


class CacheAdapter(Adapter):
    manifest = Manifest(
        service="cache", display_name="Cache", version="1.0", contract_version=CONTRACT_VERSION,
        kinds={"service": EntityKind("service", None)}, isolation_tiers=("shared-logical",),
        readiness_target_s=10, resume_target_s=None, limits=_limits(),
        meters={"cache.commands": "Commands run (HTTP API and Redis protocol)",
                "cache.byte_hours": "Memory held by the project's keys, in byte-hours"},
        backup_coverage=(), state_map=_STATES,
        recovery={"rpo_s": 1, "note": "append-only file on the cache's volume (fsync every second); not backed up"},
        data_retention_on_disable="Every key in the project's cache is deleted, its Redis user is removed and "
                                  "connections using it are closed.")

    def __init__(self):
        self.platform = None
        self.calls: list[tuple[str, str, str]] = []

    def bind(self, platform) -> None:
        self.platform = platform

    def _backend(self):
        from .service import backend

        if self.platform is None:
            raise StepError("the cache adapter isn't bound to the platform", "dependency")
        return backend(self.platform)

    def apply(self, req: ActionRequest) -> ApplyResult:
        self.calls.append((req.operation_id, req.resource.id, req.action))
        if req.action == "create":
            return ApplyResult("booting", observed={"error": None},
                               outputs={"prefix": f"p:{req.resource.project_id}:" if req.resource.project_id else None})
        if req.action == "delete":
            from .backend import CommandError, Unreachable
            from .service import delete_everything

            if req.resource.project_id:
                try:
                    delete_everything(self._backend(), req.resource.project_id)
                except (Unreachable, CommandError) as exc:
                    raise StepError(f"the cache didn't delete the project's keys yet: {exc}", "dependency") from None
            return ApplyResult("deleting")
        return ApplyResult.not_supported(req.action, "cache")

    def observe(self, res: Snapshot) -> Observation:
        if res.observed.get("error"):
            return Observation("error", ready=False, healthy=False, detail=res.observed["error"])
        from .backend import CommandError, Unreachable

        try:
            self._backend().admin("PING")
        except (Unreachable, CommandError, StepError) as exc:
            return Observation("booting", ready=False, healthy=False, detail=f"the cache isn't answering: {exc}")
        return Observation("ready")

    def health(self) -> dict:
        from .backend import CommandError, Unreachable

        if self.platform is None or not getattr(self.platform.settings, "strata_cache", False):
            return {"status": "healthy", "detail": "not offered"}
        try:
            self._backend().admin("PING")
        except (Unreachable, CommandError) as exc:
            return {"status": "impaired", "detail": str(exc)}
        return {"status": "healthy"}
