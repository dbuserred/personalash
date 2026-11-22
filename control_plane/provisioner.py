"""Provisioner interface: the boundary between the control plane and the data plane.

Implementations must be idempotent: `apply` may be called repeatedly for the same
(resource, generation) after crashes or lease expiry, and `destroy` must succeed if the
underlying infrastructure is already gone.
"""
from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Any, Protocol


@dataclass(frozen=True)
class ResourceSnapshot:
    id: str
    tenant_id: str
    name: str
    kind: str
    size: int
    spec: dict[str, Any]
    generation: int


class ProvisionError(Exception):
    """Raise for retryable failures. `permanent=True` skips remaining retries."""

    def __init__(self, message: str, permanent: bool = False):
        super().__init__(message)
        self.permanent = permanent


class Provisioner(Protocol):
    def apply(self, res: ResourceSnapshot) -> dict[str, Any]:
        """Create or update the resource to match `res`; return outputs (endpoints, etc.)."""

    def destroy(self, res: ResourceSnapshot) -> None:
        """Tear the resource down."""


class InMemoryProvisioner:
    """Simulated data plane. Namespaces everything by tenant so isolation is observable."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.state: dict[tuple[str, str], ResourceSnapshot] = {}
        self.calls: list[tuple[str, str, int]] = []
        # Test hook: resource name -> number of upcoming apply() calls that should fail.
        self.fail_next: dict[str, int] = {}
        self.fail_permanently: set[str] = set()

    def apply(self, res: ResourceSnapshot) -> dict[str, Any]:
        with self._lock:
            self.calls.append(("apply", res.id, res.generation))
            if res.name in self.fail_permanently:
                raise ProvisionError(f"invalid spec for {res.name}", permanent=True)
            if self.fail_next.get(res.name, 0) > 0:
                self.fail_next[res.name] -= 1
                raise ProvisionError(f"transient failure provisioning {res.name}")
            self.state[(res.tenant_id, res.id)] = res
        host = f"{res.name}.{res.tenant_id}.{res.kind}.internal"
        return {"endpoint": host, "capacity_units": res.size}

    def destroy(self, res: ResourceSnapshot) -> None:
        with self._lock:
            self.calls.append(("destroy", res.id, res.generation))
            self.state.pop((res.tenant_id, res.id), None)


class KindRouter:
    """Dispatches each resource to the provisioner registered for its kind."""

    def __init__(self, routes: dict[str, Provisioner], default: Provisioner | None = None) -> None:
        self.routes = routes
        self.default = default

    def _for(self, res: ResourceSnapshot) -> Provisioner:
        p = self.routes.get(res.kind, self.default)
        if p is None:
            raise ProvisionError(f"no provisioner for kind '{res.kind}'", permanent=True)
        return p

    def apply(self, res: ResourceSnapshot) -> dict[str, Any]:
        return self._for(res).apply(res)

    def destroy(self, res: ResourceSnapshot) -> None:
        self._for(res).destroy(res)
