"""Degraded modes (HA-06): how each function behaves when a dependency is impaired.

Describe, list, health and operation status stay available wherever possible. Changes that need
authorization fail closed when authorization can't be established. Usage is never lost: while the
metering store is impaired it waits in an outbox and is recorded once on recovery.
"""
from __future__ import annotations

DEPENDENCIES = ("identity", "secrets", "metering", "global_directory", "recovery_store", "engine")

MODES: dict[str, dict[str, str]] = {
    "identity": {
        "reads": "served for callers authenticated in the last 60 s (cached); others refused",
        "changes": "fail closed: authorization cannot be established",
        "running_workloads": "unaffected (data plane)",
    },
    "secrets": {
        "reads": "served",
        "changes": "credential reveal, rotation and new endpoints fail closed; other changes proceed",
        "running_workloads": "unaffected",
    },
    "metering": {
        "reads": "served; usage views may be stale and show their timestamp",
        "changes": "proceed; usage is held in an outbox and recorded once on recovery (none lost)",
        "running_workloads": "unaffected",
    },
    "global_directory": {
        "reads": "served for existing tenants (the directory is off the request path)",
        "changes": "proceed for existing tenants; new sign-ups fail closed",
        "running_workloads": "unaffected",
    },
    "recovery_store": {
        "reads": "served",
        "changes": "fail closed: a Tier 0 change is confirmed only once durable in the recovery region",
        "running_workloads": "unaffected",
    },
    "engine": {
        "reads": "describe, list and health served; health shows the engine degraded",
        "changes": "accepted as operations, which wait and resume when the engine API returns",
        "running_workloads": "the engine's own behaviour",
    },
}


def published() -> dict:
    return MODES
