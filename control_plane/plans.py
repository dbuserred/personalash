"""Plan catalogue. Plans are code-defined so quotas are versioned with the service."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Plan:
    name: str
    max_resources: int
    max_units: int  # sum of `size` across live resources
    max_api_keys: int
    allowed_kinds: frozenset[str]


RESOURCE_KINDS = frozenset({"database", "cache", "queue", "worker", "duckdb"})

PLANS: dict[str, Plan] = {
    "free": Plan("free", max_resources=3, max_units=3, max_api_keys=3,
                 allowed_kinds=frozenset({"database", "cache", "duckdb"})),
    "pro": Plan("pro", max_resources=25, max_units=100, max_api_keys=20,
                allowed_kinds=RESOURCE_KINDS),
    "enterprise": Plan("enterprise", max_resources=500, max_units=5000, max_api_keys=200,
                       allowed_kinds=RESOURCE_KINDS),
}


def get_plan(name: str) -> Plan:
    return PLANS[name]
