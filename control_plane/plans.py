"""Plans. Values here stand in for FinOps' free-tier and rate-card decisions (FIN-03), which
the PRD leaves open; they are configuration, not contract."""
from __future__ import annotations

from dataclasses import dataclass, field

HOUR = 3600
DAY = 24 * HOUR


@dataclass(frozen=True)
class Plan:
    name: str
    paid: bool
    # Hard cap on compute per billing period, in CU-seconds. None = no hard cap (budgets may
    # still block). Free plans always have one (FIN-03).
    compute_cap_cu_s: float | None
    storage_cap_bytes: int | None
    max_projects: int
    max_workspaces: int
    max_branches_per_database: int
    max_endpoints_per_branch: int
    max_entities_per_service: int
    max_concurrent_operations: int
    max_concurrent_resumes: int
    max_cu: int  # upper bound on an endpoint's max_cu
    max_min_cu: int  # the always-ready floor a plan may hold (SUB-09)
    must_suspend_when_idle: bool
    idle_window_s: int
    branch_max_ttl_s: int | None
    backup_interval_s: int
    backup_retention_s: int
    log_retention_s: int
    pitr_window_s: int  # 0 = no point-in-time restore (DAT-02 is paid only)
    isolation: frozenset[str]
    services: frozenset[str]
    restricted_egress: bool
    availability: str  # HA-10: every plan states its commitment
    price_multiplier: float  # 0 for free: usage is recorded, never charged
    extra: dict = field(default_factory=dict)
    # Egress per billing period, in bytes (FIN-03). None = not capped. Unverified accounts get the
    # smaller allowance until their email is verified.
    egress_cap_bytes: int | None = None
    unverified_egress_cap_bytes: int | None = None
    customer_managed_keys: bool = False  # CMP-02
    # Custom sign-in providers (`custom:<slug>`) per Strata project (strata/oauth). 0 = no limit.
    max_custom_auth_providers: int = 0
    # Strata end-user auth: SAML enterprise SSO (strata/saml), and SMS codes a project may send a day
    # (strata/phone.py; a cap against SMS pumping).
    enterprise_sso: bool = False
    sms_per_day: int = 50
    # OAuth apps registered with a Strata project's OAuth server (strata/oauth_server), dynamic
    # registrations included. 0 = no limit.
    max_oauth_clients: int = 0
    # Strata Cache (strata/cache; docs/strata.md, "Cache"): memory a project's keys may use (refused
    # writes beyond it), commands a second (HTTP API and TLS together), concurrent Redis-protocol
    # connections, and one HTTP request's size. Sized for staging's three m7i.large nodes (one
    # shared 1 GB Valkey): see docs/strata.md for why Pro isn't 1 GB there yet.
    cache_memory_bytes: int = 30 * 1024 ** 2
    cache_ops_per_s: int = 1_000
    cache_connections: int = 30
    cache_request_bytes: int = 1024 ** 2


ALL_SERVICES = frozenset({"mercury", "auth", "data_api", "storage", "analytics", "ec", "vector",
                          "cache"})  # cache: offered only with CP_STRATA_CACHE=on (strata/cache)

PLANS: dict[str, Plan] = {
    "free": Plan(
        "free", paid=False, compute_cap_cu_s=50 * HOUR, storage_cap_bytes=512 * 1024 ** 2,
        max_projects=2, max_workspaces=3, max_branches_per_database=3, max_endpoints_per_branch=2,
        max_entities_per_service=3, max_concurrent_operations=5, max_concurrent_resumes=2,
        max_cu=2, max_min_cu=0, must_suspend_when_idle=True, idle_window_s=300,
        branch_max_ttl_s=7 * DAY, backup_interval_s=DAY, backup_retention_s=DAY,
        log_retention_s=DAY, pitr_window_s=0, isolation=frozenset({"shared"}),
        services=ALL_SERVICES, restricted_egress=True,
        availability="No availability commitment. Developer private preview; free plans carry no SLA.",
        price_multiplier=0.0, egress_cap_bytes=5 * 1024 ** 3, unverified_egress_cap_bytes=100 * 1024 ** 2,
        max_custom_auth_providers=3, max_oauth_clients=3,
    ),
    "payg": Plan(
        "payg", paid=True, compute_cap_cu_s=None, storage_cap_bytes=None,
        max_projects=100, max_workspaces=50, max_branches_per_database=50, max_endpoints_per_branch=5,
        max_entities_per_service=50, max_concurrent_operations=50, max_concurrent_resumes=20,
        max_cu=16, max_min_cu=8, must_suspend_when_idle=False, idle_window_s=300,
        branch_max_ttl_s=None, backup_interval_s=HOUR, backup_retention_s=7 * DAY,
        log_retention_s=7 * DAY, pitr_window_s=7 * DAY, isolation=frozenset({"shared", "dedicated"}),
        services=ALL_SERVICES, restricted_egress=False,
        availability="99.9% monthly for critical management in regions with a qualified recovery "
                     "pair, from Phase 1 (HA-01). None during the private preview.",
        price_multiplier=1.0, enterprise_sso=True, sms_per_day=10_000,
        cache_memory_bytes=256 * 1024 ** 2, cache_ops_per_s=5_000, cache_connections=250,
        cache_request_bytes=8 * 1024 ** 2,
    ),
    "committed": Plan(
        "committed", paid=True, compute_cap_cu_s=None, storage_cap_bytes=None,
        max_projects=1000, max_workspaces=500, max_branches_per_database=200, max_endpoints_per_branch=10,
        max_entities_per_service=500, max_concurrent_operations=200, max_concurrent_resumes=100,
        max_cu=64, max_min_cu=32, must_suspend_when_idle=False, idle_window_s=900,
        branch_max_ttl_s=None, backup_interval_s=HOUR, backup_retention_s=30 * DAY,
        log_retention_s=30 * DAY, pitr_window_s=30 * DAY, isolation=frozenset({"shared", "dedicated"}),
        services=ALL_SERVICES, restricted_egress=False,
        availability="99.9% monthly for critical management (HA-01), with contract credits.",
        price_multiplier=0.85, customer_managed_keys=True, enterprise_sso=True, sms_per_day=100_000,
        cache_memory_bytes=1024 ** 3, cache_ops_per_s=10_000, cache_connections=1_000,
        cache_request_bytes=8 * 1024 ** 2,
    ),
}


def get_plan(name: str) -> Plan:
    return PLANS[name]
