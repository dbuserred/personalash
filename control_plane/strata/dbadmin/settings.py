"""Database settings that are safe to change, within the plan's caps.

  statement_timeout for anon / authenticated   ALTER ROLE <role> IN DATABASE <db> SET ...
  idle_in_transaction_session_timeout          ALTER DATABASE <db> SET ...
  work_mem (the default for every connection)  ALTER DATABASE <db> SET ...

The owner role can't ALTER ROLE, so the platform makes these changes, as the engine's admin, from
values it has validated and formats itself (integers with a unit, role and database names it
chose): nothing a person typed reaches that connection. SET ROLE doesn't apply a role's settings,
so the data plane reads the roles' timeouts and applies them with SET LOCAL on every API request
(ProjectDB.connect), each one capped again there; the data plane's own 20 s wall-clock deadline
stays above them all.
"""
from __future__ import annotations

from ... import errors

# The API's statement_timeout is 15 s (dataplane.STATEMENT_TIMEOUT); a role's can only be lower.
CAPS = {
    "free": {"statement_timeout_ms": 15_000, "idle_in_transaction_ms": 60_000, "work_mem_mb": 16},
    "payg": {"statement_timeout_ms": 15_000, "idle_in_transaction_ms": 300_000, "work_mem_mb": 64},
    "committed": {"statement_timeout_ms": 15_000, "idle_in_transaction_ms": 600_000, "work_mem_mb": 256},
}
MINIMUM = {"statement_timeout_ms": 100, "idle_in_transaction_ms": 1_000, "work_mem_mb": 1}
ROLE_KEYS = ("statement_timeout", "idle_in_transaction_session_timeout")


def caps(plan: str) -> dict:
    return CAPS.get(plan, CAPS["free"])


def _ms(value: str) -> int | None:
    """A timeout as Postgres stores it ('5s', '1500ms', '2min', '5000') in milliseconds."""
    v = (value or "").strip().lower()
    for unit, mult in (("ms", 1), ("min", 60_000), ("s", 1000), ("h", 3_600_000)):
        if v.endswith(unit) and v[: -len(unit)].strip().isdigit():
            return int(v[: -len(unit)]) * mult
    return int(v) if v.isdigit() else None


def api_role_settings(conn, roles: tuple[str, str]) -> dict[str, list[tuple[str, str]]]:
    """{db role: [(setting, value)]} for SET LOCAL in ProjectDB.connect: only the timeouts, each
    capped at the API's statement_timeout."""
    from ..dataplane import STATEMENT_TIMEOUT
    from .catalog import role_settings

    cap = _ms(STATEMENT_TIMEOUT)
    out: dict[str, list[tuple[str, str]]] = {}
    for role, cfg in role_settings(conn, list(roles)).items():
        items = []
        for k in ROLE_KEYS:
            ms = _ms(cfg.get(k, ""))
            if ms:
                items.append((k, f"{min(ms, cap)}ms"))
        if items:
            out[role] = items
    return out


def view(conn, pdb) -> dict:
    from .catalog import database_facts, database_settings, role_settings

    rs = role_settings(conn, [pdb.anon, pdb.authenticated])
    dbs = database_settings(conn)
    work_mem = dbs.get("work_mem")
    return {
        "facts": database_facts(conn),
        "settings": {
            "anon_statement_timeout_ms": _ms(rs[pdb.anon].get("statement_timeout", "")),
            "authenticated_statement_timeout_ms": _ms(rs[pdb.authenticated].get("statement_timeout", "")),
            "idle_in_transaction_ms": _ms(dbs.get("idle_in_transaction_session_timeout", "")),
            "work_mem_mb": int(work_mem[:-2]) if work_mem and work_mem.endswith("MB") and work_mem[:-2].isdigit() else None,
        },
        "caps": caps(pdb.plan), "minimum": MINIMUM, "defaults": {"statement_timeout_ms": _ms("15s")},
    }


def statements(pdb, database: str, changes: dict) -> list[str]:
    """The admin's statements for `changes` ({key: int | None}; None resets to the default)."""
    cap = caps(pdb.plan)
    out = []

    def bounded(key, unit_key):
        v = changes[key]
        if v is None:
            return None
        if isinstance(v, bool) or not isinstance(v, int) or not MINIMUM[unit_key] <= v <= cap[unit_key]:
            raise errors.InvalidRequest(f"{key} must be between {MINIMUM[unit_key]} and {cap[unit_key]} on this plan",
                                        next_step="Upgrade the plan for higher limits." if isinstance(v, int) and
                                        v > cap[unit_key] else None)
        return v

    for key, role in (("anon_statement_timeout_ms", pdb.anon), ("authenticated_statement_timeout_ms", pdb.authenticated)):
        if key in changes:
            v = bounded(key, "statement_timeout_ms")
            out.append(f'ALTER ROLE "{role}" IN DATABASE "{database}" '
                       + ("RESET statement_timeout" if v is None else f"SET statement_timeout = '{v}ms'"))
    if "idle_in_transaction_ms" in changes:
        v = bounded("idle_in_transaction_ms", "idle_in_transaction_ms")
        out.append(f'ALTER DATABASE "{database}" ' + ("RESET idle_in_transaction_session_timeout" if v is None
                                                     else f"SET idle_in_transaction_session_timeout = '{v}ms'"))
    if "work_mem_mb" in changes:
        v = bounded("work_mem_mb", "work_mem_mb")
        out.append(f'ALTER DATABASE "{database}" ' + ("RESET work_mem" if v is None else f"SET work_mem = '{v}MB'"))
    return out
