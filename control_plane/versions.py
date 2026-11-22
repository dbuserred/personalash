"""API versions and endpoints (API-01).

Versions: `/v1` is the major version; within it, a client may pin a dated revision with the
`CP-API-Version` header. Additive changes ship as a new revision; a client pinned to an earlier
one keeps receiving responses in that revision's shape, unchanged, for the deprecation period.
Breaking changes need a new major version.

Endpoints: requests from the configured private networks arrive through the private endpoint
(for example over a cloud private link). They pass the same authentication, authorization,
limits and audit as public requests; the only difference is that a tenant can require it
(`policy.management_access = "private_only"`).
"""
from __future__ import annotations

import ipaddress
import json
from datetime import date

from . import errors

CURRENT = "2026-11-01"
# Each revision and what it added, so earlier pins can be served without it.
REVISIONS: dict[str, dict] = {
    "2026-01-01": {"summary": "developer preview"},
    "2026-11-01": {"summary": "public free tier: templates and environments",
                   "added_fields": {"project": ["template"], "resource": ["environment_id"]}},
}
DEPRECATION_MONTHS = 12


def resolve(header: str | None) -> str:
    if not header:
        return CURRENT
    if header not in REVISIONS:
        raise errors.InvalidRequest(f"unknown API version {header}",
                                    next_step=f"Pin one of {sorted(REVISIONS)} (CP-API-Version header).")
    return header


def _kind(obj: dict) -> str | None:
    oid = obj.get("id")
    if not isinstance(oid, str):
        return None
    return {"prj": "project", "res": "resource"}.get(oid.split("_", 1)[0])


def _later_fields(version: str) -> dict[str, set]:
    out: dict[str, set] = {}
    for rev, info in REVISIONS.items():
        if rev > version:
            for kind, fields in info.get("added_fields", {}).items():
                out.setdefault(kind, set()).update(fields)
    return out


def shape(body: bytes, version: str) -> bytes:
    """A response as a client pinned to `version` expects it: fields added later removed."""
    if version == CURRENT:
        return body
    drop = _later_fields(version)
    if not drop:
        return body

    def walk(x):
        if isinstance(x, dict):
            k = _kind(x)
            return {key: walk(v) for key, v in x.items() if not (k and key in drop.get(k, ()))}
        if isinstance(x, list):
            return [walk(v) for v in x]
        return x

    return json.dumps(walk(json.loads(body))).encode()


def published() -> dict:
    return {"current": CURRENT, "header": "CP-API-Version", "deprecation_months": DEPRECATION_MONTHS,
            "revisions": [{"version": v, **{k: i[k] for k in ("summary",)},
                           "supported_until": "current" if v == CURRENT else _until(v)}
                          for v, i in sorted(REVISIONS.items())]}


def _until(version: str) -> str:
    later = sorted(v for v in REVISIONS if v > version)
    d = date.fromisoformat(later[0]) if later else date.fromisoformat(version)
    m = d.month - 1 + DEPRECATION_MONTHS
    return date(d.year + m // 12, m % 12 + 1, 1).isoformat()


def network_of(host: str | None, private_networks: tuple[str, ...]) -> str:
    try:
        ip = ipaddress.ip_address(host or "")
    except ValueError:
        return "public"
    return "private" if any(ip in ipaddress.ip_network(n) for n in private_networks) else "public"
