"""Strata's built-in roles as AWS-style managed policies.

    StrataOwnerAccess          organization owners; owners of a workspace or project (there)
    StrataAdministratorAccess  organization administrators: everything but owner-only actions
    StrataDeveloperAccess      editors: viewer and editor actions
    StrataReadOnlyAccess       viewers: viewer actions

How a role decides a request is unchanged: the same role-binding check as before (authz.effective_level
against the level the call site requires). These documents say the same thing in the policy language,
from the catalog's levels, so they can be read, attached as boundaries or caps, and shown by the
simulator; tests check each one allows exactly the catalog actions of its level.
"""
from __future__ import annotations

from .catalog import ACTIONS, SERVICE
from .policy import Match, Policy

PREFIX = "managed:"


def _names(levels: set[str]) -> list[str]:
    return [f"{SERVICE}:{a.name}" for a in ACTIONS if a.level in levels]


def documents() -> dict[str, dict]:
    owner_only = _names({"owner-only"})
    return {
        "StrataOwnerAccess": {"Version": "2012-10-17", "Statement": [
            {"Sid": "OwnerAccess", "Effect": "Allow", "Action": f"{SERVICE}:*", "Resource": "*"}]},
        "StrataAdministratorAccess": {"Version": "2012-10-17", "Statement": [
            {"Sid": "AdministratorAccess", "Effect": "Allow", "NotAction": owner_only, "Resource": "*"}]},
        "StrataDeveloperAccess": {"Version": "2012-10-17", "Statement": [
            {"Sid": "DeveloperAccess", "Effect": "Allow", "Action": _names({"viewer", "editor"}), "Resource": "*"}]},
        "StrataReadOnlyAccess": {"Version": "2012-10-17", "Statement": [
            {"Sid": "ReadOnlyAccess", "Effect": "Allow", "Action": _names({"viewer"}), "Resource": "*"}]},
    }


DESCRIPTIONS = {
    "StrataOwnerAccess": "Organization owners, and owners of a workspace or project (there): every action.",
    "StrataAdministratorAccess": "Organization administrators: every action but the owner-only ones.",
    "StrataDeveloperAccess": "Editors: read and change projects, keys, branches, environments.",
    "StrataReadOnlyAccess": "Viewers: read projects, logs, metrics, backups; read-only SQL.",
}

_DOCS = documents()
POLICIES = {name: Policy.from_doc(name, doc, kind="managed", id=PREFIX + name) for name, doc in _DOCS.items()}


def for_level(level: int, *, tenant_admin_role: str | None = None) -> str:
    """The managed policy a role level stands for (3 = owner; an organization admin's is
    StrataAdministratorAccess)."""
    if level >= 3:
        return "StrataAdministratorAccess" if tenant_admin_role == "admin" else "StrataOwnerAccess"
    return {2: "StrataDeveloperAccess", 1: "StrataReadOnlyAccess"}.get(level, "StrataReadOnlyAccess")


def baseline(level: int, *, tenant_admin_role: str | None = None) -> Match:
    name = for_level(level, tenant_admin_role=tenant_admin_role)
    sid = POLICIES[name].statements[0].sid
    return Match(name, "managed", sid, "Allow", 0, PREFIX + name)


def get(policy_id: str) -> Policy | None:
    if policy_id.startswith(PREFIX):
        return POLICIES.get(policy_id[len(PREFIX):])
    return None


def views() -> list[dict]:
    return [{"id": PREFIX + n, "name": n, "managed": True, "description": DESCRIPTIONS[n], "document": d}
            for n, d in _DOCS.items()]
