"""Custom roles, for role-based row-level security.

A custom role is `<owner>_c_<name>`: NOLOGIN, NOINHERIT, and none of SUPERUSER, CREATEDB,
CREATEROLE, REPLICATION or BYPASSRLS, ever. It is granted to `authenticated` (and optionally
`anon`) WITH INHERIT TRUE, so a policy `TO <name>` applies to those callers and table grants to it
take effect for them. Postgres roles belong to the whole engine, not one database, and the owner
role can't create them, so the platform does, as the engine's admin, from a validated name under
the project's own prefix (the prefix also makes the project's deletion drop them, with the owner's
other derived roles). The platform's roles (the owner, anon, authenticated, readonly, endpoint
logins) are listed but never changed here: no passwords, no attributes (TM-DBADMIN-2).
"""
from __future__ import annotations

from ... import errors
from .sqlbuild import ident, new_name

MAX_CUSTOM_ROLES = 50
REFUSED_ATTRIBUTES = ("superuser", "bypassrls", "createrole", "createdb", "replication", "login", "inherit")
GRANT_TARGETS = ("authenticated", "anon")


def check_attributes(attributes) -> None:
    for a in attributes or []:  # every attribute is refused; the common dangerous ones are named
        raise errors.Forbidden(f"custom roles can't have {str(a).upper()[:40]}: they are NOLOGIN NOINHERIT and "
                                   "hold no attributes", policy="role-attributes",
                                   next_step="Grant table privileges and write policies for the role instead.")


def create_statements(pdb, name: str, grant_to: list[str], pg_version: int) -> tuple[str, list[str]]:
    name = new_name(name, "role name")
    role = f"{pdb.owner}_c_{name}"
    if len(role) > 63:
        raise errors.InvalidRequest(f"role name is too long (at most {63 - len(pdb.owner) - 3} characters)")
    targets = list(dict.fromkeys(grant_to or ["authenticated"]))
    if any(t not in GRANT_TARGETS for t in targets):
        raise errors.InvalidRequest("a custom role is granted to authenticated and/or anon")
    db_targets = [{"authenticated": pdb.authenticated, "anon": pdb.anon}[t] for t in targets]
    stmts = [f"CREATE ROLE {ident(role)} NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"]
    inherit = " WITH INHERIT TRUE" if pg_version >= 160000 else ""
    for t in db_targets:
        stmts.append(f"GRANT {ident(role)} TO {ident(t)}{inherit}")
    return role, stmts


def drop_statements(role: str) -> list[str]:
    return [f"DROP ROLE {ident(role)}"]
