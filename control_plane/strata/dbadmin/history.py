"""The Migrations page: every schema change Strata applied, from three records merged.

  strata.migrations         apply_migration's record (the Database page, AI agents, the assistant):
                            version, name, the full SQL, who
  strata.schema_migrations  the GitHub integration's: version, file name, SHA-256, commit
  the control plane's audit every one of those with its SQL's SHA-256 and first 200 characters,
                            and the person or agent behind it

The first two live in the project's database, which its owner can edit; the audit trail can't be.
So an entry is matched to its audit event by SHA-256 and shows `audited: true`; one found only in
the database is flagged (made before auditing, or edited since), and one only in the audit shows
the excerpt the audit kept. Bounded: the newest MAX_ENTRIES of each.
"""
from __future__ import annotations

import hashlib

from sqlalchemy import or_, select

from ...clock import as_utc

MAX_ENTRIES = 500
AUDITED = ("mcp.apply_migration", "assistant.apply_migration", "strata.github.migration")


def _source(applied_by: str | None) -> str:
    b = applied_by or ""
    if b.startswith("console:"):
        return "Database page"
    if b.startswith("agent:"):
        return "AI agent"
    if b.startswith("assistant"):
        return "Assistant"
    return "SQL"


def _audit_source(action: str) -> str:
    if action.startswith("strata.dbadmin."):
        return "Database page"
    return {"mcp.apply_migration": "AI agent", "assistant.apply_migration": "Assistant",
            "strata.github.migration": "GitHub"}.get(action, action)


def history(db, pdb, project_id: str) -> dict:
    from ...models import AuditEvent, Principal
    from ..tools import _run_read

    def read(conn):
        out = {"migrations": [], "schema_migrations": []}
        if conn.execute("SELECT to_regclass('strata.migrations')").fetchone()[0]:
            out["migrations"] = conn.execute("""SELECT version, name, statements, applied_by, applied_at
                FROM strata.migrations ORDER BY applied_at DESC LIMIT %s""", (MAX_ENTRIES,)).fetchall()
        if conn.execute("SELECT to_regclass('strata.schema_migrations')").fetchone()[0]:
            out["schema_migrations"] = conn.execute("""SELECT version, name, sha256, commit_sha, applied_at
                FROM strata.schema_migrations ORDER BY applied_at DESC LIMIT %s""", (MAX_ENTRIES,)).fetchall()
        return out

    rows = _run_read(pdb, read)
    events = list(db.scalars(select(AuditEvent).where(
        AuditEvent.project_id == project_id, AuditEvent.tenant_id == pdb.project.tenant_id,
        AuditEvent.decision == "allow",
        or_(AuditEvent.action.in_(AUDITED), AuditEvent.action.like("strata.dbadmin.%")))
        .order_by(AuditEvent.id.desc()).limit(MAX_ENTRIES)))
    # "submitted" precedes the result of a CREATE INDEX CONCURRENTLY: the result is the entry. A GitHub
    # migration (or seed.sql) applied to a pull request's preview branch (`target` pr-<n>) changed that
    # branch, not main, which is the database this page shows.
    events = [e for e in events if (e.details or {}).get("sql_sha256") and e.result != "submitted"
              and not (e.action == "strata.github.migration" and e.details.get("target", "main") != "main")]
    people = {p.id: p.email or p.name for p in db.scalars(select(Principal).where(
        Principal.id.in_({e.on_behalf_of or e.requester_id for e in events} - {None})))}
    by_sha: dict[str, list] = {}
    for e in events:
        by_sha.setdefault(e.details["sql_sha256"], []).append(e)
    used: set[int] = set()

    def claim(sha: str):
        for e in by_sha.get(sha, []):
            if e.id not in used and e.result in ("ok", "applied"):
                used.add(e.id)
                return e
        return None

    def who(e) -> str | None:
        return people.get(e.on_behalf_of or e.requester_id) if e is not None else None

    entries = []
    for version, name, sql, by, at in rows["migrations"]:
        sha = hashlib.sha256((sql or "").encode()).hexdigest()
        e = claim(sha)
        entries.append({"at": as_utc(at), "version": version, "name": name, "source": _source(by),
                        "author": who(e) or by, "sha256": sha, "sql": sql, "audited": e is not None,
                        "status": "partial" if by and "(partial" in by else "applied"})
    for version, name, sha, commit, at in rows["schema_migrations"]:
        e = claim(sha)
        entries.append({"at": as_utc(at), "version": version, "name": name, "source": "GitHub",
                        "author": who(e) or "GitHub", "commit": commit,
                        "sha256": sha, "sql": None, "excerpt": e.details.get("sql_excerpt") if e else None,
                        "audited": e is not None, "status": "applied"})
    for e in events:
        if e.id in used:
            continue
        d = e.details or {}
        entries.append({"at": as_utc(e.created_at), "version": d.get("version"), "name": e.action,
                        "source": _audit_source(e.action), "author": who(e), "sha256": d["sql_sha256"],
                        "sql": None, "excerpt": d.get("sql_excerpt"), "bytes": d.get("sql_bytes"),
                        "audited": True, "status": "failed" if e.result == "failed" else (e.result or "applied")})
    entries.sort(key=lambda x: x["at"], reverse=True)
    for x in entries:
        x["at"] = x["at"].isoformat()
    return {"entries": entries[:MAX_ENTRIES], "truncated": len(entries) > MAX_ENTRIES}
