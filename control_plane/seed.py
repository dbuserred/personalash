"""Seed a new recovery region from the primary (HA-05, REC-02).

When the recovery region moves, or its store is replaced, the new store starts empty: confirmed
writes made before the move are only in the primary, and the global directory (which lives on the
recovery store) has no tenant names and no deletion tombstones. This copies them:

  * the primary store into the new recovery store, with the same rebuild a lost region uses
    (schema from this release, every store copied, a confirmed-write comparison);
  * every tenant's name into the directory, and a tombstone for every offboarded tenant and deleted
    project, so a restore can't bring them back (TEN-05).

Run it before the primary is pointed at the new store: the target must be empty.
"""
from __future__ import annotations

from sqlalchemy import func, inspect, select

from .config import Settings
from .db import make_engine, make_sessionmaker


class NotEmpty(Exception):
    pass


def seed_recovery(primary_url: str, replica_url: str, directory_url: str, settings: Settings) -> dict:
    from . import clock
    from .directory import Deletion, Directory, DirectoryEntry
    from .models import Operation, Project, Tenant
    from .rebuild import rebuild

    target = make_engine(replica_url, require_tls=settings.require_db_tls)
    try:
        if "tenants" in inspect(target).get_table_names():
            with target.connect() as c:
                if c.execute(select(func.count()).select_from(Tenant.__table__)).scalar():
                    raise NotEmpty("the recovery store already has tenants; seeding only fills an empty store")
    finally:
        target.dispose()

    out = rebuild(primary_url, replica_url, settings)

    directory = Directory(directory_url, require_tls=settings.require_db_tls)
    src = make_engine(primary_url, require_tls=settings.require_db_tls)
    names = tombstones = 0
    now = clock.now()
    try:
        with make_sessionmaker(src)() as p, directory.sessions() as d:
            for t in p.scalars(select(Tenant)):
                if d.get(DirectoryEntry, t.id) is None:
                    d.add(DirectoryEntry(tenant_id=t.id, slug=t.slug, home_region=t.home_region,
                                         active_region=t.home_region, updated_at=now))
                    names += 1
            offboarded = set(p.scalars(select(Operation.tenant_id).where(
                Operation.type == "tenant.offboard", Operation.state == "succeeded")))
            gone = [("tenant", tid, tid) for tid in offboarded]
            gone += [("project", pid, tid) for pid, tid in p.execute(
                select(Project.id, Project.tenant_id).where(Project.deleted_at.is_not(None)))]
            for kind, id_, tid in gone:
                if d.get(Deletion, (kind, id_)) is None:
                    d.add(Deletion(kind=kind, id=id_, tenant_id=tid, deleted_at=now))
                    tombstones += 1
            d.commit()
    finally:
        src.dispose()
        directory.engine.dispose()
    out["directory"] = {"names": names, "tombstones": tombstones}
    return out
