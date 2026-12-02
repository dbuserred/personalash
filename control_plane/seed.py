"""Seed a new recovery region from the primary (HA-05, REC-02).

When the recovery region moves, or its store is replaced, the new store starts empty: confirmed
writes made before the move are only in the primary, and the global directory (which lives on the
recovery store) has no tenant names and no deletion tombstones. This copies them:

  * the primary store into the new recovery store, with the same rebuild a lost region uses
    (schema from this release, every store copied, a confirmed-write comparison);
  * every tenant's name into the directory, and a tombstone for every offboarded tenant and deleted
    project, so a restore can't bring them back (TEN-05).

Run it before the primary is pointed at the new store: the target must be empty.

`replace=True` (a planned failover or fail-back) first empties a stale copy: the old writer's store,
which the new writer will replicate to. It refuses when the target holds a newer writer lease than
the source, so the authoritative store can't be overwritten by mistake.
"""
from __future__ import annotations

from sqlalchemy import func, inspect, select

from .config import Settings
from .db import make_engine, make_sessionmaker


class NotEmpty(Exception):
    pass


class NewerLease(Exception):
    pass


class NothingToCopy(NotEmpty):
    """The writer's store has no schema yet (a brand-new deployment: its control plane, which
    migrates it, is installed after the seeding step). There is nothing to copy; the standby's
    store gets its schema from its own control plane, like the writer's."""


def _lease_epoch(engine) -> int:
    """The highest writer-lease epoch a store holds (0 when it holds none)."""
    from .models import WriterLease

    if "writer_leases" not in inspect(engine).get_table_names():
        return 0
    with engine.connect() as c:
        return c.execute(select(func.max(WriterLease.epoch))).scalar() or 0


def _tier0_rows(engine) -> list[str]:
    """The Tier 0 tables in which a store holds any row. Tier 0 is replicated synchronously, so any
    such row means the store is already a recovery copy (Strata accounts, say, can exist before any
    tenant does). The writer lease alone (control, not Tier 0) does not count."""
    from sqlalchemy import literal

    from .db import Base
    from .tiers import TIER0

    present = set(inspect(engine).get_table_names())
    held = []
    with engine.connect() as c:
        for name in sorted(TIER0 & present):
            table = Base.metadata.tables[name]
            if c.execute(select(literal(1)).select_from(table).limit(1)).first() is not None:
                held.append(name)
    return held


def _wipe(engine) -> list[str]:
    from sqlalchemy import MetaData

    md = MetaData()
    md.reflect(engine)
    names = sorted(md.tables)
    md.drop_all(engine)
    return names


def seed_recovery(primary_url: str, replica_url: str, directory_url: str, settings: Settings,
                  replace: bool = False) -> dict:
    from . import clock
    from .directory import Deletion, Directory, DirectoryEntry
    from .models import Operation, Project, Tenant
    from .rebuild import rebuild

    source = make_engine(primary_url, require_tls=settings.require_db_tls)
    try:
        migrated = "tenants" in inspect(source).get_table_names()
    finally:
        source.dispose()
    if not migrated:
        raise NothingToCopy("the writer's store has no schema yet (a new deployment): nothing to copy")

    target = make_engine(replica_url, require_tls=settings.require_db_tls)
    wiped: list[str] = []
    try:
        if replace:
            source = make_engine(primary_url, require_tls=settings.require_db_tls)
            try:
                have, want = _lease_epoch(target), _lease_epoch(source)
            finally:
                source.dispose()
            if have > want:
                raise NewerLease(f"the target holds a newer writer lease (epoch {have}) than the source "
                                 f"(epoch {want}): it is the authoritative copy, not a stale one")
            wiped = _wipe(target)
        held = _tier0_rows(target)
        if held:
            raise NotEmpty(f"the recovery store already holds Tier 0 rows (in {', '.join(held[:5])}"
                           f"{', ...' if len(held) > 5 else ''}); seeding only fills an empty store")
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
    if replace:
        out["replaced_tables"] = len(wiped)
    return out
