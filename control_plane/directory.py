"""The global directory: owns tenant placement and globally unique names (REC-01).

It is deliberately off the request path. Regional control planes consult it only to create a
tenant (global name uniqueness) and to fail a region over, so a global-layer outage never
reduces a healthy region's availability for existing tenants (HA-01). Clients use it to find
which regional control plane serves a tenant.
"""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, String, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from . import clock, errors
from .db import make_engine, make_sessionmaker


class _Base(DeclarativeBase):
    pass


class DirectoryEntry(_Base):
    __tablename__ = "directory_tenants"
    tenant_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    slug: Mapped[str] = mapped_column(String(63), unique=True)
    home_region: Mapped[str] = mapped_column(String(32))
    active_region: Mapped[str] = mapped_column(String(32))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class Deletion(_Base):
    """A deletion tombstone. It lives in the global layer, outside every regional store, so a
    regional restore from an older snapshot can't bring a deleted tenant back (TEN-05)."""
    __tablename__ = "directory_deletions"
    kind: Mapped[str] = mapped_column(String(16), primary_key=True)  # tenant | project
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(32))
    deleted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class Directory:
    def __init__(self, url: str, require_tls: bool = False):
        self.engine = make_engine(url, require_tls=require_tls)
        _Base.metadata.create_all(self.engine)
        self.sessions = make_sessionmaker(self.engine)
        self.available = True  # tests and drills impair the global layer

    def _check(self) -> None:
        if not self.available:
            raise errors.Unavailable("the global directory is unavailable", retry_after=30,
                                           next_step="Existing projects are unaffected; retry sign-up shortly.")

    def reserve(self, *, tenant_id: str, slug: str, home_region: str) -> None:
        self._check()
        with self.sessions() as db:
            db.add(DirectoryEntry(tenant_id=tenant_id, slug=slug, home_region=home_region, active_region=home_region,
                                  updated_at=clock.now()))
            try:
                db.commit()
            except IntegrityError:
                raise errors.Conflict("that name is unavailable", next_step="Choose another tenant name.")

    def release(self, tenant_id: str) -> None:
        with self.sessions() as db:
            row = db.get(DirectoryEntry, tenant_id)
            if row is not None:
                db.delete(row)
                db.commit()

    def lookup(self, key: str) -> dict:
        self._check()
        with self.sessions() as db:
            row = db.get(DirectoryEntry, key) or db.scalars(select(DirectoryEntry).where(DirectoryEntry.slug == key)).first()
            if row is None:
                raise errors.NotFound("not found")
            return {"tenant_id": row.tenant_id, "slug": row.slug, "home_region": row.home_region,
                    "active_region": row.active_region}

    def tombstone(self, kind: str, id: str, tenant_id: str) -> None:
        self._check()
        with self.sessions() as db:
            if db.get(Deletion, (kind, id)) is None:
                db.add(Deletion(kind=kind, id=id, tenant_id=tenant_id, deleted_at=clock.now()))
                db.commit()

    def deletions(self) -> list[tuple[str, str, str]]:
        with self.sessions() as db:
            return [(d.kind, d.id, d.tenant_id) for d in db.scalars(select(Deletion))]

    def fail_over(self, home_region: str, to_region: str) -> int:
        self._check()
        with self.sessions() as db:
            n = db.execute(update(DirectoryEntry).where(DirectoryEntry.home_region == home_region)
                           .values(active_region=to_region, updated_at=clock.now())).rowcount
            db.commit()
            return n
