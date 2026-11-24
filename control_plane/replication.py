"""Synchronous Tier 0 replication with epoch fencing, asynchronous Tier 1/2 shipping, and
promotion of the recovery region (HA-05, REC-01).

Confirmation rule: a transaction that changes a Tier 0 row commits in the recovery region's
store first, in the same transaction as a check that this writer still holds the home region's
writer lease at its epoch. Only then does the primary commit. So:
  * every write a client saw confirmed is durable in the recovery region, and
  * once the recovery region takes the lease (bumps the epoch), the old writer cannot confirm
    another write: it is fenced, and there is only ever one active writer per resource.
"""
from __future__ import annotations

import logging
import time
from datetime import datetime

from sqlalchemy import Table, delete, event, insert, select, text, update
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from . import clock, errors
from .db import Base
from .models import Operation, ReplicationWatermark, WriterLease
from .tiers import SHIPPED, TIER0

log = logging.getLogger(__name__)
_TABLES: dict[str, Table] = Base.metadata.tables  # type: ignore[assignment]
_ORDER = [t.name for t in Base.metadata.sorted_tables]


class Fenced(errors.ControlPlaneError):
    status_code, code = 503, "fenced"


def _pk(table: Table, row) -> tuple:
    return tuple(row[c.name] for c in table.primary_key.columns)


class Replicator:
    def __init__(self, replica: Engine, home_region: str, writer_region: str):
        self.replica = replica
        self.home_region = home_region
        self.writer_region = writer_region
        self.epoch: int | None = None
        self.fenced = False
        self.available = True  # drills impair the recovery store
        self.last_sync_ms = 0.0
        self.last_tables: set[str] = set()

    # -- bootstrap ---------------------------------------------------------------------------
    def bootstrap(self) -> None:
        """Claim (or confirm) the writer lease in the recovery store."""
        with self.replica.begin() as conn:
            row = conn.execute(select(WriterLease.__table__).where(
                WriterLease.home_region == self.home_region)).mappings().first()
            if row is None:
                conn.execute(insert(WriterLease.__table__).values(
                    home_region=self.home_region, writer_region=self.writer_region, epoch=1, updated_at=clock.now()))
                self.epoch = 1
            elif row["writer_region"] == self.writer_region:
                self.epoch = row["epoch"]
            else:
                self.fenced = True
                raise Fenced(f"region {self.home_region} is now written by {row['writer_region']} "
                             f"(epoch {row['epoch']})", next_step="This control plane must not serve writes.")

    # -- capture --------------------------------------------------------------------------------
    def install(self, sessions: sessionmaker) -> None:
        event.listen(sessions, "after_flush", self._after_flush)
        event.listen(sessions, "do_orm_execute", self._on_execute)
        event.listen(sessions, "before_commit", self._before_commit)
        event.listen(sessions, "after_rollback", self._clear)

    @staticmethod
    def _dirty(session: Session) -> dict:
        return session.info.setdefault("repl_dirty", {})

    def _after_flush(self, session: Session, ctx) -> None:
        d = self._dirty(session)
        for obj in list(session.new) + list(session.dirty) + list(session.deleted):
            table = getattr(obj, "__table__", None)
            if table is None or table.name not in TIER0:
                continue
            mapper = obj.__mapper__
            pk = tuple(getattr(obj, mapper.get_property_by_column(c).key) for c in table.primary_key.columns)
            d[(table.name, pk)] = True

    def _on_execute(self, state) -> None:
        if not (state.is_update or state.is_delete):
            return
        table = state.statement.table
        if getattr(table, "name", None) not in TIER0 or state.statement.whereclause is None:
            return
        # Capture which rows the bulk statement touches, from its own WHERE clause.
        conn = state.session.connection()
        rows = conn.execute(select(*table.primary_key.columns).where(state.statement.whereclause),
                            state.parameters or {}).all()
        d = self._dirty(state.session)
        for r in rows:
            d[(table.name, tuple(r))] = True

    def _clear(self, session: Session) -> None:
        session.info.pop("repl_dirty", None)

    def _before_commit(self, session: Session) -> None:
        # before_commit runs ahead of the commit's own flush: flush first, so every pending row
        # is captured, then replicate.
        session.flush()
        dirty = session.info.pop("repl_dirty", None)
        if not dirty:
            return
        if self.fenced:
            raise Fenced("this control plane has been fenced; writes are refused",
                         next_step="Use the active control plane for this region.")
        conn = session.connection()
        current: dict[str, dict[tuple, dict | None]] = {}
        for (tname, pk) in dirty:
            table = _TABLES[tname]
            cond = [c == v for c, v in zip(table.primary_key.columns, pk)]
            row = conn.execute(select(table).where(*cond)).mappings().first()
            current.setdefault(tname, {})[pk] = dict(row) if row is not None else None
        t0 = time.perf_counter()
        try:
            if not self.available:
                raise ConnectionError("recovery store impaired")
            self.write(current)
        except Fenced:
            self.fenced = True
            raise
        except Exception as exc:  # the recovery store is unreachable: do not confirm (fail closed)
            raise errors.Unavailable(
                f"change not confirmed: the recovery region's store is unavailable ({exc.__class__.__name__})",
                next_step="Retry with the same idempotency key.", retry_after=5) from exc
        self.last_sync_ms = (time.perf_counter() - t0) * 1000

    def write(self, current: dict[str, dict[tuple, dict | None]], *, fence: bool = True) -> None:
        with self.replica.begin() as rc:
            if fence:
                ok = rc.execute(update(WriterLease.__table__).where(
                    WriterLease.home_region == self.home_region, WriterLease.writer_region == self.writer_region,
                    WriterLease.epoch == self.epoch).values(updated_at=clock.now())).rowcount
                if ok != 1:
                    raise Fenced(f"writer lease for {self.home_region} has moved: this writer is fenced",
                                 next_step="Use the active control plane for this region.")
            # One statement per table, not per row: each statement is a round trip to the
            # recovery region, and a confirmed change waits for all of them.
            for tname in _ORDER:  # parents before children
                rows = [row for row in current.get(tname, {}).values() if row is not None]
                if rows:
                    _upsert_many(rc, _TABLES[tname], rows)
            for tname in reversed(_ORDER):  # children before parents
                gone = [pk for pk, row in current.get(tname, {}).items() if row is None]
                if gone:
                    _delete_many(rc, _TABLES[tname], gone)
        self.last_tables = {t for t, rows in current.items() if rows}

    # -- asynchronous shipping (Tier 1 and 2) -------------------------------------------------------
    def ship(self, sessions: sessionmaker, tiers: tuple[int, ...] = (1, 2), limit: int = 1000) -> int:
        if self.fenced:
            return 0
        shipped = 0
        with sessions() as db:
            for tname, store in SHIPPED.items():
                if store.tier not in tiers:
                    continue
                table = _TABLES[tname]
                col = table.c[store.watermark]
                wm = db.get(ReplicationWatermark, tname)
                stmt = select(table).order_by(col).limit(limit)
                if wm is not None:
                    stmt = stmt.where(col >= _decode(wm.value, col))
                rows = [dict(r) for r in db.execute(stmt).mappings()]
                if not rows:
                    continue
                with self.replica.begin() as rc:
                    ok = rc.execute(update(WriterLease.__table__).where(
                        WriterLease.home_region == self.home_region, WriterLease.writer_region == self.writer_region,
                        WriterLease.epoch == self.epoch).values(updated_at=clock.now())).rowcount
                    if ok != 1:
                        self.fenced = True
                        return shipped
                    _upsert_many(rc, table, rows, resolve_unique=True)
                last = rows[-1][store.watermark]
                if wm is None:
                    db.add(ReplicationWatermark(table_name=tname, value=_encode(last)))
                else:
                    wm.value = _encode(last)
                shipped += len(rows)
            db.commit()
        return shipped


def _upsert(conn, table: Table, row: dict) -> None:
    pkc = list(table.primary_key.columns)
    values = {k: v for k, v in row.items() if k in table.c}
    if conn.execute(update(table).where(*[c == values[c.name] for c in pkc]).values(**values)).rowcount == 0:
        conn.execute(insert(table).values(**values))


def _upsert_many(conn, table: Table, rows: list[dict], resolve_unique: bool = False) -> None:
    """Insert or update every row in one statement (per chunk) on Postgres and SQLite.
    `resolve_unique` (asynchronous shipping only; it costs a statement per unique key) first removes
    rows in the copy that clash with these on another unique key."""
    dialect = conn.dialect.name
    if dialect == "postgresql":
        from sqlalchemy.dialects.postgresql import insert as dialect_insert
    elif dialect == "sqlite":
        from sqlalchemy.dialects.sqlite import insert as dialect_insert
    else:
        for row in rows:
            _upsert(conn, table, row)
        return
    pk = [c.name for c in table.primary_key.columns]
    cols = [c.name for c in table.c]
    chunk = max(1, 30_000 // max(1, len(cols)))  # stay under the bound-parameter limits
    for i in range(0, len(rows), chunk):
        part = [{c: r.get(c) for c in cols} for r in rows[i:i + chunk]]
        if resolve_unique:
            _drop_unique_clashes(conn, table, pk, part)
        stmt = dialect_insert(table).values(part)
        rest = {c: stmt.excluded[c] for c in cols if c not in pk}
        stmt = stmt.on_conflict_do_update(index_elements=pk, set_=rest) if rest \
            else stmt.on_conflict_do_nothing(index_elements=pk)
        conn.execute(stmt)


def _unique_keys(table: Table) -> list[list[str]]:
    """Column sets other than the primary key that must be unique (constraints and unique indexes)."""
    from sqlalchemy import UniqueConstraint

    pk = {c.name for c in table.primary_key.columns}
    keys = [[c.name for c in uc.columns] for uc in table.constraints if isinstance(uc, UniqueConstraint)]
    keys += [[c.name for c in ix.columns] for ix in table.indexes if ix.unique]
    return [k for k in keys if k and set(k) != pk]


def _drop_unique_clashes(conn, table: Table, pk: list[str], rows: list[dict]) -> None:
    """The writer's rows are authoritative: a row in the copy that holds one of their unique values
    under a different primary key (written there by something else, or left behind) is removed first,
    so the upsert can't fail on it and stop shipping for good. Each value is matched to the key of
    the writer's row that holds it: a stale row may share its id with a different row in this batch
    (both stores hand out ids from their own sequences), and it still clashes."""
    from sqlalchemy import and_, or_

    for key in _unique_keys(table):
        owned = {}
        for r in rows:
            if all(r[c] is not None for c in key):
                owned[tuple(r[c] for c in key)] = tuple(r[c] for c in pk)
        items = list(owned.items())
        for j in range(0, len(items), 200):
            clash = or_(*[and_(*[table.c[c] == v for c, v in zip(key, vals)],
                               or_(*[table.c[c] != v for c, v in zip(pk, ids)]))
                          for vals, ids in items[j:j + 200]])
            conn.execute(delete(table).where(clash))


def _delete_many(conn, table: Table, pks: list[tuple]) -> None:
    from sqlalchemy import and_, or_, tuple_

    pkc = list(table.primary_key.columns)
    for i in range(0, len(pks), 500):
        part = pks[i:i + 500]
        if len(pkc) == 1:
            cond = pkc[0].in_([p[0] for p in part])
        elif conn.dialect.name == "postgresql":
            cond = tuple_(*pkc).in_(part)
        else:
            cond = or_(*[and_(*[c == v for c, v in zip(pkc, p)]) for p in part])
        conn.execute(delete(table).where(cond))


def _encode(v) -> str:
    return v.isoformat() if isinstance(v, datetime) else str(v)


def _decode(s: str, col):
    try:
        return int(s)
    except ValueError:
        return datetime.fromisoformat(s)


# ---- promotion ------------------------------------------------------------------------------------

def promote(platform, served_by: str) -> dict:
    """Make this (standby) control plane the writer for its home region (REC-01).

    1. Fence: take the writer lease in this store, bumping the epoch. The old writer's next
       confirmation fails, so there is one writer per resource from this moment.
    2. Release operation leases the old writer held: in-flight operations resume here once.
    3. Rebuild Tier 2 from authoritative sources (ledger from usage, schedules from manifests).
    """
    from .metering import Ledger
    from .models import Tenant

    t0 = time.perf_counter()
    s = platform.settings
    with platform.sessions() as db:
        lease = db.get(WriterLease, s.region)
        old = (lease.writer_region, lease.epoch) if lease else (None, 0)
        if lease is None:
            lease = WriterLease(home_region=s.region, writer_region=served_by, epoch=1)
            db.add(lease)
        else:
            lease.writer_region, lease.epoch = served_by, lease.epoch + 1
        db.commit()
        new_epoch = lease.epoch
        released = db.execute(update(Operation).where(Operation.lease_owner.is_not(None),
                                                      Operation.state.in_(("accepted", "running")))
                              .values(lease_owner=None, lease_until=None)
                              .execution_options(synchronize_session=False)).rowcount
        in_flight = [o.id for o in db.scalars(select(Operation).where(
            Operation.state.in_(("accepted", "running", "awaiting_approval"))))]
        ledger = Ledger(s)
        rebuilt = sum(ledger.rebuild(db, t.id) for t in db.scalars(select(Tenant)))
        _reset_sequences(db)
        db.commit()
    platform.standby = False
    platform.writer_region = served_by
    duration = time.perf_counter() - t0
    log.warning("promoted: %s now written by %s at epoch %s in %.3fs", s.region, served_by, new_epoch, duration)
    return {"home_region": s.region, "writer_region": served_by, "previous_writer": old[0],
            "epoch": new_epoch, "released_operation_leases": released, "in_flight_operations": in_flight,
            "rebuilt": {"ledger_entries": rebuilt, "schedules": "from adapter manifests"},
            "duration_s": round(duration, 3)}


def _reset_sequences(db: Session) -> None:
    """Replicated rows carry explicit IDs; on Postgres, move sequences past them."""
    if db.get_bind().dialect.name != "postgresql":
        return
    for t in Base.metadata.sorted_tables:
        col = t.c.get("id")
        if col is not None and col.autoincrement is True and str(col.type) == "INTEGER":
            db.execute(text(f"SELECT setval(pg_get_serial_sequence('{t.name}', 'id'), "
                            f"COALESCE((SELECT MAX(id) FROM {t.name}), 1))"))
