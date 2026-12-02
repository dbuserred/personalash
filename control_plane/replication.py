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

import json
import logging
import time
from datetime import datetime, timedelta

from sqlalchemy import String, Table, and_, cast, delete, event, insert, literal, not_, or_, select, text, update
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from . import clock, errors
from .db import Base, UTCDateTime
from .models import Operation, ReplicationDelete, ReplicationWatermark, WriterLease
from .tiers import SHIPPED, TIER0

log = logging.getLogger(__name__)
_TABLES: dict[str, Table] = Base.metadata.tables  # type: ignore[assignment]
_ORDER = [t.name for t in Base.metadata.sorted_tables]
_DELETES = ReplicationDelete.__table__

# Asynchronous shipping reads each table in (watermark column, primary key) order from where it got
# to. A transaction can commit a row behind that position: it took its id (or its updated_at) before
# a later row was shipped, and committed after. So every row is shipped a second time once it has
# settled: a trailing pass re-reads, in the same order, everything the forward pass had passed at
# least SHIP_LOOKBACK ago. A row that commits up to SHIP_LOOKBACK late is still shipped, within
# SHIP_LOOKBACK of committing (the Tier 1 RPO); upserts make the second copy harmless.
SHIP_LOOKBACK = timedelta(seconds=60)
_MARK_EVERY = SHIP_LOOKBACK / 4  # how often the forward position is noted for the trailing pass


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
        self.pending = False  # the last shipping pass left rows to ship (ship())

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
        # Deletions of shipped (Tier 1 and 2) rows, recorded in the same transaction: shipping
        # applies them to the recovery store (otherwise it only ever upserts what the writer has).
        gone = []
        for obj in session.deleted:
            table = getattr(obj, "__table__", None)
            if table is None or table.name not in SHIPPED:
                continue
            mapper = obj.__mapper__
            pk = tuple(getattr(obj, mapper.get_property_by_column(c).key) for c in table.primary_key.columns)
            gone.append({"table_name": table.name, "pk": _pk_text(pk), "deleted_at": clock.now()})
        if gone:
            session.connection().execute(insert(_DELETES), gone)

    def _on_execute(self, state) -> None:
        if not (state.is_update or state.is_delete):
            return
        table = getattr(state.statement, "table", None)
        name = getattr(table, "name", None)
        if state.is_delete and name in SHIPPED:
            self._record_bulk_delete(state, table)
            return
        if name not in TIER0 or state.statement.whereclause is None:
            return
        # Capture which rows the bulk statement touches, from its own WHERE clause.
        conn = state.session.connection()
        rows = conn.execute(select(*table.primary_key.columns).where(state.statement.whereclause),
                            state.parameters or {}).all()
        d = self._dirty(state.session)
        for r in rows:
            d[(table.name, tuple(r))] = True

    @staticmethod
    def _record_bulk_delete(state, table: Table) -> None:
        """A DELETE statement on a shipped table: record every row it is about to remove, from its own
        WHERE clause, before it runs. With a one-column key (every shipped table but one) this is a
        single INSERT ... SELECT in the store, so a retention delete of many rows never passes
        through this process."""
        conn = state.session.connection()
        where = state.statement.whereclause
        params = state.parameters or {}
        pkc = list(table.primary_key.columns)
        now = clock.now()
        if len(pkc) == 1:
            sel = select(literal(table.name, String(64)), cast(pkc[0], String), literal(now, UTCDateTime()))
            if where is not None:
                sel = sel.where(where)
            conn.execute(insert(_DELETES).from_select(["table_name", "pk", "deleted_at"], sel), params)
            return
        sel = select(*pkc)
        if where is not None:
            sel = sel.where(where)
        gone = [{"table_name": table.name, "pk": _pk_text(tuple(r)), "deleted_at": now}
                for r in conn.execute(sel, params)]
        for i in range(0, len(gone), 1000):
            conn.execute(insert(_DELETES), gone[i:i + 1000])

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
    def ship(self, sessions: sessionmaker, tiers: tuple[int, ...] = (1, 2), limit: int = 1000, *,
             settle_all: bool = False) -> int:
        """One shipping pass over the shipped tables of `tiers`: deletions first, then for each table
        a batch of rows after the forward position and a batch of the trailing (settling) pass.
        `settle_all` (a planned switchover) lets the trailing pass catch up with the forward position
        at once, instead of trailing it by SHIP_LOOKBACK. Afterwards `pending` says whether a batch
        filled up (or, with `settle_all`, the trailing pass is still behind): more is left to ship."""
        self.pending = False
        if self.fenced:
            return 0
        shipped = 0
        names = [t for t, store in SHIPPED.items() if store.tier in tiers]
        with sessions() as db:
            n = self._ship_deletes(db, names, limit)
            if n is None:
                return shipped
            shipped += n
            now = clock.now()
            for tname in names:
                n = self._ship_table(db, tname, limit, now, settle_all)
                if n is None:
                    return shipped
                shipped += n
            db.commit()
        return shipped

    def _lease_held(self, rc) -> bool:
        ok = rc.execute(update(WriterLease.__table__).where(
            WriterLease.home_region == self.home_region, WriterLease.writer_region == self.writer_region,
            WriterLease.epoch == self.epoch).values(updated_at=clock.now())).rowcount
        if ok != 1:
            self.fenced = True
            return False
        return True

    def _ship_deletes(self, db: Session, names: list[str], limit: int) -> int | None:
        """Apply recorded deletions to the recovery store, children before parents. A key the writer
        holds a row under again (deleted, then made again) is left alone: that row ships like any
        other. Returns how many rows were removed from the copy, or None when fenced."""
        todo: dict[str, list] = {}
        for tname in reversed(_ORDER):
            if tname not in names:
                continue
            rows = db.execute(select(_DELETES.c.id, _DELETES.c.pk).where(_DELETES.c.table_name == tname)
                              .order_by(_DELETES.c.id).limit(limit)).all()
            if rows:
                todo[tname] = rows
                self.pending = self.pending or len(rows) >= limit
        if not todo:
            return 0
        gone: dict[str, list[tuple]] = {}
        for tname, rows in todo.items():
            table = _TABLES[tname]
            keys = list({_pk_values(table, r.pk) for r in rows})
            alive = _existing(db, table, keys)
            gone[tname] = [k for k in keys if k not in alive]
        with self.replica.begin() as rc:
            if not self._lease_held(rc):
                return None
            for tname, keys in gone.items():
                if keys:
                    _delete_many(rc, _TABLES[tname], keys)
        ids = [r.id for rows in todo.values() for r in rows]
        for i in range(0, len(ids), 500):
            db.execute(delete(_DELETES).where(_DELETES.c.id.in_(ids[i:i + 500])))
        return sum(len(k) for k in gone.values())

    def _ship_table(self, db: Session, tname: str, limit: int, now: datetime, settle_all: bool) -> int | None:
        """One table: the next batch after the forward position, and the next batch of the trailing
        pass, up to the forward position as noted at least SHIP_LOOKBACK ago. Both read in
        (watermark, primary key) order from a keyset position, so any number of rows sharing one
        watermark value ships batch by batch. Returns rows shipped, or None when fenced."""
        store = SHIPPED[tname]
        table = _TABLES[tname]
        wmcol = table.c[store.watermark]
        # (watermark, primary key); a watermark that is the key itself (an id) is the whole order.
        keycols = [wmcol, *[c for c in table.primary_key.columns if c is not wmcol]]
        wm = db.get(ReplicationWatermark, tname)
        cur = _cursors(wm)
        before = json.dumps(cur, sort_keys=True)
        fwd_before = cur["fwd"]
        rows = _read(db, table, keycols, cur["fwd"], None, limit)
        if rows:
            cur["fwd"] = _position(keycols, rows[-1])
        self.pending = self.pending or len(rows) >= limit
        # Note the forward position from time to time; the trailing pass may go up to a note once
        # it is SHIP_LOOKBACK old. Older notes are then of no more use.
        marks = cur["marks"]
        if cur["fwd"] is not None and (not marks or now - _at(marks[-1]) >= _MARK_EVERY):
            marks.append([cur["fwd"], now.isoformat()])
        due = [m for m in marks if now - _at(m) >= SHIP_LOOKBACK]
        if due:
            cur["bound"] = due[-1][0]
            cur["marks"] = [m for m in marks if now - _at(m) < SHIP_LOOKBACK]
        if settle_all and fwd_before is not None:
            cur["bound"] = fwd_before
        settled: list[dict] = []
        if cur["bound"] is not None and cur["settled"] != cur["bound"]:
            settled = _read(db, table, keycols, cur["settled"], cur["bound"], limit)
            if len(settled) >= limit:
                cur["settled"] = _position(keycols, settled[-1])
                self.pending = True
            else:
                cur["settled"] = cur["bound"]
        if settle_all and cur["settled"] != cur["fwd"]:
            self.pending = True
        out = {_pk(table, r): r for r in settled}
        out.update({_pk(table, r): r for r in rows})
        if out:
            with self.replica.begin() as rc:
                if not self._lease_held(rc):
                    return None
                _upsert_many(rc, table, list(out.values()), resolve_unique=True)
        if json.dumps(cur, sort_keys=True) != before:
            value = cur["fwd"][0] if cur["fwd"] is not None else ""
            if wm is None:
                db.add(ReplicationWatermark(table_name=tname, value=value, cursors=cur))
            else:
                wm.value, wm.cursors = value, cur
        return len(rows) + len(settled)


# A keyset position is [watermark value (encoded), [the other primary key values]] (none when the
# watermark is the key). A key of None (a watermark written before positions carried keys) sits just
# before every row with that watermark value.

def _cursors(wm) -> dict:
    if wm is not None and wm.cursors:
        cur = json.loads(json.dumps(wm.cursors))  # a copy: the stored value is replaced, not changed
        cur.setdefault("marks", [])
        return cur
    if wm is not None and wm.value:  # shipped up to (and including) `value` under the previous scheme
        pos = [wm.value, None]
        return {"fwd": pos, "settled": pos, "bound": None, "marks": []}
    return {"fwd": None, "settled": None, "bound": None, "marks": []}


def _at(mark) -> datetime:
    return clock.as_utc(datetime.fromisoformat(mark[1]))


def _position(keycols, row: dict) -> list:
    wm, *pk = keycols
    return [_encode(row[wm.name]), [_jsonable(row[c.name]) for c in pk]]


def _jsonable(v):
    return v if v is None or isinstance(v, (int, str)) else str(v)


def _after(keycols, pos):
    """Rows strictly after a keyset position."""
    wm, *pk = keycols
    value = _decode(pos[0], wm)
    if pos[1] is None:
        return wm >= value
    vals = [value, *[_coerce(c, v) for c, v in zip(pk, pos[1])]]
    return or_(*[and_(*[keycols[j] == vals[j] for j in range(i)], keycols[i] > vals[i])
                 for i in range(len(keycols))])


def _read(db: Session, table: Table, keycols, after, upto, limit: int) -> list[dict]:
    stmt = select(table).order_by(*keycols).limit(limit)
    if after is not None:
        stmt = stmt.where(_after(keycols, after))
    if upto is not None:
        stmt = stmt.where(not_(_after(keycols, upto)))
    return [dict(r) for r in db.execute(stmt).mappings()]


def _pk_text(pk: tuple) -> str:
    return str(pk[0]) if len(pk) == 1 else json.dumps([_jsonable(v) for v in pk])


def _pk_values(table: Table, s: str) -> tuple:
    cols = list(table.primary_key.columns)
    vals = [s] if len(cols) == 1 else json.loads(s)
    return tuple(_coerce(c, v) for c, v in zip(cols, vals))


def _coerce(col, v):
    if v is None:
        return None
    try:
        kind = col.type.python_type
    except NotImplementedError:
        return v
    if kind is int and not isinstance(v, int):
        return int(v)
    if kind is datetime and isinstance(v, str):
        return datetime.fromisoformat(v)
    return v


def _existing(db: Session, table: Table, keys: list[tuple]) -> set[tuple]:
    """Which of these keys the store holds a row under."""
    pkc = list(table.primary_key.columns)
    have: set[tuple] = set()
    for i in range(0, len(keys), 500):
        part = keys[i:i + 500]
        if len(pkc) == 1:
            cond = pkc[0].in_([k[0] for k in part])
        else:
            cond = or_(*[and_(*[c == v for c, v in zip(pkc, k)]) for k in part])
        have.update(tuple(r) for r in db.execute(select(*pkc).where(cond)))
    return have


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
            # nosemgrep: avoid-sqlalchemy-text -- table names come from the ORM's own metadata (Base.metadata), not from input
            db.execute(text(f"SELECT setval(pg_get_serial_sequence('{t.name}', 'id'), "
                            f"COALESCE((SELECT MAX(id) FROM {t.name}), 1))"))
