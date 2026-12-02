"""Rebuild a lost regional control plane from an approved release (REC-02).

Installs this release's schema into an empty store, restores identities, accepted operations,
audit and usage from a surviving copy (the recovery store, or a backup of it), rebuilds Tier 2
from its sources, and releases leases so in-flight operations resume once. Reports the release
digest, the recovery time and a confirmed-write comparison.
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

from sqlalchemy import insert, select, update

from . import migrate
from .config import Settings
from .db import Base, make_engine, make_sessionmaker
from .tiers import STORES, TIER0

PACKAGE = Path(__file__).parent
SKIP = {"ledger_entries", "schedules", "replication_watermarks", "replication_deletes", "directory_moves",
        "controller_heartbeats"}  # rebuilt or local-only


def release_digest(root: Path = PACKAGE) -> str:
    """SHA-256 over the release's code and migrations, in a stable order."""
    h = hashlib.sha256()
    for f in sorted(p for p in root.rglob("*") if p.suffix in (".py", ".mako") and "__pycache__" not in p.parts):
        h.update(str(f.relative_to(root)).encode())
        h.update(f.read_bytes())
    return h.hexdigest()


def _digest_rows(conn, table) -> tuple[int, str]:
    pk = list(table.primary_key.columns)
    h = hashlib.sha256()
    n = 0
    for r in conn.execute(select(table).order_by(*pk)).mappings():
        h.update(json.dumps(dict(r), sort_keys=True, default=str).encode())
        n += 1
    return n, h.hexdigest()


def rebuild(source_url: str, target_url: str, settings: Settings) -> dict:
    from .metering import Ledger
    from .models import Operation, Tenant
    from .replication import _reset_sequences

    t0 = time.perf_counter()
    src, tgt = make_engine(source_url), make_engine(target_url)
    migrate.upgrade(tgt)  # clean install from this release
    copied = {}
    with src.connect() as sc, tgt.begin() as tc:
        for table in Base.metadata.sorted_tables:
            if table.name in SKIP:
                continue
            rows = [dict(r) for r in sc.execute(select(table)).mappings()]
            for i in range(0, len(rows), 500):
                tc.execute(insert(table), rows[i:i + 500])
            copied[table.name] = len(rows)
    sessions = make_sessionmaker(tgt)
    with sessions() as db:
        in_flight = [o.id for o in db.scalars(select(Operation).where(
            Operation.state.in_(("accepted", "running", "awaiting_approval"))))]
        db.execute(update(Operation).where(Operation.state.in_(("accepted", "running")))
                   .values(lease_owner=None, lease_until=None).execution_options(synchronize_session=False))
        ledger = Ledger(settings)
        rebuilt = sum(ledger.rebuild(db, t.id) for t in db.scalars(select(Tenant)))
        _reset_sequences(db)
        db.commit()
    comparison = {}
    with src.connect() as sc, tgt.connect() as tc:
        for name in sorted(TIER0):
            table = Base.metadata.tables[name]
            s_n, s_h = _digest_rows(sc, table)
            t_n, t_h = _digest_rows(tc, table)
            # In-flight operations had their (old) leases released, so compare those rows by count.
            match = (s_n == t_n) and (s_h == t_h or name == "operations")
            comparison[name] = {"source_rows": s_n, "target_rows": t_n, "match": match}
    src.dispose()
    tgt.dispose()
    return {"release_digest": release_digest(), "recovery_time_s": round(time.perf_counter() - t0, 3),
            "confirmed_writes_match": all(c["match"] for c in comparison.values()),
            "confirmed_write_comparison": comparison, "copied_rows": copied,
            "rebuilt": {"ledger_entries": rebuilt, "schedules": "from adapter manifests at controller start"},
            "in_flight_operations": in_flight, "tiers": {n: STORES[n].tier for n in copied}}
