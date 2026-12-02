"""Availability measurement (HA-01, HA-10).

Availability is the share of valid requests that return without a server error within their
latency target, per region and function class. Customer errors (4xx) are not valid requests for
this purpose and are excluded; throttling is the customer's limit, not an outage.
"""
from __future__ import annotations

import calendar
import re
import threading
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import clock, errors
from .models import SliCounter

MONTH = re.compile(r"^\d{4}-(0[1-9]|1[0-2])$")

READ_TARGET_MS = 750.0  # p99 read and describe
CHANGE_TARGET_MS = 500.0  # change acknowledgment
STANDARD_PREFIXES = ("/usage", "/audit", "/alerts", "/metrics", "/logs", "/limits", "/budgets", "/placement")


def function_class(path: str) -> str | None:
    if not (path.startswith("/v1/") or path in ("/healthz", "/mcp")):
        return None
    if path.startswith(("/v1/platform", "/v1/dataplane")):
        return None  # operator and data-path traffic are measured elsewhere
    return "standard" if any(seg in path for seg in STANDARD_PREFIXES) else "critical"


def targets(settings) -> dict:
    """99.9% for critical management in a region with a qualified recovery pair; any other region
    states its lower target. Standard management targets 99.5%."""
    paired = bool(settings.replica_url) or settings.standby
    return {"critical": 0.999 if paired else 0.995, "standard": 0.995,
            "note": None if paired else "This region has no qualified recovery pair: its critical target is lower."}


class SliRecorder:
    def __init__(self, region: str):
        self.region = region
        self._buf: dict[tuple[str, datetime], list[int]] = {}
        self._lock = threading.Lock()

    def observe(self, path: str, method: str, status: int, elapsed_ms: float) -> None:
        cls = function_class(path)
        if cls is None or 400 <= status < 500:
            return
        target = READ_TARGET_MS if method in ("GET", "HEAD") else CHANGE_TARGET_MS
        good = status < 500 and elapsed_ms <= target
        minute = clock.now().replace(second=0, microsecond=0)
        with self._lock:
            row = self._buf.setdefault((cls, minute), [0, 0])
            row[0] += 1
            row[1] += int(good)

    def flush(self, db: Session) -> None:
        """Adds this process's counts to the shared rows. Several API processes flush at once, so
        each row is one atomic insert-or-add (two processes reading "no row yet" both inserted it:
        uq_sli_minute), taken in a fixed order (in different orders they deadlocked)."""
        with self._lock:
            buf, self._buf = self._buf, {}
        dialect = db.get_bind().dialect.name
        if dialect == "postgresql":
            from sqlalchemy.dialects.postgresql import insert
        elif dialect == "sqlite":
            from sqlalchemy.dialects.sqlite import insert
        else:  # pragma: no cover - the store is Postgres, tests use SQLite too
            insert = None
        for (cls, minute), (total, good) in sorted(buf.items()):
            if insert is None:
                row = db.scalars(select(SliCounter).where(SliCounter.region == self.region,
                                                          SliCounter.function_class == cls,
                                                          SliCounter.minute == minute)).first()
                if row is None:
                    db.add(SliCounter(region=self.region, function_class=cls, minute=minute, total=total, good=good))
                else:
                    row.total += total
                    row.good += good
                continue
            stmt = insert(SliCounter).values(region=self.region, function_class=cls, minute=minute,
                                             total=total, good=good)
            db.execute(stmt.on_conflict_do_update(
                index_elements=[SliCounter.region, SliCounter.function_class, SliCounter.minute],
                set_={"total": SliCounter.total + stmt.excluded.total, "good": SliCounter.good + stmt.excluded.good}))


def report(db: Session, settings, month: str) -> dict:
    month = month or ""
    if not MONTH.match(month) or not 1 <= int(month[:4]) <= 9998:
        raise errors.InvalidRequest(f"month must be YYYY-MM, like 2026-11 (got {month[:20]!r})",
                                    next_step="Give a month as YYYY-MM, with the month from 01 to 12.")
    year, mon = (int(x) for x in month.split("-"))
    start = datetime(year, mon, 1, tzinfo=timezone.utc)
    days = calendar.monthrange(year, mon)[1]
    end = datetime(year + (mon == 12), mon % 12 + 1, 1, tzinfo=timezone.utc)
    minutes = days * 24 * 60
    tgt = targets(settings)
    out = {}
    for cls in ("critical", "standard"):
        rows = db.scalars(select(SliCounter).where(SliCounter.region == settings.region,
                                                   SliCounter.function_class == cls,
                                                   SliCounter.minute >= start, SliCounter.minute < end)).all()
        total, good = sum(r.total for r in rows), sum(r.good for r in rows)
        avail = good / total if total else 1.0
        budget_min = round((1 - tgt[cls]) * minutes, 2)
        # Error-budget use: bad minutes, weighted by how bad each minute was.
        used_min = round(sum((r.total - r.good) / r.total for r in rows if r.total), 2)
        out[cls] = {"requests": total, "good": good, "availability": round(avail, 6), "target": tgt[cls],
                    "met": avail >= tgt[cls], "error_budget_minutes": budget_min,
                    "error_budget_used_minutes": used_min,
                    "error_budget_remaining_minutes": round(budget_min - used_min, 2)}
    return {"region": settings.region, "month": month, "classes": out, "note": tgt["note"]}
