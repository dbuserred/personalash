"""Performance metrics as time series (OBS-03): request rate, latency percentiles and errors, per
project and per minute.

Each point keeps a count, a sum, a maximum and a histogram over log-spaced latency buckets (each
25% wider than the last). A percentile is read as the middle of the bucket holding it, never more
than the largest latency recorded, so it is within half a bucket of the exact value: the published
tolerance is 12.5% of the value (half a bucket's width), plus 0.5 ms. (Interpolating across the
bucket could be off by a whole bucket, 25%: requests that all took 85 ms read as a p95 of 106 ms.)

Sources:
  * every management request against a project (recorded by the API itself);
  * every data-path connection decision (`/v1/dataplane/connect`);
  * what each service's data plane reports for its own requests (`POST /v1/dataplane/metrics`),
    e.g. Data API requests or database queries.
"""
from __future__ import annotations

import math
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import clock
from .models import MetricPoint

BASE_MS = 0.5
RATIO = 1.25
TOLERANCE = {"relative": (RATIO - 1) / 2, "absolute_ms": BASE_MS}


def bucket(ms: float) -> int:
    return 0 if ms <= BASE_MS else int(math.ceil(math.log(ms / BASE_MS, RATIO)))


def bounds(i: int) -> tuple[float, float]:
    return (0.0, BASE_MS) if i == 0 else (BASE_MS * RATIO ** (i - 1), BASE_MS * RATIO ** i)


def _minute(dt: datetime) -> datetime:
    return dt.replace(second=0, microsecond=0)


def record(db: Session, *, tenant_id: str, project_id: str, metric: str, latencies_ms: list[float],
           errors: int = 0, at: datetime | None = None, environment_id: str | None = None) -> None:
    """Add samples to the minute they fall in. Concurrent writers merge into one row."""
    if not latencies_ms and not errors:
        return
    minute = _minute(at or clock.now())
    for attempt in range(3):
        row = db.scalars(select(MetricPoint).where(MetricPoint.project_id == project_id, MetricPoint.metric == metric,
                                                   MetricPoint.minute == minute)
                         .with_for_update()).first()
        if row is None:
            row = MetricPoint(tenant_id=tenant_id, project_id=project_id, metric=metric, minute=minute, count=0,
                              errors=0, sum_ms=0.0, max_ms=0.0, histogram={})
            db.add(row)
            try:
                with db.begin_nested():
                    db.flush()
            except IntegrityError:
                continue  # another writer created it first: merge into theirs
        hist = dict(row.histogram or {})
        for ms in latencies_ms:
            k = str(bucket(ms))
            hist[k] = hist.get(k, 0) + 1
        row.histogram = hist
        row.count += len(latencies_ms)
        row.errors += errors
        row.sum_ms += float(sum(latencies_ms))
        row.max_ms = max(row.max_ms, max(latencies_ms, default=0.0))
        return


def percentile(hist: dict, q: float, max_ms: float | None = None) -> float | None:
    """The q-th percentile: the midpoint of the bucket holding it (every value in a bucket is within
    half its width, 12.5% of the value, of the midpoint), clamped to `max_ms`, the largest latency
    recorded, when it is known. No value is below its bucket's lower bound, so that end needs no
    clamp."""
    total = sum(hist.values())
    if not total:
        return None
    rank = q * total
    seen = 0
    ordered = sorted(int(k) for k in hist)
    at = ordered[-1]
    for i in ordered:
        seen += hist[str(i)]
        if seen >= rank:
            at = i
            break
    lo, hi = bounds(at)
    value = (lo + hi) / 2
    if max_ms is not None and max_ms > 0:
        value = min(value, max_ms)
    return round(value, 3)


def query(db: Session, project_id: str, metric: str, since: datetime, until: datetime, step_s: int = 60) -> list[dict]:
    step_s = max(60, int(step_s) // 60 * 60)
    rows = db.scalars(select(MetricPoint).where(MetricPoint.project_id == project_id, MetricPoint.metric == metric,
                                                MetricPoint.minute >= _minute(since), MetricPoint.minute <= until)
                      .order_by(MetricPoint.minute))
    groups: dict[datetime, list[MetricPoint]] = {}
    origin = _minute(since)
    for r in rows:
        k = origin + timedelta(seconds=((r.minute - origin).total_seconds() // step_s) * step_s)
        groups.setdefault(k, []).append(r)
    out = []
    for t, rs in sorted(groups.items()):
        hist: dict = {}
        for r in rs:
            for k, v in (r.histogram or {}).items():
                hist[k] = hist.get(k, 0) + v
        count = sum(r.count for r in rs)
        top = max(r.max_ms for r in rs)
        out.append({"t": t.isoformat(), "step_s": step_s, "count": count, "rate_per_s": round(count / step_s, 4),
                    "errors": sum(r.errors for r in rs), "mean_ms": round(sum(r.sum_ms for r in rs) / count, 3)
                    if count else None, "p50_ms": percentile(hist, 0.5, top), "p95_ms": percentile(hist, 0.95, top),
                    "p99_ms": percentile(hist, 0.99, top), "max_ms": round(top, 3)})
    return out


def summary(db: Session, project_id: str, metric: str, minutes: int = 5) -> dict:
    now = clock.now()
    pts = query(db, project_id, metric, now - timedelta(minutes=minutes), now, step_s=minutes * 60)
    if not pts:
        return {"count": 0, "rate_per_s": 0.0, "errors": 0, "p50_ms": None, "p95_ms": None}
    p = pts[-1] if len(pts) == 1 else None
    if p is None:  # spans two step windows: merge
        rows = query(db, project_id, metric, now - timedelta(minutes=minutes), now, step_s=60 * (minutes + 1))
        p = rows[-1]
    return {k: p[k] for k in ("count", "rate_per_s", "errors", "p50_ms", "p95_ms", "p99_ms", "mean_ms")}
