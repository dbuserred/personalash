"""One clock for the whole control plane, so tests can move time (idle windows, key
retention, expiry) without sleeping."""
from __future__ import annotations

import threading
from datetime import datetime, timedelta, timezone

_lock = threading.Lock()
_offset = timedelta(0)


def now() -> datetime:
    return datetime.now(timezone.utc) + _offset


def advance(seconds: float) -> None:
    global _offset
    with _lock:
        _offset += timedelta(seconds=seconds)


def reset() -> None:
    global _offset
    with _lock:
        _offset = timedelta(0)


def as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
