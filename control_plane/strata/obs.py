"""Every request to a project's data plane, as the control plane's project logs (OBS-02) and
request-rate, error and latency series (OBS-03), for the dashboard's Logs, Reports and Alerts.

Recorded per request: when, the source (rest, auth, storage, sql, mcp, assistant, analytics), the
method, the path without its query string, the status, the latency, who called (anon,
authenticated, service_role, agent, dashboard) and, on failure, the error's message (redacted, cut
to 300 characters). Never recorded: query strings, headers (so no API keys, JWTs or
Authorization), request or response bodies (so no passwords or row data).

Cheap and never in the way: the request path only appends a small dict to a bounded in-memory
buffer (the oldest entries are dropped when it is full and the count is reported). The buffer is
written in one transaction by the controller's pass, the API process's flush loop, or after a
response once it is big or a couple of seconds old. Any failure while writing is logged and the
batch dropped; the user's request has already been answered.

Series: `strata.requests` (all sources) and `strata.<source>`, one point per project and minute;
a point's errors are the 5xx answers. Client errors (4xx) are in the logs, as level warn.
"""
from __future__ import annotations

import contextvars
import logging
import re
import threading
import time
from collections import deque

from .. import clock

log = logging.getLogger("control_plane.strata.obs")

REF = r"(prj_[0-9a-f]{20})"
PATHS = [
    (re.compile(rf"^/p/{REF}/rest/v1(?:/|$)"), "rest"),
    (re.compile(rf"^/p/{REF}/auth/v1(?:/|$)"), "auth"),
    (re.compile(rf"^/p/{REF}/storage/v1(?:/|$)"), "storage"),
    (re.compile(rf"^/p/{REF}/pg/v1(?:/|$)"), "sql"),
    (re.compile(rf"^/p/{REF}/mcp/?$"), "mcp"),
    (re.compile(rf"^/strata/v1/projects/{REF}/assistant(?:/|$)"), "assistant"),
    (re.compile(rf"^/strata/v1/projects/{REF}/analytics/[^/]+/(?:query|import)$"), "analytics"),
]
SOURCES = [s for _, s in PATHS]
DASHBOARD, DASHBOARD_ROLE = ("assistant", "analytics"), "dashboard"  # called with a control-plane token
MAX_BUFFER = 10_000
FLUSH_AT = 200       # entries
FLUSH_EVERY_S = 2.0  # seconds

# What the handlers learned about the request (role, MCP tool, error), for the middleware.
_note: contextvars.ContextVar[dict | None] = contextvars.ContextVar("strata_obs", default=None)


def match(path: str) -> tuple[str, str] | None:
    """(project ID, source) for a data-plane path, else None."""
    for pattern, source in PATHS:
        m = pattern.match(path)
        if m:
            return m.group(1), source
    return None


def begin() -> dict:
    d: dict = {}
    _note.set(d)
    return d


def note(**kv) -> None:
    """Called by handlers (e.g. `note(role="anon")`); a no-op outside a recorded request."""
    d = _note.get()
    if d is not None:
        d.update({k: v for k, v in kv.items() if v is not None})


class Recorder:
    def __init__(self, maxlen: int = MAX_BUFFER):
        self.buf: deque = deque(maxlen=maxlen)
        self.dropped = 0
        self._lock = threading.Lock()
        self._last = time.monotonic()

    def observe(self, project_id: str, source: str, method: str, path: str, status: int, latency_ms: float,
                info: dict | None = None) -> bool:
        """Buffer one request. True when a flush is due."""
        info = info or {}
        if len(self.buf) == self.buf.maxlen:
            self.dropped += 1
        self.buf.append({"at": clock.now(), "project_id": project_id, "source": source, "method": method,
                         "path": path[:300], "status": status, "latency_ms": round(latency_ms, 3),
                         "role": info.get("role") or (DASHBOARD_ROLE if source in DASHBOARD else None), "tool": info.get("tool"), "error": info.get("error")})
        return len(self.buf) >= FLUSH_AT or time.monotonic() - self._last >= FLUSH_EVERY_S

    def flush(self, platform) -> int:
        """Write what is buffered. One writer at a time; a concurrent call returns at once."""
        if not self._lock.acquire(blocking=False):
            return 0
        try:
            self._last = time.monotonic()
            batch = []
            while self.buf:
                batch.append(self.buf.popleft())
            dropped, self.dropped = self.dropped, 0
            if not batch:
                return 0
            try:
                write(platform, batch, dropped)
            except Exception:  # noqa: BLE001 - observability must never break the data plane
                log.exception("writing %d data-plane log entries failed; they are dropped", len(batch))
                return 0
            return len(batch)
        finally:
            self._lock.release()


def write(platform, batch: list[dict], dropped: int = 0) -> None:
    """The batch as log entries (redacted like every other log, OBS-02) and series points, in one
    transaction; latencies are merged per project, metric and minute first."""
    from ..models import LogEntry, Project
    from ..observability import _redact_obj, redact
    from ..series import record

    with platform.sessions() as db:
        projects: dict = {}
        series: dict = {}
        for e in batch:
            if e["project_id"] not in projects:
                projects[e["project_id"]] = db.get(Project, e["project_id"])
            proj = projects[e["project_id"]]
            if proj is None:
                continue  # a path naming no project: nothing to file it under
            status = e["status"]
            err = redact(e["error"] or "")[:300]
            attrs = {"source": e["source"], "method": e["method"], "path": e["path"], "status": status,
                     "latency_ms": e["latency_ms"], "role": e["role"], "tool": e["tool"], "error": err or None}
            db.add(LogEntry(tenant_id=proj.tenant_id, project_id=proj.id, region=proj.region,
                            service=f"strata-{e['source']}", created_at=e["at"],
                            level="error" if status >= 500 else ("warn" if status >= 400 else "info"),
                            message=redact(f"{e['method']} {e['path']} -> {status}" + (f": {err}" if err else "")),
                            attrs=_redact_obj({k: v for k, v in attrs.items() if v is not None})))
            minute = e["at"].replace(second=0, microsecond=0)
            for metric in ("strata.requests", f"strata.{e['source']}"):
                s = series.setdefault((proj.id, metric, minute), {"tenant_id": proj.tenant_id, "lat": [], "errors": 0})
                s["lat"].append(e["latency_ms"])
                s["errors"] += 1 if status >= 500 else 0
        for (pid, metric, minute), s in series.items():
            record(db, tenant_id=s["tenant_id"], project_id=pid, metric=metric, latencies_ms=s["lat"],
                   errors=s["errors"], at=minute)
        db.commit()
    if dropped:
        log.warning("the data-plane log buffer was full: %d entries were dropped", dropped)
