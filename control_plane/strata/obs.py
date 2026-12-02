"""Every request to a project's data plane, as the control plane's project logs (OBS-02) and
request-rate, error and latency series (OBS-03), for the dashboard's Logs, Reports and Alerts.

Recorded per request: when, the source (rest, auth, storage, sql, mcp, assistant, analytics), the
method, the path without its query string, the status, the latency, who called (anon,
authenticated, service_role, agent, dashboard, or unauthenticated when the request was refused
before any credential was accepted) and, on failure, the error's message (redacted, cut to 300
characters). Never recorded: query strings, headers (so no API keys, JWTs or Authorization),
request or response bodies (so no passwords or row data), and Postgres errors that echo a value
(invalid input, out of range, constraint violations), which are logged as their SQLSTATE and a
generic message. Control characters in paths are replaced, so a path can't forge log lines.
Teradata queries on a project's Elastic Compute (source `ec`, strata/teradata) are entries of their
own, with the SQL redacted (literals replaced) and hashed, and Teradata's errors as their code.

Cheap and never in the way: the request path only appends a small dict to a bounded in-memory
buffer. When it is full, new entries are dropped and counted (existing ones are never evicted),
and no project may hold more than MAX_PER_PROJECT of it, nor unauthenticated requests together
more than MAX_UNAUTHENTICATED, so one busy project or an anonymous flood (which can name any
project, real or not) can't push out other projects' entries. The buffer is
written in one transaction by the controller's pass, the API process's flush loop, or after a
response once it is big or a couple of seconds old. Any failure while writing is logged and the
batch dropped; the user's request has already been answered.

Series: `strata.requests` (all sources) and `strata.<source>`, one point per project and minute;
a point's errors are the 5xx answers. Client errors (4xx) are in the logs, as level warn.

A 503 answered while the project's database wakes from scale-to-zero ("waking up") is not an
error: the client retries in a couple of seconds and is served. It is logged with the outcome
`waking` (as level `waking`, so the Logs page shows and filters it apart) and the caller's real
role, and counted in `strata.waking` instead of the request series, so a sleeping project waking
up moves neither the error rate, the alert rules that watch it, nor Reports.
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
# "ec": each query on the project's Teradata system (strata/teradata), recorded by the code that runs
# it rather than per request, with its SQL redacted.
SOURCES = [s for _, s in PATHS] + ["ec"]
# The assistant and analytics are called with a control-plane token: their handlers note this role once
# the caller is authorized on the project (note_dashboard), never before.
DASHBOARD, DASHBOARD_ROLE = ("assistant", "analytics"), "dashboard"
MAX_BUFFER = 10_000
MAX_PER_PROJECT = 2_000       # entries of one project in the buffer
MAX_UNAUTHENTICATED = 1_000   # entries of requests refused before authentication, all projects
UNAUTHENTICATED = "unauthenticated"
WAKING = "waking"  # the outcome (and log level) of a 503 answered while the database wakes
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


def begin(project_id: str | None = None) -> dict:
    """A recorded request to `project_id` (the one its path names) starts: handlers note into this."""
    d: dict = {"_project": project_id} if project_id else {}
    _note.set(d)
    return d


def noted() -> dict:
    """What handlers noted so far for this request ({} outside a recorded request)."""
    return dict(_note.get() or {})


def note(**kv) -> None:
    """Called by handlers (e.g. `note(role="anon")`); a no-op outside a recorded request."""
    d = _note.get()
    if d is not None:
        d.update({k: v for k, v in kv.items() if v is not None})


def note_dashboard(project_id: str) -> None:
    """The assistant's and analytics' handlers, once the caller is authorized on `project_id`: the
    request is the project's own console's. Anything refused before (another organization's
    token, which gets a 404) stays unauthenticated, under the cap for those."""
    d = _note.get()
    if d is not None and not d.get("role") and d.get("_project") in (None, project_id):
        d["role"] = DASHBOARD_ROLE


_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")

# Postgres errors whose text carries a value from the request (a row's column, a literal): logged
# as their SQLSTATE and a generic message instead (TM-SANDBOX-5). Messages that name only tables,
# columns or the API's own reasons ("invalid API key", "table public.x not found") are kept.
_PG_VALUE_ERRORS = [
    (re.compile(r"(?i)^invalid input syntax for type (?:date|time|timestamp|timestamptz|interval)\b"),
     "22007", "invalid_datetime_format: a value isn't a valid date or time"),
    (re.compile(r"(?i)^(?:invalid input (?:syntax|value) for|malformed \w+ literal)"),
     "22P02", "invalid_text_representation: a value doesn't match its column's type"),
    (re.compile(r"(?i)^value .* is out of range for type|^numeric field overflow|out of range$"),
     "22003", "numeric_value_out_of_range: a value is out of range for its type"),
    (re.compile(r"(?i)^date/time field value out of range"), "22008", "datetime_field_overflow: a date or time is out of range"),
    (re.compile(r"(?i)^invalid byte sequence for encoding"), "22021", "character_not_in_repertoire: invalid text encoding"),
    (re.compile(r"(?i)violates unique constraint"), "23505", "unique_violation: a row with this key already exists"),
    (re.compile(r"(?i)violates foreign key constraint"), "23503", "foreign_key_violation: a referenced row is missing"),
    (re.compile(r"(?i)violates not-null constraint"), "23502", "not_null_violation: a required column is empty"),
    (re.compile(r"(?i)violates check constraint"), "23514", "check_violation: a row fails a check constraint"),
    (re.compile(r"(?i)violates exclusion constraint"), "23P01", "exclusion_violation: a row conflicts with another"),
    (re.compile(r"(?i)violates .*constraint"), "23000", "integrity_constraint_violation: a row violates a constraint"),
]


def log_error(text: str) -> str:
    """An error's message as a log entry keeps it: Postgres errors that echo values become their
    SQLSTATE and a generic message; anything else is kept as is (redaction happens on writing)."""
    for pattern, code, generic in _PG_VALUE_ERRORS:
        if pattern.search(text or ""):
            return f"{code} {generic} (the value isn't logged)"
    return text


def clean_path(path: str) -> str:
    """The path as logged: control characters (newlines, escapes) replaced, cut to 300 characters."""
    return _CONTROL.sub("?", path)[:300]


class Recorder:
    def __init__(self, maxlen: int = MAX_BUFFER, per_project: int = MAX_PER_PROJECT,
                 unauthenticated: int = MAX_UNAUTHENTICATED):
        self.buf: deque = deque()
        self.maxlen = maxlen
        self.per_project = min(per_project, maxlen)
        self.unauthenticated = min(unauthenticated, maxlen)
        self.dropped = 0
        self._counts: dict[str, int] = {}  # entries per project in the buffer
        self._unauth = 0
        self._lock = threading.Lock()   # one flush at a time
        self._buf_lock = threading.Lock()  # the buffer and its counts
        self._last = time.monotonic()

    def observe(self, project_id: str, source: str, method: str, path: str, status: int, latency_ms: float,
                info: dict | None = None, extra: dict | None = None) -> bool:
        """Buffer one request. True when a flush is due. `extra`: more attributes for the entry
        (already free of secrets; they are redacted again on writing)."""
        info = info or {}
        role = info.get("role")
        if not role:
            # No handler accepted a credential, or none authorized it on this project: refused
            # before authentication, a token of another organization (or no route at all).
            role = UNAUTHENTICATED
        error = info.get("error")
        # Only the wake's own answer: a request that waited for the wake and then failed otherwise
        # is that failure.
        outcome = WAKING if info.get("outcome") == WAKING and status == 503 \
            and (not error or "waking up" in error) else None
        entry = {"at": clock.now(), "project_id": project_id, "source": source, "method": method,
                 "path": clean_path(path), "status": status, "latency_ms": round(latency_ms, 3),
                 "role": role, "tool": info.get("tool"), "error": log_error(error) if error else None,
                 "outcome": outcome, "extra": dict(extra or {})}
        unauth = role == UNAUTHENTICATED
        with self._buf_lock:
            if len(self.buf) >= self.maxlen or self._counts.get(project_id, 0) >= self.per_project \
                    or (unauth and self._unauth >= self.unauthenticated):
                self.dropped += 1
            else:
                self.buf.append(entry)
                self._counts[project_id] = self._counts.get(project_id, 0) + 1
                self._unauth += unauth
            n = len(self.buf)
        return n >= FLUSH_AT or time.monotonic() - self._last >= FLUSH_EVERY_S

    def _take(self) -> tuple[list[dict], int]:
        with self._buf_lock:
            batch, self.buf = list(self.buf), deque()
            self._counts, self._unauth = {}, 0
            dropped, self.dropped = self.dropped, 0
        return batch, dropped

    def flush(self, platform) -> int:
        """Write what is buffered. One writer at a time; a concurrent call returns at once."""
        if not self._lock.acquire(blocking=False):
            return 0
        try:
            self._last = time.monotonic()
            batch, dropped = self._take()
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
            waking = e.get("outcome") == WAKING
            err = redact(e["error"] or "")[:300]
            attrs = {"source": e["source"], "method": e["method"], "path": e["path"], "status": status,
                     "latency_ms": e["latency_ms"], "role": e["role"], "tool": e["tool"], "error": err or None,
                     "outcome": e.get("outcome"),
                     **{k: v for k, v in (e.get("extra") or {}).items() if k not in ("source", "status", "outcome")}}
            level = WAKING if waking else "error" if status >= 500 else "warn" if status >= 400 else "info"
            db.add(LogEntry(tenant_id=proj.tenant_id, project_id=proj.id, region=proj.region,
                            service=f"strata-{e['source']}", created_at=e["at"], level=level,
                            message=redact(f"{e['method']} {e['path']} -> {status}" + (f": {err}" if err else "")),
                            attrs=_redact_obj({k: v for k, v in attrs.items() if v is not None})))
            minute = e["at"].replace(second=0, microsecond=0)
            # A wake wait isn't an answered request: counted apart, never as an error.
            for metric in (("strata.waking",) if waking else ("strata.requests", f"strata.{e['source']}")):
                s = series.setdefault((proj.id, metric, minute), {"tenant_id": proj.tenant_id, "lat": [], "errors": 0})
                s["lat"].append(e["latency_ms"])
                s["errors"] += 1 if status >= 500 and not waking else 0
        for (pid, metric, minute), s in series.items():
            record(db, tenant_id=s["tenant_id"], project_id=pid, metric=metric, latencies_ms=s["lat"],
                   errors=s["errors"], at=minute)
        db.commit()
    if dropped:
        log.warning("the data-plane log buffer was full: %d entries were dropped", dropped)
