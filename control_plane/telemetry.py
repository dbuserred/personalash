"""Export a project's logs, metrics and traces to the customer's own tools (OBS-05).

Uses OpenTelemetry's OTLP/HTTP protocol with JSON encoding (`/v1/logs`, `/v1/metrics`,
`/v1/traces` under the configured collector endpoint), so any OpenTelemetry Collector or
OTLP-compatible backend can receive it. The data is the same data the console shows:
logs are the project's log entries, metrics are the values `/metrics` returns, and each
operation is a span.

Delivery is at least once: a watermark per signal advances only after the collector accepts a
batch, so a collector outage delays export and loses nothing still within log retention.

Log entries are numbered when they are written but become visible when their transaction commits,
which is not always in number order (two API processes flushing at once). So the log watermark is
not a single id: entries are sent as soon as they are seen, and for a settle window
(`CP_TELEMETRY_LOG_SETTLE_S`, 30 s by default) after each one sent, the export looks again below
the newest for entries that committed late, keeping the ids it has sent so nothing goes twice. An
entry whose transaction stays open longer than the settle window can be missed.
"""
from __future__ import annotations

import hashlib
import json
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import clock
from .models import LogEntry, Operation, Project, Resource, TelemetryExport

BATCH = 500
LOG_SETTLE_S = 30
# Ids sent within the settle window, kept with the export's watermarks to dedupe the re-scan. A
# project logging faster than this many entries per settle window has its window shortened.
LOG_RECENT_MAX = 10_000
METRICS_EVERY_S = 10
SEVERITY_NUMBER = {"debug": 5, "info": 9, "warn": 13, "warning": 13, "error": 17}


def _ns(dt) -> str:
    return str(int(dt.timestamp() * 1_000_000_000))


def _attr(key: str, value) -> dict:
    if isinstance(value, bool):
        v = {"boolValue": value}
    elif isinstance(value, int):
        v = {"intValue": str(value)}
    elif isinstance(value, float):
        v = {"doubleValue": value}
    else:
        v = {"stringValue": "" if value is None else str(value)}
    return {"key": key, "value": v}


def _resource(proj: Project) -> dict:
    return {"attributes": [_attr("service.name", "control-plane"), _attr("cp.tenant_id", proj.tenant_id),
                           _attr("cp.project_id", proj.id), _attr("cp.project_name", proj.name),
                           _attr("cloud.region", proj.region)]}


SCOPE = {"name": "control-plane", "version": "1"}


def logs_payload(proj: Project, rows: list[LogEntry]) -> dict:
    records = []
    for e in rows:
        attrs = [_attr("cp.service", e.service), _attr("cp.log_id", e.id)]
        if e.request_id:
            attrs.append(_attr("cp.request_id", e.request_id))
        if e.resource_id:
            attrs.append(_attr("cp.resource_id", e.resource_id))
        for k, v in (e.attrs or {}).items():
            attrs.append(_attr(f"cp.attr.{k}", v if isinstance(v, (str, int, float, bool)) else json.dumps(v)))
        records.append({"timeUnixNano": _ns(e.created_at), "observedTimeUnixNano": _ns(e.created_at),
                        # A wake wait (level "waking", strata/obs.py) is informational: INFO, with cp.attr.outcome.
                        "severityText": e.level.upper() if e.level in SEVERITY_NUMBER else "INFO",
                        "severityNumber": SEVERITY_NUMBER.get(e.level, 9),
                        "body": {"stringValue": e.message}, "attributes": attrs})
    return {"resourceLogs": [{"resource": _resource(proj), "scopeLogs": [{"scope": SCOPE, "logRecords": records}]}]}


def metric_points(console: dict) -> list[dict]:
    """The console's `/metrics` view as OTLP gauges (and a sum for period usage)."""
    now = _ns(clock.now())
    gauges: dict[str, list] = {"cp.resource.current_cu": [], "cp.resource.connections": [],
                               "cp.branch.size_bytes": []}
    for r in console["resources"]:
        attrs = [_attr("cp.resource_id", r["id"]), _attr("cp.kind", r["kind"]), _attr("cp.name", r["name"])]
        gauges["cp.resource.current_cu"].append({"timeUnixNano": now, "asDouble": float(r["current_cu"] or 0),
                                                 "attributes": attrs})
        if r.get("connections") is not None:
            gauges["cp.resource.connections"].append({"timeUnixNano": now, "asInt": str(int(r["connections"])),
                                                      "attributes": attrs})
        if r.get("size_bytes") is not None:
            gauges["cp.branch.size_bytes"].append({"timeUnixNano": now, "asInt": str(int(r["size_bytes"])),
                                                   "attributes": attrs})
    out = [{"name": k, "unit": {"cp.resource.current_cu": "CU", "cp.branch.size_bytes": "By"}.get(k, "1"),
            "gauge": {"dataPoints": v}} for k, v in gauges.items() if v]
    out.append({"name": "cp.management.requests_5m", "unit": "1",
                "gauge": {"dataPoints": [{"timeUnixNano": now, "asInt": str(console["management_requests_5m"])}]}})
    out.append({"name": "cp.errors_5m", "unit": "1",
                "gauge": {"dataPoints": [{"timeUnixNano": now, "asInt": str(console["errors_5m"])}]}})
    for name, perf in (console.get("performance_5m") or {}).items():
        attrs = [_attr("cp.metric", name), _attr("cp.window", "5m")]
        for field_, unit in (("rate_per_s", "1/s"), ("p50_ms", "ms"), ("p95_ms", "ms"), ("p99_ms", "ms")):
            if perf.get(field_) is not None:
                out.append({"name": f"cp.performance.{field_}", "unit": unit,
                            "gauge": {"dataPoints": [{"timeUnixNano": now, "asDouble": float(perf[field_]),
                                                      "attributes": attrs}]}})
    usage = [{"timeUnixNano": now, "asDouble": float(line["quantity"]),
              "attributes": [_attr("cp.service", line["service"]), _attr("cp.unit", line["unit"]),
                             _attr("cp.period", console["usage"]["period"])]}
             for line in console["usage"]["lines"]]
    if usage:
        out.append({"name": "cp.usage.quantity", "unit": "1",
                    "sum": {"aggregationTemporality": 2, "isMonotonic": True, "dataPoints": usage}})
    return out


def metrics_payload(proj: Project, console: dict) -> dict:
    return {"resourceMetrics": [{"resource": _resource(proj),
                                 "scopeMetrics": [{"scope": SCOPE, "metrics": metric_points(console)}]}]}


def _hex(s: str, n: int) -> str:
    return hashlib.sha256(s.encode()).hexdigest()[:n]


def traces_payload(proj: Project, ops: list[Operation]) -> dict:
    spans = []
    for op in ops:
        failed = op.state in ("failed", "cancelled")
        attrs = [_attr("cp.operation_id", op.id), _attr("cp.operation_type", op.type), _attr("cp.state", op.state),
                 _attr("cp.trigger", op.trigger), _attr("cp.client", op.client),
                 _attr("cp.steps", ",".join(f"{s['name']}:{s['state']}" for s in op.steps))]
        if op.resource_id:
            attrs.append(_attr("cp.resource_id", op.resource_id))
        if op.failure_class:
            attrs.append(_attr("cp.failure_class", op.failure_class))
        spans.append({"traceId": _hex(op.correlation_id or op.id, 32), "spanId": _hex(op.id, 16),
                      "name": op.type, "kind": 1, "startTimeUnixNano": _ns(op.created_at),
                      "endTimeUnixNano": _ns(op.finished_at or op.updated_at), "attributes": attrs,
                      "status": {"code": 2 if failed else 1, "message": op.failure_reason or ""}})
    return {"resourceSpans": [{"resource": _resource(proj), "scopeSpans": [{"scope": SCOPE, "spans": spans}]}]}


def console_metrics(db: Session, proj: Project, registry, environment_id: str | None = None) -> dict:
    """What GET /projects/{id}/metrics shows, computed the same way. `environment_id`: for an
    identity bound to one environment (PRJ-06), only what belongs to it: its resources, their log
    counts and usage, and limits on its own entities. The per-minute performance series are kept per
    project, not per environment, so it gets none."""
    from sqlalchemy import func

    from .limits import project_limits
    from .metering import period_of, summary
    from .models import LogEntry as L

    resources = []
    live = select(Resource).where(Resource.project_id == proj.id, Resource.deleted_at.is_(None))
    if environment_id:
        live = live.where(Resource.environment_id == environment_id)
    for r in db.scalars(live.order_by(Resource.created_at)):
        if r.kind in ("endpoint", "session", "branch"):
            resources.append({"id": r.id, "kind": r.kind, "name": r.name, "state": r.state, "current_cu": r.current_cu,
                              "environment_id": r.environment_id,
                              "connections": r.observed.get("connections"), "size_bytes": r.observed.get("size_bytes"),
                              "observed_at": r.observed_at.isoformat() if r.observed_at else None})
    since = clock.now() - timedelta(minutes=5)
    # As GET /logs: an environment-bound identity counts its environment's resources' entries only.
    in_env = (L.resource_id.in_(select(Resource.id).where(Resource.environment_id == environment_id)),) \
        if environment_id else ()
    req_count = db.scalar(select(func.count()).select_from(L).where(
        L.project_id == proj.id, L.tenant_id == proj.tenant_id, L.service == "management-api",
        L.created_at >= since, *in_env)) or 0
    errs = db.scalar(select(func.count()).select_from(L).where(
        L.project_id == proj.id, L.tenant_id == proj.tenant_id, L.level == "error", L.created_at >= since,
        *in_env)) or 0
    from .models import MetricPoint
    from .series import summary as perf

    names = [] if environment_id else sorted(set(db.scalars(select(MetricPoint.metric).where(
        MetricPoint.project_id == proj.id, MetricPoint.minute >= since.replace(second=0, microsecond=0)))))
    limits = project_limits(db, proj, registry) if registry is not None else None
    if limits is not None and environment_id:
        mine = set(db.scalars(select(Resource.id).where(Resource.project_id == proj.id,
                                                        Resource.environment_id == environment_id)))
        # Lines about one branch (its endpoints) are another environment's unless the branch is its own.
        limits = [line for line in limits if not line["scope"].startswith("branch:") or line["scope"][7:] in mine]
    return {"resources": resources, "management_requests_5m": req_count, "errors_5m": errs,
            "performance_5m": {n: perf(db, proj.id, n) for n in names},
            "usage": summary(db, proj.tenant_id, period_of(clock.now()), proj.id, environment_id=environment_id),
            "limits": limits}


class Exporter:
    def __init__(self, platform):
        self.p = platform

    def _post(self, db: Session, exp: TelemetryExport, path: str, body: dict) -> None:
        import httpx

        from .crypto import read_secret

        headers = {"Content-Type": "application/json", "User-Agent": "control-plane-otlp/1"}
        if exp.headers_ref:
            headers.update(json.loads(read_secret(db, self.p.vault, exp.headers_ref, tenant_id=exp.tenant_id)))
        from .outbound import request

        r = request("POST", exp.endpoint.rstrip("/") + path, content=json.dumps(body).encode(), headers=headers,
                    timeout=5.0, allow_private=self.p.settings.allow_private_webhooks, max_bytes=64_000)
        if r.status_code >= 300:
            raise RuntimeError(f"collector answered {r.status_code} on {path}")

    def export(self, db: Session, exp: TelemetryExport, *, force_metrics: bool = False) -> dict:
        proj = db.get(Project, exp.project_id)
        if proj is None or proj.deleted_at is not None or not exp.enabled or exp.tenant_id != proj.tenant_id:
            return {}  # (an export is its tenant's configuration: never another owner's telemetry)
        wm, sent = dict(exp.watermarks or {}), dict(exp.exported or {})
        out = {}
        try:
            if "logs" in exp.signals:
                rows = self._due_logs(db, proj, wm)
                if rows:
                    self._post(db, exp, "/v1/logs", logs_payload(proj, rows))
                    self._sent_logs(wm, rows)
                    sent["logs"] = sent.get("logs", 0) + len(rows)
                    out["logs"] = len(rows)
                self._settle_logs(wm)
            if "traces" in exp.signals:
                after = wm.get("traces", "")
                # The owner's operations only: a transferred project's earlier ones are its old owner's.
                stmt = select(Operation).where(Operation.project_id == proj.id, Operation.tenant_id == proj.tenant_id,
                                               Operation.finished_at.is_not(None))
                if after:
                    from datetime import datetime

                    stmt = stmt.where(Operation.finished_at >= datetime.fromisoformat(after.split("|")[0]))
                ops = [o for o in db.scalars(stmt.order_by(Operation.finished_at, Operation.id).limit(BATCH * 2))
                       if f"{o.finished_at.isoformat()}|{o.id}" > after][:BATCH]
                if ops:
                    self._post(db, exp, "/v1/traces", traces_payload(proj, ops))
                    wm["traces"] = f"{ops[-1].finished_at.isoformat()}|{ops[-1].id}"
                    sent["spans"] = sent.get("spans", 0) + len(ops)
                    out["spans"] = len(ops)
            last = wm.get("metrics_at")
            due = force_metrics or last is None or \
                (clock.now().timestamp() - float(last)) >= METRICS_EVERY_S
            if "metrics" in exp.signals and due:
                self._post(db, exp, "/v1/metrics", metrics_payload(proj, console_metrics(db, proj, self.p.registry)))
                wm["metrics_at"] = clock.now().timestamp()
                sent["metric_batches"] = sent.get("metric_batches", 0) + 1
                out["metrics"] = 1
            exp.last_error = None
        except Exception as exc:  # noqa: BLE001 - recorded; the watermark holds, so nothing is lost
            exp.last_error = f"{type(exc).__name__}: {exc}"[:500]
        exp.watermarks, exp.exported = wm, sent
        if out:
            exp.last_export_at = clock.now()
        return out

    # -- logs. The watermark is `logs` (the newest id sent), `logs_floor` (every id at or below it is
    # settled: sent, or taken as never coming) and `logs_recent` ([id, created_at] of the ids above
    # the floor that were sent). Ids between the floor and `logs` that aren't in it are looked for again.
    @staticmethod
    def _log_state(wm: dict) -> tuple[int, int, dict[int, float]]:
        high = int(wm.get("logs", 0))
        return high, int(wm.get("logs_floor", high)), {int(i): float(t) for i, t in wm.get("logs_recent", [])}

    def _due_logs(self, db: Session, proj: Project, wm: dict) -> list[LogEntry]:
        high, floor, recent = self._log_state(wm)
        mine = (LogEntry.project_id == proj.id, LogEntry.tenant_id == proj.tenant_id)
        late: list[LogEntry] = []
        if high > floor:  # committed after a newer entry had already been sent
            ids = db.scalars(select(LogEntry.id).where(*mine, LogEntry.id > floor, LogEntry.id <= high)).all()
            missing = sorted(set(ids) - recent.keys())[:BATCH]
            if missing:
                late = list(db.scalars(select(LogEntry).where(*mine, LogEntry.id.in_(missing))
                                       .order_by(LogEntry.id)))
        if len(late) >= BATCH:
            return late
        return late + list(db.scalars(select(LogEntry).where(*mine, LogEntry.id > high).order_by(LogEntry.id)
                                      .limit(BATCH - len(late))))

    def _sent_logs(self, wm: dict, rows: list[LogEntry]) -> None:
        high, floor, recent = self._log_state(wm)
        for e in rows:
            recent[e.id] = clock.as_utc(e.created_at).timestamp()
        wm["logs"], wm["logs_floor"] = max(high, max(e.id for e in rows)), floor
        wm["logs_recent"] = [[i, t] for i, t in sorted(recent.items())]

    def _settle_logs(self, wm: dict) -> None:
        """Move the floor up past entries older than the settle window: anything numbered below them
        that still hasn't committed is taken as rolled back."""
        if "logs" not in wm:
            return
        _, floor, recent = self._log_state(wm)
        cutoff = clock.now().timestamp() - self.p.settings.telemetry_log_settle_s
        settled = [i for i, t in recent.items() if t <= cutoff]
        if settled:
            floor = max(floor, max(settled))
        if len(recent) > LOG_RECENT_MAX:
            floor = max(floor, sorted(recent)[-LOG_RECENT_MAX - 1])
        wm["logs_floor"] = floor
        wm["logs_recent"] = [[i, t] for i, t in sorted(recent.items()) if i > floor]

    def run(self, db: Session, mine=lambda tenant_id: True) -> int:
        n = 0
        for exp in db.scalars(select(TelemetryExport).where(TelemetryExport.enabled.is_(True),
                                                            TelemetryExport.deleted_at.is_(None))):
            if mine(exp.tenant_id) and self.export(db, exp):
                n += 1
        return n


def export_view(e: TelemetryExport) -> dict:
    return {"id": e.id, "project_id": e.project_id, "endpoint": e.endpoint, "protocol": "otlp/http+json",
            "signals": e.signals, "enabled": e.enabled, "has_headers": e.headers_ref is not None,
            "exported": e.exported, "last_export_at": e.last_export_at.isoformat() if e.last_export_at else None,
            "last_error": e.last_error}
