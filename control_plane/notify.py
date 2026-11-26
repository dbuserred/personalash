"""Alert delivery and metric alert rules (OBS-04).

An alert is a durable record first (observability.raise_alert); delivery is a second, durable
step. Each alert gets one Notification per matching channel, retried with backoff until it is
delivered or runs out of attempts, and every attempt is visible. Platform alerts (caps, budgets,
incidents, failed deployments, recoveries) and developers' metric alerts take the same path.

Webhooks are signed: `X-CP-Signature: sha256=<hex HMAC of "<timestamp>.<body>">` with the
channel's signing secret, so a receiver can reject forgeries and replays.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from datetime import timedelta
from email.message import EmailMessage
from urllib.parse import urlparse

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import clock, errors
from .models import (Alert, AlertRule, LedgerEntry, LogEntry, Notification, NotificationChannel, Project,
                     Resource)

SEVERITY = {"info": 0, "warning": 1, "critical": 2}
EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
MAX_ATTEMPTS = 6
BACKOFF_S = 15
# At most this many messages a minute to one channel; the rest wait (not counted as attempts), so a
# burst of alerts can't flood a Slack channel or open a hundred tickets in a minute.
RATE_PER_MIN = 30
RATE_DEFER_S = 30
COMPARATORS = {">": lambda a, b: a > b, ">=": lambda a, b: a >= b, "<": lambda a, b: a < b,
               "<=": lambda a, b: a <= b}
METRICS = {
    "compute_cu_s": "compute used this billing period, CU-seconds",
    "spend": "spend this billing period, USD",
    "errors_5m": "error log entries in the last 5 minutes",
    "requests_5m": "management API requests in the last 5 minutes",
    "connections": "open connections across the project's endpoints",
    "storage_bytes": "storage across the project's branches, bytes",
    "current_cu": "compute in use now, CU",
    # Strata data-plane traffic (strata/obs.py), over the rule's window (window_minutes, default 5).
    "error_rate_pct": "share of data-plane requests answered with a 5xx over the window, percent",
    "p95_latency_ms": "95th percentile data-plane request latency over the window, ms",
    "data_requests": "data-plane requests over the window",
    "database_size_mb": "database size across the project's branches, MB",
}
WINDOWED = {"error_rate_pct", "p95_latency_ms", "data_requests"}
DEFAULT_WINDOW_MIN = 5


# ---- channels -----------------------------------------------------------------------------------------

def validate_target(kind: str, target: str, settings) -> None:
    if kind == "email":
        if not EMAIL.match(target):
            raise errors.InvalidRequest("not an email address", next_step="Give an address like ops@example.com.")
        return
    from .outbound import OutboundRefused, resolve

    u = urlparse(target)
    if u.scheme not in ("https", "http") or not u.hostname:
        raise errors.InvalidRequest("a webhook needs an absolute https URL")
    if u.scheme != "https" and not settings.allow_private_webhooks:
        raise errors.InvalidRequest("webhooks must use https", next_step="Use an https URL.")
    try:
        # Checked again, and pinned, at every send (control_plane/outbound.py).
        resolve(target, allow_private=settings.allow_private_webhooks)
    except OutboundRefused as exc:
        # Webhooks never reach the platform's own network.
        raise errors.InvalidRequest(f"webhooks must point at a public https address: {exc}",
                                    next_step="Use a publicly reachable https endpoint.") from None


def sign(secret: str, timestamp: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()


def channel_view(c: NotificationChannel) -> dict:
    """What anyone allowed to list channels sees. Integration credentials are never in it: only
    their non-secret settings (`config`) and whether credentials are stored."""
    from .integrations import PROVIDERS

    p = PROVIDERS.get(c.kind)
    out = {"id": c.id, "kind": c.kind, "target": c.target, "alert_kinds": c.alert_kinds,
           "min_severity": c.min_severity, "project_id": c.project_id, "enabled": c.enabled,
           "signed": c.secret_ref is not None, "created_at": c.created_at.isoformat()}
    if p is not None:
        out.update(label=p.label, ticketing=p.ticketing, config=dict(c.config or {}),
                   credentials_stored=c.credentials_ref is not None)
    return out


def notification_view(n: Notification) -> dict:
    return {"id": n.id, "alert_id": n.alert_id, "channel_id": n.channel_id, "event": n.event, "state": n.state,
            "attempts": n.attempts, "last_error": n.last_error, "last_status": n.last_status,
            "delivered_at": n.delivered_at.isoformat() if n.delivered_at else None, "latency_s": n.latency_s,
            "created_at": n.created_at.isoformat()}


# ---- enqueue --------------------------------------------------------------------------------------------

def enqueue(db: Session, alert: Alert, event: str = "raised", *, channel_id: str | None = None,
            kinds=None) -> int:
    """One pending delivery per matching channel. Safe to repeat. `channel_id` narrows it to one
    channel (a test), `kinds` to channels of those kinds."""
    from .integrations import PROVIDERS

    n = 0
    stmt = select(NotificationChannel).where(NotificationChannel.tenant_id == alert.tenant_id,
                                             NotificationChannel.enabled.is_(True),
                                             NotificationChannel.deleted_at.is_(None))
    if channel_id:
        stmt = stmt.where(NotificationChannel.id == channel_id)
    for c in db.scalars(stmt):
        if kinds is not None and c.kind not in kinds:
            continue
        if c.kind in PROVIDERS and event not in PROVIDERS[c.kind].events:
            continue
        if not channel_id and c.alert_kinds and alert.kind not in c.alert_kinds:
            continue
        if SEVERITY.get(alert.severity, 0) < SEVERITY.get(c.min_severity, 0):
            continue
        if c.project_id and c.project_id != alert.project_id:
            continue
        if db.scalars(select(Notification.id).where(Notification.alert_id == alert.id,
                                                    Notification.channel_id == c.id,
                                                    Notification.event == event)).first():
            continue
        db.add(Notification(tenant_id=alert.tenant_id, alert_id=alert.id, channel_id=c.id, event=event,
                            next_attempt_at=clock.now()))
        try:
            with db.begin_nested():
                db.flush()
            n += 1
        except IntegrityError:
            pass
    return n


def payload(alert: Alert, event: str, delivery_id: str) -> dict:
    return {"delivery_id": delivery_id, "event": f"alert.{event}", "alert": {
        "id": alert.id, "kind": alert.kind, "severity": alert.severity, "reason": alert.reason,
        "action_required": alert.action_required, "tenant_id": alert.tenant_id, "project_id": alert.project_id,
        "resource_id": alert.resource_id, "state": alert.state, "created_at": alert.created_at.isoformat(),
        "href": f"/v1/alerts/{alert.id}"}}


# ---- delivery ---------------------------------------------------------------------------------------------

class Notifier:
    def __init__(self, settings):
        self.settings = settings

    def deliver_due(self, db: Session, vault, tenant_filter=None, limit: int = 100) -> int:
        from .integrations import TICKETING, Defer

        now = clock.now()
        due = db.scalars(select(Notification).where(Notification.state == "pending",
                                                    Notification.next_attempt_at <= now)
                         .order_by(Notification.created_at).limit(limit)).all()
        sent = 0
        recent: dict[str, int] = {}  # channel -> messages sent to it in the last minute
        for n in due:
            if tenant_filter is not None and not tenant_filter(n.tenant_id):
                continue
            alert, channel = db.get(Alert, n.alert_id), db.get(NotificationChannel, n.channel_id)
            if alert is None or channel is None or channel.deleted_at is not None or not channel.enabled:
                n.state, n.last_error = "failed", "channel removed or disabled"
                continue
            if channel.id not in recent:
                recent[channel.id] = db.scalar(select(func.count()).select_from(Notification).where(
                    Notification.channel_id == channel.id, Notification.delivered_at >= now - timedelta(minutes=1)))
            if recent[channel.id] >= RATE_PER_MIN:
                n.next_attempt_at = now + timedelta(seconds=RATE_DEFER_S)
                n.last_error = f"rate limited: over {RATE_PER_MIN} messages a minute to this channel; deferred"
                continue
            n.attempts += 1
            skipped = None
            try:
                with db.begin_nested():  # a failed send leaves nothing half-written
                    skipped = self._send(db, vault, channel, alert, n)
            except Defer as exc:
                n.attempts -= 1
                n.next_attempt_at, n.last_error = now + timedelta(seconds=exc.seconds), str(exc)
                continue
            except Exception as exc:  # noqa: BLE001 - every failure is recorded, then retried
                n.last_error = f"{type(exc).__name__}: {exc}"[:500]
                n.last_status = getattr(exc, "status", None) or n.last_status
                if n.attempts >= MAX_ATTEMPTS:
                    n.state = "failed"
                else:
                    n.next_attempt_at = now + timedelta(seconds=BACKOFF_S * 2 ** (n.attempts - 1))
                continue
            if skipped:
                n.state, n.last_error = "skipped", skipped[:500]
                continue
            recent[channel.id] += 1
            n.state, n.delivered_at, n.last_error = "delivered", clock.now(), None
            n.latency_s = round((n.delivered_at - alert.created_at).total_seconds(), 3)
            alert.history = [*alert.history, {"at": n.delivered_at.isoformat(), "event": "notified",
                                              "by": "system", "channel_id": channel.id, "kind": channel.kind}]
            sent += 1
            if alert.kind == "test" and channel.kind in TICKETING and n.event == "raised":
                # A test ticket is opened and then resolved, so it doesn't linger in the queue.
                alert.state = "resolved"
                alert.history = [*alert.history, {"at": clock.now().isoformat(), "event": "cleared", "by": "system",
                                                  "note": "test complete"}]
                enqueue(db, alert, "resolved", channel_id=channel.id)
                due.extend(db.scalars(select(Notification).where(  # in this same pass
                    Notification.alert_id == alert.id, Notification.channel_id == channel.id,
                    Notification.event == "resolved", Notification.state == "pending")))
        return sent

    def _send(self, db: Session, vault, channel: NotificationChannel, alert: Alert, n: Notification) -> str | None:
        from .integrations import PROVIDERS, deliver

        if channel.kind in PROVIDERS:
            return deliver(db, self.settings, vault, channel, alert, n)
        body = payload(alert, n.event, n.id)
        if channel.kind == "webhook":
            import httpx

            from .crypto import read_secret

            raw = json.dumps(body, separators=(",", ":")).encode()
            ts = str(int(clock.now().timestamp()))
            headers = {"Content-Type": "application/json", "X-CP-Delivery": n.id, "X-CP-Timestamp": ts,
                       "User-Agent": "control-plane-alerts/1"}
            if channel.secret_ref:
                headers["X-CP-Signature"] = sign(read_secret(db, vault, channel.secret_ref,
                                                             tenant_id=channel.tenant_id), ts, raw)
            from .outbound import request

            r = request("POST", channel.target, content=raw, headers=headers, timeout=5.0,
                        allow_private=self.settings.allow_private_webhooks, max_bytes=64_000)
            n.last_status = r.status_code
            if r.status_code >= 300:
                raise RuntimeError(f"webhook answered {r.status_code}")
            return None
        if not self.settings.smtp_host:
            raise RuntimeError("email delivery is not configured (CP_SMTP_HOST)")
        a = body["alert"]
        msg = EmailMessage()
        msg["From"], msg["To"] = self.settings.smtp_from, channel.target
        msg["Subject"] = f"[{a['severity'].upper()}] {a['kind']}: {a['reason']}"[:200]
        msg["X-CP-Delivery"] = n.id
        msg.set_content(f"{a['reason']}\n\nAction required: {a['action_required'] or 'none'}\n"
                        f"Project: {a['project_id'] or '-'}\nAlert: {a['id']} ({a['href']})\n"
                        f"Raised: {a['created_at']}\n")
        from .mail import send as mail

        mail(self.settings, msg)
        return None


# ---- metric alert rules ---------------------------------------------------------------------------------

def metric_value(db: Session, rule: AlertRule) -> float:
    from .metering import period_of

    now = clock.now()
    m = rule.metric
    if m in ("compute_cu_s", "spend"):
        col = LedgerEntry.quantity if m == "compute_cu_s" else LedgerEntry.amount
        stmt = select(func.coalesce(func.sum(col), 0.0)).where(LedgerEntry.project_id == rule.project_id,
                                                                LedgerEntry.period == period_of(now))
        if m == "compute_cu_s":
            stmt = stmt.where(LedgerEntry.unit.like("%cu_s"))
        if rule.environment_id:
            stmt = stmt.where(LedgerEntry.environment_id == rule.environment_id)
        return float(db.scalar(stmt))
    if m in ("errors_5m", "requests_5m"):
        stmt = select(func.count()).select_from(LogEntry).where(
            LogEntry.project_id == rule.project_id, LogEntry.created_at >= now - timedelta(minutes=5))
        stmt = stmt.where(LogEntry.level == "error") if m == "errors_5m" else \
            stmt.where(LogEntry.service == "management-api")
        return float(db.scalar(stmt) or 0)
    if m in WINDOWED:
        from .series import query

        minutes = rule.window_minutes or DEFAULT_WINDOW_MIN
        # One step longer than the window: the window's minutes merge into a single point.
        pts = query(db, rule.project_id, "strata.requests", now - timedelta(minutes=minutes), now,
                    step_s=60 * (minutes + 1))
        count, errs = sum(p["count"] for p in pts), sum(p["errors"] for p in pts)
        if m == "data_requests":
            return float(count)
        if m == "error_rate_pct":
            return round(100.0 * errs / count, 3) if count else 0.0
        return float(pts[-1]["p95_ms"] or 0.0) if pts else 0.0
    stmt = select(Resource).where(Resource.project_id == rule.project_id, Resource.deleted_at.is_(None))
    if rule.environment_id:
        stmt = stmt.where(Resource.environment_id == rule.environment_id)
    rows = list(db.scalars(stmt))
    if m == "connections":
        return float(sum(r.observed.get("connections") or 0 for r in rows if r.kind in ("endpoint", "session")))
    if m == "storage_bytes":
        return float(sum(r.observed.get("size_bytes") or 0 for r in rows if r.kind == "branch"))
    if m == "database_size_mb":
        return round(sum(r.observed.get("size_bytes") or 0 for r in rows
                         if r.kind == "branch" and r.service == "mercury") / 1024 ** 2, 3)
    return float(sum(r.current_cu for r in rows))


def evaluate_rules(db: Session, mine=lambda tenant_id: True) -> int:
    """Raise an alert when a rule starts breaching; clear it when it stops."""
    from .observability import raise_alert

    fired = 0
    for rule in db.scalars(select(AlertRule).where(AlertRule.deleted_at.is_(None))):
        if not mine(rule.tenant_id):
            continue
        proj = db.get(Project, rule.project_id)
        if proj is None or proj.deleted_at is not None:
            continue
        value = metric_value(db, rule)
        rule.last_value, rule.last_evaluated_at = value, clock.now()
        breaching = COMPARATORS[rule.comparator](value, rule.threshold)
        if breaching and rule.state == "ok":
            rule.state, rule.breaches = "firing", rule.breaches + 1
            if raise_alert(db, tenant_id=rule.tenant_id, project_id=rule.project_id, kind="metric",
                           severity=rule.severity,
                           reason=f"{rule.name}: {rule.metric} is {value:g} ({rule.comparator} {rule.threshold:g})"
                                  + (f" over {rule.window_minutes or DEFAULT_WINDOW_MIN} min" if rule.metric in WINDOWED
                                     else ""),
                           action_required="Investigate the project; the alert clears when the metric recovers.",
                           dedupe_key=f"rule:{rule.id}:{rule.breaches}"):
                fired += 1
        elif not breaching and rule.state == "firing":
            rule.state = "ok"
            a = db.scalars(select(Alert).where(Alert.dedupe_key == f"rule:{rule.id}:{rule.breaches}")).first()
            if a is not None and a.state != "resolved":
                a.state = "resolved"
                a.history = [*a.history, {"at": clock.now().isoformat(), "event": "cleared", "by": "system",
                                          "value": value}]
                enqueue(db, a, "resolved")
    return fired


def rule_view(r: AlertRule) -> dict:
    return {"id": r.id, "project_id": r.project_id, "environment_id": r.environment_id, "name": r.name,
            "metric": r.metric, "comparator": r.comparator, "threshold": r.threshold, "severity": r.severity,
            "window_minutes": (r.window_minutes or DEFAULT_WINDOW_MIN) if r.metric in WINDOWED else None,
            "state": r.state, "last_value": r.last_value,
            "last_evaluated_at": r.last_evaluated_at.isoformat() if r.last_evaluated_at else None}
