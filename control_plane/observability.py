"""Project logs with redaction (OBS-02), alerts as durable records (OBS-04)."""
from __future__ import annotations

import re

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import clock
from .models import Alert, LogEntry

_REDACTIONS = [
    (re.compile(r"cp[kp]_[A-Za-z0-9_\-]{8,}"), "[REDACTED_KEY]"),
    (re.compile(r"cpt\.[A-Za-z0-9_\-.]+"), "[REDACTED_TOKEN]"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9_\-.=]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(password|passwd|secret|token|api[_-]?key)(\s*[=:]\s*)([^\s,;&'\"]+)"), r"\1\2[REDACTED]"),
    (re.compile(r"(postgres(?:ql)?(?:\+\w+)?://[^:/@\s]+:)[^@\s]+@"), r"\1[REDACTED]@"),
    # SQL that sets a password: ALTER ROLE x PASSWORD 'secret' (database logs, OBS-02)
    (re.compile(r"(?i)(password\s+)'(?:[^']|'')*'"), r"\1'[REDACTED]'"),
]


def redact(text: str) -> str:
    for pattern, repl in _REDACTIONS:
        text = pattern.sub(repl, text)
    return text


def _redact_obj(obj):
    if isinstance(obj, str):
        return redact(obj)
    if isinstance(obj, dict):
        return {k: ("[REDACTED]" if re.search(r"(?i)password|secret|token|key$", k) else _redact_obj(v))
                for k, v in obj.items()}
    if isinstance(obj, list):
        return [_redact_obj(v) for v in obj]
    return obj


def log(db: Session, *, tenant_id: str, project_id: str | None, region: str, service: str,
        message: str, level: str = "info", resource_id: str | None = None,
        request_id: str | None = None, **attrs) -> None:
    db.add(LogEntry(tenant_id=tenant_id, project_id=project_id, region=region, service=service,
                    resource_id=resource_id, request_id=request_id, level=level,
                    message=redact(message), attrs=_redact_obj(attrs)))


def raise_alert(db: Session, *, tenant_id: str, kind: str, severity: str, reason: str,
                action_required: str | None = None, project_id: str | None = None,
                resource_id: str | None = None, dedupe_key: str | None = None) -> Alert | None:
    if dedupe_key and db.scalars(select(Alert).where(Alert.dedupe_key == dedupe_key)).first():
        return None
    alert = Alert(tenant_id=tenant_id, project_id=project_id, resource_id=resource_id, kind=kind,
                  severity=severity, reason=reason, action_required=action_required, dedupe_key=dedupe_key,
                  history=[{"at": clock.now().isoformat(), "event": "raised", "by": "system"}])
    db.add(alert)
    try:
        with db.begin_nested():
            db.flush()
    except IntegrityError:
        return None
    from .notify import enqueue

    enqueue(db, alert)  # OBS-04: delivered to the tenant's channels by the controller
    return alert
