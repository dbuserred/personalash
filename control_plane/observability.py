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
    (re.compile(r"(?i)\b(basic\s+)[A-Za-z0-9+/=]{8,}"), r"\1[REDACTED]"),
    # key=value, key: value, and JSON ("client_secret": "...") forms (SR-42)
    (re.compile(r"(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|"
                r"credential|authorization)\w*[\"']?)(\s*[=:]\s*)([\"']?)([^\s,;&'\"}]+)"), r"\1\2\3[REDACTED]"),
    # user:password@ in any URL (postgres, redis, amqp, https ...), and :password@ with no user
    # (redis://:token@host, as Redis and Valkey clients write an AUTH token)
    (re.compile(r"([a-z][a-z0-9+.\-]*://[^:/@\s]*:)[^@\s]+@"), r"\1[REDACTED]@"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
     "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b"), "[REDACTED_AWS_KEY]"),
    # JWTs (Strata API keys, end users' access tokens): header.claims.signature, base64url (TM-SANDBOX-5)
    (re.compile(r"eyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]*"), "[REDACTED_JWT]"),
    # SQL that sets a password: ALTER ROLE x PASSWORD 'secret' (database logs, OBS-02)
    (re.compile(r"(?i)(password\s+)'(?:[^']|'')*'"), r"\1'[REDACTED]'"),
]


_INTERNAL = [
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "[address]"),
    (re.compile(r"\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}\b", re.I), "[address]"),
    (re.compile(r"\b[\w-]+(?:\.[\w-]+)*\.(?:internal|local|localdomain|svc|cluster\.local|"
                r"compute\.amazonaws\.com|rds\.amazonaws\.com)\b", re.I), "[host]"),
    (re.compile(r'(server at |host=|host )"?[\w.-]+"?', re.I), r"\1[host]"),
    (re.compile(r"/(?:home|tmp|var|data|etc|usr|opt|root|srv|mnt|run)(?:/[\w.-]+)+"), "[path]"),
]


def public_error(exc_or_text) -> str:
    """An error as a tenant may see it (operation failure reasons, step errors): our own errors as
    they are; anything else with secrets, addresses, host names and file paths removed (SR-43)."""
    from .errors import ControlPlaneError

    if isinstance(exc_or_text, ControlPlaneError):
        return exc_or_text.message
    text = redact(str(exc_or_text))
    for pattern, repl in _INTERNAL:
        text = pattern.sub(repl, text)
    return text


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
                resource_id: str | None = None, dedupe_key: str | None = None,
                channel_id: str | None = None) -> Alert | None:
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

    enqueue(db, alert, channel_id=channel_id)  # OBS-04: delivered to the tenant's channels by the controller
    return alert
