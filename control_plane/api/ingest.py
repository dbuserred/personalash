"""What services' data planes send to the control plane: their own logs (OBS-02) and performance
measurements (OBS-03). Authenticated with the data-plane credential."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

from .. import clock, errors
from ..models import Resource
from .deps import DB

router = APIRouter(prefix="/v1")
MAX_BATCH = 1000
LEVELS = ("debug", "info", "warn", "error")


def _p(request: Request):
    return request.app.state.platform


def _dataplane(request: Request) -> None:
    p = _p(request)
    if not p.settings.admin_token or request.headers.get("authorization", "") != f"Bearer {p.settings.admin_token}":
        raise errors.Unauthorized("data-plane credential required")


def _resource(db, resource_id: str | None, database: str | None) -> Resource | None:
    """By ID, or for database logs by the Postgres database name (b_<id>) the engine knows."""
    if database and database.startswith("b_") and not resource_id:
        resource_id = "res_" + database[2:]
    res = db.get(Resource, resource_id) if resource_id else None
    return res if res is not None and res.project_id else None


class LogIn(BaseModel):
    resource_id: str | None = None
    database: str | None = None
    service: str
    level: Literal["debug", "info", "warn", "error"] = "info"
    message: str = Field(max_length=16384)
    at: datetime | None = None
    request_id: str | None = None
    region: str | None = None
    attrs: dict[str, Any] = {}


class LogBatch(BaseModel):
    entries: list[LogIn] = Field(max_length=MAX_BATCH)


@router.post("/dataplane/logs", tags=["data-path"])
def ingest_logs(body: LogBatch, request: Request, db: DB):
    """Database, Data API, auth and function logs, per project, kept in the project's region and
    redacted like every other log (OBS-02). Entries for unknown resources, or claiming another
    region, are refused one by one."""
    from ..models import LogEntry
    from ..observability import _redact_obj, redact

    _dataplane(request)
    accepted, refused = 0, []
    for i, e in enumerate(body.entries):
        res = _resource(db, e.resource_id, e.database)
        if res is None:
            refused.append({"index": i, "reason": "unknown resource"})
            continue
        if e.region and e.region != res.region:
            refused.append({"index": i, "reason": f"logs stay in the project's region ({res.region})"})
            continue
        db.add(LogEntry(tenant_id=res.tenant_id, project_id=res.project_id, region=res.region, service=e.service[:32],
                        resource_id=res.id, request_id=e.request_id, level=e.level, message=redact(e.message),
                        attrs=_redact_obj({**e.attrs, "source": "data-plane"}),
                        created_at=clock.as_utc(e.at) if e.at else clock.now()))
        accepted += 1
    db.commit()
    return {"accepted": accepted, "refused": refused}


class MetricIn(BaseModel):
    resource_id: str
    metric: str = Field(pattern=r"^[a-z0-9_.]{1,64}$")
    latencies_ms: list[float] = Field(default=[], max_length=100_000)
    errors: int = Field(default=0, ge=0)
    at: datetime | None = None


class MetricBatch(BaseModel):
    points: list[MetricIn] = Field(max_length=MAX_BATCH)


@router.post("/dataplane/metrics", tags=["data-path"])
def ingest_metrics(body: MetricBatch, request: Request, db: DB):
    """A service's own measurements of its requests, merged into the project's series (OBS-03)."""
    from ..series import record

    _dataplane(request)
    n = 0
    for m in body.points:
        res = _resource(db, m.resource_id, None)
        if res is None:
            raise errors.NotFound(f"unknown resource {m.resource_id}")
        if any(x < 0 for x in m.latencies_ms):
            raise errors.InvalidRequest("latencies must be >= 0")
        record(db, tenant_id=res.tenant_id, project_id=res.project_id, metric=m.metric,
               latencies_ms=m.latencies_ms, errors=m.errors, at=clock.as_utc(m.at) if m.at else None,
               environment_id=res.environment_id)
        n += len(m.latencies_ms)
    db.commit()
    return {"samples": n}
