from __future__ import annotations

import uuid
from typing import Annotated, Iterator

from fastapi import Depends, Header, Request
from sqlalchemy.orm import Session

from .. import errors
from ..authz import Ctx, authenticate
from ..models import Tenant

CLIENTS = {"api", "console", "cli", "sdk", "iac", "mcp", "ai-studio"}


def get_db(request: Request) -> Iterator[Session]:
    with request.app.state.platform.sessions() as db:
        yield db


def get_ctx(request: Request, db: Annotated[Session, Depends(get_db)],
            authorization: Annotated[str | None, Header()] = None,
            x_client: Annotated[str | None, Header()] = None,
            x_correlation_id: Annotated[str | None, Header()] = None) -> Ctx:
    platform = request.app.state.platform
    if not authorization or not authorization.lower().startswith("bearer "):
        raise errors.Unauthorized("missing bearer token", next_step="Send Authorization: Bearer <token>.")
    client = (x_client or "api").lower()
    client = client if client in CLIENTS else "api"
    ctx = authenticate(db, platform.signer, authorization[7:].strip(), admin_token=platform.settings.admin_token,
                       client=client, request_id=request.state.request_id, correlation_id=x_correlation_id)
    try:
        db.commit()
    except errors.ControlPlaneError as exc:
        # last_used_at is bookkeeping: if it can't be confirmed (recovery store impaired), reads
        # still proceed (HA-06). A fenced former writer refuses everything.
        db.rollback()
        if exc.code == "fenced":
            raise
    if ctx.tenant_id:
        tenant = db.get(Tenant, ctx.tenant_id)
        cls = "read" if request.method in ("GET", "HEAD", "OPTIONS") else "change"
        request.app.state.ratelimiter.take(tenant, platform.settings.region, cls)
    return ctx


DB = Annotated[Session, Depends(get_db)]
CTX = Annotated[Ctx, Depends(get_ctx)]
IdemKey = Annotated[str | None, Header(alias="Idempotency-Key")]


def new_request_id() -> str:
    return uuid.uuid4().hex
