from __future__ import annotations

import uuid
from typing import Annotated, Iterator

from fastapi import Depends, Header, Request
from sqlalchemy.orm import Session

from dataclasses import replace

from .. import clock, errors
from ..authz import Ctx, authenticate
from ..models import Tenant

CLIENTS = {"api", "console", "cli", "sdk", "iac", "mcp", "ai-studio", "terminal"}


def _key(token: str) -> str:
    import hashlib

    return hashlib.sha256(token.encode()).hexdigest()


def _where(request: Request) -> dict:
    """aws:SourceIp and aws:SecureTransport for IAM conditions (control_plane/iam): the trusted client
    address, and HTTPS (directly, or as a trusted proxy reports it)."""
    ip = getattr(request.state, "client_ip", None)
    peer = request.client.host if request.client else None
    proxied = ip is not None and peer is not None and ip != peer
    secure = request.url.scheme in ("https", "wss") or (
        proxied and request.headers.get("x-forwarded-proto", "").lower() == "https")
    return {"source_ip": ip, "secure": secure}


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
    token = authorization[7:].strip()
    cache = request.app.state.auth_cache
    from ..crypto import eq

    is_break_glass = bool(platform.settings.admin_token) and eq(token, platform.settings.admin_token)
    if "identity" in platform.impaired and not is_break_glass:
        # HA-06: reads for callers authenticated in the last 60 s; changes fail closed.
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            raise errors.Unavailable("authorization cannot be established: identity is impaired, so changes "
                                     "fail closed", retry_after=30, next_step="Retry shortly; reads still work.")
        hit = cache.get(_key(token))
        if hit is None or (clock.now() - hit[1]).total_seconds() > 60:
            raise errors.Unavailable("identity is impaired and this caller has no recent authentication",
                                     retry_after=30)
        # The tenant's network policy and rate limits still apply below (SR-12).
        ctx = replace(hit[0], request_id=request.state.request_id, client=client, network=request.state.network,
                      **_where(request))
    else:
        ctx = authenticate(db, platform.signer, token, admin_token=platform.settings.admin_token,
                           client=client, request_id=request.state.request_id, correlation_id=x_correlation_id)
        try:
            db.commit()
        except errors.ControlPlaneError as exc:
            # last_used_at is bookkeeping: if it can't be confirmed (recovery store impaired), reads
            # still proceed (HA-06). A fenced former writer refuses everything.
            db.rollback()
            if exc.code == "fenced":
                raise
        cache[_key(token)] = (ctx, clock.now())
        ctx = replace(ctx, network=request.state.network, **_where(request))
    tenant_gate(request, db, ctx, "read" if request.method in ("GET", "HEAD", "OPTIONS") else "change")
    request.state.actor_kind = ctx.kind  # whether a call is a person's (or their app's): strata/inactivity.py
    return ctx


def tenant_gate(request: Request, db: Session, ctx: Ctx, cls: str | None) -> None:
    """The caller's tenant's management network policy (API-01: `private_only` refuses anything not
    through the private endpoint) and its management rate limit (`cls` read or change; None skips
    it). Every management entry point applies it: get_ctx, and the MCP server (mcp._caller)."""
    if not ctx.tenant_id:
        return
    tenant = db.get(Tenant, ctx.tenant_id)
    if tenant is not None and tenant.policy.get("management_access") == "private_only" \
            and ctx.network != "private":
        raise errors.Forbidden("this tenant accepts management requests only through its private endpoint",
                               scope=tenant.id, next_step="Connect through the private endpoint.")
    if cls is not None:
        request.app.state.ratelimiter.take(tenant, request.app.state.platform.settings.region, cls, db=db)


DB = Annotated[Session, Depends(get_db)]
CTX = Annotated[Ctx, Depends(get_ctx)]
IdemKey = Annotated[str | None, Header(alias="Idempotency-Key")]


def new_request_id() -> str:
    return uuid.uuid4().hex
