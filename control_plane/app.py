from __future__ import annotations

import logging
import re
import threading
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from . import errors, migrate
from .adapters.analytics import AnalyticsAdapter
from .adapters.base import Adapter, AdapterRegistry
from .adapters.mercury import MercuryAdapter
from .adapters.services import WorkspaceAdapter, auth_adapter, data_api_adapter, storage_adapter
from .capacity import Capacity
from .config import Settings
from .controller import Controller
from .crypto import Signer, Vault
from .db import make_engine, make_sessionmaker
from .limits import RateLimiter
from .metering import Admission, Ledger
from .models import Project
from .observability import log as write_log
from .platform import Platform

log = logging.getLogger(__name__)
PROJECT_PATH = re.compile(r"^/v1/projects/(prj_[0-9a-f]{20})")


def default_adapters(settings: Settings, vault: Vault) -> list[Adapter]:
    return [MercuryAdapter(vault, settings.data_dir, settings.mercury_admin_url),
            AnalyticsAdapter(vault, settings.data_dir), auth_adapter(), data_api_adapter(), storage_adapter(),
            WorkspaceAdapter()]


def create_app(settings: Settings | None = None, adapters: list[Adapter] | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    engine = make_engine(settings.database_url)
    if settings.auto_migrate:
        migrate.upgrade(engine)
    sessions = make_sessionmaker(engine)
    vault = Vault(settings.master_key)
    registry = AdapterRegistry()
    for a in adapters if adapters is not None else default_adapters(settings, vault):
        registry.register(a)
    platform = Platform(settings=settings, sessions=sessions, registry=registry, capacity=Capacity(settings),
                        admission=Admission(settings), ledger=Ledger(settings), vault=vault,
                        signer=Signer(vault, overlap_s=settings.token_ttl_s))
    controller = Controller(platform)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        stop = threading.Event()
        thread = None
        if settings.controller_interval > 0:
            def loop():
                while not stop.is_set():
                    try:
                        controller.run_once()
                    except Exception:  # keep the controller alive
                        log.exception("controller pass failed")
                    stop.wait(settings.controller_interval)

            thread = threading.Thread(target=loop, name="controller", daemon=True)
            thread.start()
        yield
        stop.set()
        if thread:
            thread.join(timeout=5)

    app = FastAPI(title="Regional Control Plane", version="1.0.0", lifespan=lifespan,
                  description="Multi-tenant control plane: tenants, workspaces, projects, services, operations, "
                              "metering and the adapter contract. See /v1/meta.")
    app.state.platform = platform
    app.state.controller = controller
    app.state.ratelimiter = RateLimiter(settings)

    @app.middleware("http")
    async def request_context(request: Request, call_next):
        rid = request.headers.get("x-request-id") or __import__("uuid").uuid4().hex
        request.state.request_id = rid
        response = await call_next(request)
        response.headers["X-Request-ID"] = rid
        m = PROJECT_PATH.match(request.url.path)
        if m:
            _log_request(platform, m.group(1), request, response.status_code, rid)
        return response

    @app.exception_handler(errors.ControlPlaneError)
    async def _cp_error(request: Request, exc: errors.ControlPlaneError):
        headers = {}
        if exc.status_code == 401:
            headers["WWW-Authenticate"] = "Bearer"
        if exc.retry_after is not None:
            headers["Retry-After"] = str(max(1, int(exc.retry_after + 0.999)))
        request.state.error = exc.message
        return JSONResponse(exc.body(getattr(request.state, "request_id", None)), status_code=exc.status_code,
                            headers=headers)

    @app.exception_handler(RequestValidationError)
    async def _validation(request: Request, exc: RequestValidationError):
        err = errors.InvalidRequest("request validation failed", next_step="Correct the fields listed in details.",
                                    problems=[{"loc": list(e["loc"]), "msg": e["msg"]} for e in exc.errors()])
        request.state.error = err.message
        return JSONResponse(err.body(getattr(request.state, "request_id", None)), status_code=422)

    @app.get("/healthz", tags=["meta"])
    def healthz():
        return {"status": "ok", "region": settings.region}

    from .api import projects, tenancy
    from .mcp import router as mcp_router

    app.include_router(tenancy.router)
    app.include_router(projects.router)
    app.include_router(mcp_router)
    return app


def _log_request(platform: Platform, project_id: str, request: Request, status: int, rid: str) -> None:
    """Every management request against a project lands in that project's logs (OBS-02)."""
    try:
        with platform.sessions() as db:
            proj = db.get(Project, project_id)
            if proj is None:
                return
            err = getattr(request.state, "error", None)
            write_log(db, tenant_id=proj.tenant_id, project_id=proj.id, region=proj.region, service="management-api",
                      request_id=rid, level="error" if status >= 500 else ("warn" if status >= 400 else "info"),
                      message=f"{request.method} {request.url.path} -> {status}" + (f": {err}" if err else ""),
                      method=request.method, status=status, query=str(request.url.query))
            db.commit()
    except Exception:  # noqa: BLE001 - logging must never break a request
        log.exception("request log failed")
