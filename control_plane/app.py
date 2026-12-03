from __future__ import annotations

import logging
import re
import threading
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from . import errors, migrate
from .adapters.analytics import AnalyticsAdapter
from .adapters.base import Adapter, AdapterRegistry
from .adapters.mercury import MercuryAdapter
from .adapters.services import WorkspaceAdapter, auth_adapter, data_api_adapter, storage_adapter
from .adapters.engines import ElasticComputeAdapter, VectorAdapter
from .capacity import Capacity
from .config import Settings
from .controller import Controller
from .crypto import Signer, Vault
from .db import make_engine, make_sessionmaker
from .metering import Admission, Ledger
from .models import Project
from .observability import log as write_log
from .platform import Platform

log = logging.getLogger(__name__)
PROJECT_PATH = re.compile(r"^/v1/projects/(prj_[0-9a-f]{20})")
# Management calls on a project, for its activity clock (strata/inactivity.py).
MANAGED_PROJECT_PATH = re.compile(r"^/(?:v1|strata/v1)/projects/(prj_[0-9a-f]{20})(?:[/:]|$)")
STANDBY_PATHS = ("/healthz", "/metrics", "/v1/platform/failover", "/v1/platform/regional-state",
                 "/v1/platform/degraded-modes")


def default_adapters(settings: Settings, vault: Vault) -> list[Adapter]:
    return [MercuryAdapter(vault, settings.data_dir, settings.mercury_admin_url, require_tls=settings.require_db_tls,
                           public_address=settings.mercury_public_address),
            AnalyticsAdapter(vault, settings.data_dir), auth_adapter(), data_api_adapter(), storage_adapter(),
            WorkspaceAdapter(), ElasticComputeAdapter(), VectorAdapter(), _cache_adapter()]


def _cache_adapter() -> Adapter:
    # Strata Cache (strata/cache): always registered, so a project's cache can be deleted even after
    # CP_STRATA_CACHE is turned off; the catalog hides it and enabling is refused while off.
    from .strata.cache.adapter import CacheAdapter

    return CacheAdapter()


def _bind_vector(registry) -> None:
    """Vector search is pgvector in the project's Mercury databases when Mercury runs on a real
    Postgres; otherwise it stays simulated."""
    try:
        vec, mercury = registry.get("vector"), registry.get("mercury")
    except Exception:
        return
    if isinstance(vec, VectorAdapter) and isinstance(mercury, MercuryAdapter) and mercury.real:
        vec.bind(mercury)


def create_app(settings: Settings | None = None, adapters: list[Adapter] | None = None,
               gateway=None, billing=None) -> FastAPI:
    settings = settings or Settings.from_env()
    if settings.strata_cache and not settings.master_key:
        # The HTTP API's per-project cache passwords are derived from the master key: without one
        # they would be computable from a project's (public) ID (strata/cache/acl.py).
        raise ValueError("CP_STRATA_CACHE=on needs CP_MASTER_KEY")
    engine = make_engine(settings.database_url, require_tls=settings.require_db_tls,
                         pool_size=settings.db_pool_size, max_overflow=settings.db_max_overflow)
    if settings.auto_migrate:
        migrate.upgrade(engine)
    sessions = make_sessionmaker(engine)
    sessions.configure(info={"platform_settings": settings})  # for views that need a setting (auto_pause)
    replicator = directory = None
    if settings.replica_url and not settings.standby:
        from .replication import Replicator

        replica = make_engine(settings.replica_url, require_tls=settings.require_db_tls)
        migrate.upgrade(replica)
        replicator = Replicator(replica, home_region=settings.region,
                                writer_region=settings.writer_region or settings.region)
        replicator.bootstrap()
        replicator.install(sessions)
    if settings.directory_url:
        from .directory import Directory

        directory = Directory(settings.directory_url, require_tls=settings.require_db_tls)
    vault = Vault(settings.master_key)
    registry = AdapterRegistry()
    for a in adapters if adapters is not None else default_adapters(settings, vault):
        registry.register(a)
    _bind_vector(registry)
    platform = Platform(settings=settings, sessions=sessions, registry=registry, capacity=Capacity(settings),
                        admission=Admission(settings), ledger=Ledger(settings), vault=vault,
                        signer=Signer(vault, overlap_s=settings.token_ttl_s), replicator=replicator,
                        directory=directory, standby=settings.standby,
                        writer_region=settings.writer_region or settings.region)
    from .gateway import Gateway

    platform.gateway = gateway if gateway is not None else Gateway(settings.region, registry)
    from .billing import LocalBillingProvider
    from .notify import Notifier

    platform.billing = billing if billing is not None else LocalBillingProvider(settings.data_dir)
    platform.notifier = Notifier(settings)
    from .keys import Keyring

    platform.keyring = Keyring(sessions, vault, settings=settings)
    if isinstance(registry._adapters.get("ec"), ElasticComputeAdapter):
        from .strata.teradata import readiness_check

        # Strata: with a Teradata system attached, EC is ready only once it answers SELECT 1.
        platform.engine_checks["ec"] = readiness_check
    # ---- Strata Cache (strata/cache): the adapter reaches the cache through the platform, and the
    # service is ready only once the project's ACL user exists and signs in.
    from .strata.cache.adapter import CacheAdapter

    if isinstance(registry._adapters.get("cache"), CacheAdapter):
        from .strata.cache.service import provision_check as cache_provision_check

        registry._adapters["cache"].bind(platform)
        platform.engine_checks["cache"] = cache_provision_check
    # ---- end Strata Cache
    vault.keyring = platform.keyring  # tenant data at rest under the tenant's own key, if it has one
    if directory is not None and not settings.standby:
        from .offboarding import enforce_tombstones

        enforce_tombstones(platform)  # a restored store can't revive a deleted tenant
    controller = Controller(platform)
    controller.on_pass = lambda: _flush_sli(app, platform)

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
            if settings.express_interval_s > 0:
                def express_loop():  # wakes run here, never behind a pass (controller.EXPRESS)
                    while not stop.is_set():
                        try:
                            busy = controller.express_once()
                        except Exception:  # noqa: BLE001 - keep the lane alive
                            log.exception("express lane failed")
                            busy = 0
                        if not busy:
                            stop.wait(settings.express_interval_s)

                express = threading.Thread(target=express_loop, name="express", daemon=True)
                express.start()
        elif settings.flush_interval_s > 0:
            # An API-only process (the controller runs elsewhere) still records its SLI counters.
            def flush_loop():
                while not stop.wait(settings.flush_interval_s):
                    try:
                        _flush_sli(app, platform)
                    except Exception:  # noqa: BLE001
                        log.exception("SLI flush failed")

            thread = threading.Thread(target=flush_loop, name="sli-flush", daemon=True)
            thread.start()
        yield
        if thread is None or settings.controller_interval <= 0:
            try:
                _flush_sli(app, platform)  # the last counters before exit
            except Exception:  # noqa: BLE001
                log.exception("SLI flush failed")
        stop.set()
        if thread:
            thread.join(timeout=5)
        close()

    app = FastAPI(title="Regional Control Plane", version="1.0.0", lifespan=lifespan,
                  description="Multi-tenant control plane: tenants, workspaces, projects, services, operations, "
                              "metering and the adapter contract. See /v1/meta.")
    app.state.platform = platform
    app.state.controller = controller

    def close() -> None:
        """Release every connection pool this control plane opened."""
        engine.dispose()
        if replicator is not None:
            replicator.replica.dispose()
        if directory is not None:
            directory.engine.dispose()

    app.state.close = close
    # Limits and caches shared by the region's replicas (Valkey), or this process's own without
    # CP_VALKEY_URL (control_plane/shared.py).
    from . import shared

    shared.configure(settings)
    # LIM-01: buckets live in Valkey or the regional store, so every replica draws on the same ones.
    from .limits import SharedRateLimiter

    app.state.ratelimiter = SharedRateLimiter(settings, sessions)
    app.state.auth_cache = {}
    from .limits import ANONYMOUS_PATHS, AnonymousLimiter

    anon = AnonymousLimiter(settings.anon_burst, settings.anon_refill, name="anon")

    from .sli import SliRecorder

    sli = SliRecorder(settings.region)
    app.state.sli = sli

    from .versions import CURRENT as versions_current
    from .strata import obs as strata_obs

    app.state.strata_obs = strata_obs.Recorder()

    @app.middleware("http")
    async def request_context(request: Request, call_next):
        import time as _t

        started = _t.perf_counter()
        rid = request.headers.get("x-request-id") or __import__("uuid").uuid4().hex
        request.state.request_id = rid
        from .versions import network_of, resolve, shape

        from .clientip import address_key, client_ip

        request.state.client_ip = client_ip(request, settings.trusted_proxy_cidrs, settings.origin_secret)
        request.state.network = network_of(request.state.client_ip, settings.private_networks)
        try:
            version = resolve(request.headers.get("cp-api-version"))
        except errors.ControlPlaneError as exc:
            return JSONResponse(exc.body(rid), status_code=exc.status_code)
        if request.method == "POST" and request.url.path.startswith(ANONYMOUS_PATHS) \
                and not await anon.allow_async(address_key(request.state.client_ip)):
            err = errors.ControlPlaneError("too many requests from this address", retry_after=10,
                                           next_step="Retry later.")
            err.status_code, err.code = 429, "throttled"
            return JSONResponse(err.body(rid), status_code=429, headers={"Retry-After": "10"})
        if platform.standby and not request.url.path.startswith(STANDBY_PATHS):
            err = errors.ControlPlaneError(
                f"this is the standby control plane for {settings.region}; it serves nothing until promoted",
                next_step="Use the active control plane for this region (see the global directory).",
                retry_after=30)
            err.status_code, err.code = 503, "standby"
            return JSONResponse(err.body(rid), status_code=503, headers={"Retry-After": "30"})
        dp = strata_obs.match(request.url.path)
        if dp is None:
            response = await call_next(request)
        else:
            info = strata_obs.begin(dp[0])
            try:
                response = await call_next(request)
            except Exception:
                _observe_strata(app, dp, request.method, request.url.path, 500, (_t.perf_counter() - started) * 1000,
                                {**info, "error": "internal error"})
                raise
        if version != versions_current and response.headers.get("content-type", "").startswith("application/json"):
            # API-01: a client pinned to an earlier revision gets that revision's shape.
            raw = b"".join([chunk async for chunk in response.body_iterator])
            headers = {k: v for k, v in response.headers.items() if k.lower() != "content-length"}
            response = Response(shape(raw, version), status_code=response.status_code, headers=headers,
                                media_type="application/json")
        response.headers["CP-API-Version"] = version
        response.headers["X-Request-ID"] = rid
        # SR-41: browsers must not guess content types, leak URLs (verification tokens) in
        # Referer, or fall back to plain http once they've seen https.
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        if request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https" \
                or settings.public_url.startswith("https://"):
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
        elapsed_ms = (_t.perf_counter() - started) * 1000
        if not platform.standby:
            # A standby serves nothing until promoted: its probes aren't the region's availability,
            # and its store is the recovery copy the writer ships SLI counters into.
            sli.observe(request.url.path, request.method, response.status_code, elapsed_ms)
        if dp is not None:
            # Buffered, not written: the data plane's requests never wait for their own logs.
            info.setdefault("error", getattr(request.state, "error", None))
            if _observe_strata(app, dp, request.method, request.url.path, response.status_code, elapsed_ms, info):
                from starlette.background import BackgroundTask

                flush = BackgroundTask(_flush_strata, app, platform)
                if response.background is None:
                    response.background = flush
                else:
                    earlier_dp = response.background

                    async def both_dp():
                        await earlier_dp()
                        await flush()
                    response.background = BackgroundTask(both_dp)
        act = _activity_of(request, dp, info if dp is not None else None, response.status_code)
        if act is not None and not platform.standby:
            from .strata import inactivity

            if inactivity.tracker(platform).due(act[0]):
                from starlette.background import BackgroundTask

                _then(response, BackgroundTask(_record_activity, platform, act[0], act[1]))
        m = PROJECT_PATH.match(request.url.path)
        if m:
            # Written after the response is sent: the caller doesn't wait for its own request log.
            from starlette.background import BackgroundTask

            log_it = BackgroundTask(_log_request, platform, m.group(1), request.method, request.url.path,
                                    str(request.url.query), getattr(request.state, "error", None),
                                    response.status_code, rid, elapsed_ms)
            if response.background is None:
                response.background = log_it
            else:
                earlier = response.background

                async def both():
                    await earlier()
                    await log_it()
                response.background = BackgroundTask(both)
        return response

    @app.exception_handler(errors.ControlPlaneError)
    async def _cp_error(request: Request, exc: errors.ControlPlaneError):
        headers = {}
        if exc.status_code == 401:
            headers["WWW-Authenticate"] = "Bearer"
        if exc.retry_after is not None:
            headers["Retry-After"] = str(max(1, int(exc.retry_after + 0.999)))
        request.state.error = exc.message
        return JSONResponse(_error_body(request, exc), status_code=exc.status_code, headers=headers)

    def _error_body(request: Request, exc: errors.ControlPlaneError) -> dict:
        body = exc.body(getattr(request.state, "request_id", None))
        if request.url.path.startswith("/p/"):
            # A Strata project's API (strata/dataplane.py): supabase-js reads the error's fields at the
            # top level, as PostgREST, GoTrue and storage-api send them. "error" stays for our clients.
            detail = exc.details.get("detail")
            body = {"message": exc.message, "code": exc.details.get("pg_code") or exc.code,
                    "details": detail if isinstance(detail, str) else None, "hint": exc.next_step, **body}
        return body

    @app.exception_handler(RequestValidationError)
    async def _validation(request: Request, exc: RequestValidationError):
        err = errors.InvalidRequest("request validation failed", next_step="Correct the fields listed in details.",
                                    problems=[{"loc": list(e["loc"]), "msg": e["msg"]} for e in exc.errors()])
        request.state.error = err.message
        return JSONResponse(_error_body(request, err), status_code=422)

    from .rebuild import release_digest

    digest = release_digest()
    app.state.release_digest = digest

    @app.get("/console", include_in_schema=False)
    def console():
        """The web console (API-01): a static page that is just another client of /v1."""
        from pathlib import Path

        from fastapi.responses import HTMLResponse

        html = (Path(__file__).parent / "static" / "console.html").read_text()
        # Its script is a file (console.js): no inline script runs on the page, so an injected
        # one doesn't either. Inline styles stay allowed (style attributes, not code).
        return HTMLResponse(html, headers={"Content-Security-Policy": "default-src 'self'; script-src 'self'; "
                                                                       "style-src 'unsafe-inline' 'self'; "
                                                                       "frame-ancestors 'none'; base-uri 'none'",
                                           "X-Frame-Options": "DENY"})

    @app.get("/console.js", include_in_schema=False)
    def console_js():
        from pathlib import Path

        from fastapi.responses import Response

        return Response((Path(__file__).parent / "static" / "console.js").read_bytes(), media_type="text/javascript",
                        headers={"Cache-Control": "no-cache", "X-Content-Type-Options": "nosniff"})

    @app.get("/metrics", include_in_schema=False)
    def metrics(request: Request):
        """Operator metrics for Prometheus (deploy/monitoring). Its own token: the scraper can't act
        on the platform. Not found at all unless CP_METRICS_TOKEN is set."""
        from fastapi.responses import PlainTextResponse

        from .crypto import eq
        from .metrics import render

        token = settings.metrics_token
        if not token:
            return JSONResponse({"error": {"code": "not_found", "message": "not found"}}, status_code=404)
        given = request.headers.get("authorization", "")
        if not given.lower().startswith("bearer ") or not eq(given[7:].strip(), token):
            return JSONResponse({"error": {"code": "unauthorized", "message": "authentication failed"}},
                                status_code=401, headers={"WWW-Authenticate": "Bearer"})
        return PlainTextResponse(render(platform), media_type="text/plain; version=0.0.4")

    @app.get("/healthz", tags=["meta"])
    def healthz():
        role = "standby" if platform.standby else ("fenced" if replicator is not None and replicator.fenced else "writer")
        # shared_limits: "local", "valkey", or "fallback" (Valkey configured but not answering: this
        # pod uses its own limits; it stays ready).
        return {"status": "ok", "region": settings.region, "role": role, "release_digest": digest,
                "shared_limits": shared.status()["mode"]}

    from .api import freetier, ingest, keys, phase1, projects, signin, tenancy
    from .mcp import router as mcp_router

    app.include_router(tenancy.router)
    app.include_router(projects.router)
    app.include_router(phase1.router)
    app.include_router(freetier.router)
    app.include_router(signin.router)
    app.include_router(ingest.router)
    app.include_router(keys.router)
    app.include_router(mcp_router)
    from .strata import accounts as strata_accounts, agents as strata_agents, assistant as strata_assistant
    from .strata import dataplane as strata_dataplane, site as strata_site

    app.include_router(strata_accounts.router)
    from .strata import team as strata_team  # members, roles and invitations (the Team page)

    app.include_router(strata_team.router)
    app.include_router(strata_dataplane.manage)
    app.include_router(strata_agents.manage)
    app.include_router(strata_agents.mcp_router)
    app.include_router(strata_assistant.router)
    from .strata import analytics as strata_analytics

    app.include_router(strata_analytics.router)
    from .strata import dashboards as strata_dashboards

    app.include_router(strata_dashboards.router)
    from .strata import notebooks as strata_notebooks

    app.include_router(strata_notebooks.router)
    # Inactive Free projects are paused (also registers project.pause, project.restore and
    # project.drop_paused_data).
    from .strata import inactivity as strata_inactivity

    app.include_router(strata_inactivity.router)

    from .strata import datasets as strata_datasets

    app.include_router(strata_datasets.router)

    from .strata import ec as strata_ec

    app.include_router(strata_ec.router)
    from .strata import endusers as strata_endusers

    app.include_router(strata_endusers.manage)
    app.include_router(strata_endusers.router)
    # Passkeys, phone sign-in and SAML SSO (strata/passkeys.py, account_passkeys.py, phone.py, saml/)
    from .strata import account_passkeys, authmethods, passkeys as strata_passkeys, phone as strata_phone
    from .strata.saml import routes as strata_saml

    app.include_router(account_passkeys.router)
    app.include_router(authmethods.manage)
    app.include_router(strata_passkeys.router)
    app.include_router(strata_phone.router)
    app.include_router(strata_phone.manage)
    app.include_router(strata_saml.router)
    app.include_router(strata_saml.manage)

    from .strata.github import routes as strata_github  # also registers the strata.github.sync workflow

    app.include_router(strata_github.router)
    from .strata.dbt import routes as strata_dbt  # also registers the strata.dbt.run workflow

    app.include_router(strata_dbt.router)
    from .strata.aws import routes as strata_aws
    from .strata.terminal import routes as strata_terminal

    app.include_router(strata_aws.router)
    app.include_router(strata_terminal.router)
    from .strata.vercel import routes as strata_vercel  # also registers the strata.vercel.* workflows

    app.include_router(strata_vercel.router)
    from .strata.functions import routes as strata_functions  # also registers the strata.function.* workflows

    app.include_router(strata_functions.router)
    # The Postgres endpoint, pipelines (registers strata.pipeline.run) and Fivetran
    from .strata.fivetran import routes as strata_fivetran
    from .strata.pipelines import routes as strata_pipelines

    app.include_router(strata_pipelines.router)
    app.include_router(strata_fivetran.router)
    from .strata.oauth import config as strata_oauth_config, console as strata_oauth_console
    from .strata.oauth import flow as strata_oauth_flow, otp as strata_oauth_otp

    app.include_router(strata_oauth_config.router)
    app.include_router(strata_oauth_console.router)
    app.include_router(strata_oauth_flow.router)
    app.include_router(strata_oauth_otp.router)
    from .strata.oauth_server import authorize as oauth_server_authorize, console as oauth_server_console
    from .strata.oauth_server import endpoints as oauth_server_endpoints, metadata as oauth_server_metadata
    from .strata.oauth_server.cors import CORSMiddleware as StrataCORS

    app.include_router(oauth_server_console.router)
    app.include_router(oauth_server_authorize.router)
    app.include_router(oauth_server_endpoints.router)
    app.include_router(oauth_server_metadata.router)
    app.add_middleware(StrataCORS)  # CORS for /p/<project>/... (not /pg): strata/oauth_server/cors.py
    from .strata.dbadmin import router as strata_dbadmin  # the Database pages (strata/dbadmin)

    app.include_router(strata_dbadmin)
    # AWS IAM: policies on Strata, signing in with AWS IAM identities (iam/, strata/iam/)
    from .iam import routes as iam_routes
    from .strata.iam import aws as strata_iam_aws, routes as strata_iam

    app.include_router(iam_routes.router)
    app.include_router(strata_iam.router)
    app.include_router(strata_iam_aws.router)
    # Strata Cache (strata/cache): management under /strata/v1, the HTTP API under /p/{ref}/cache/v1
    from .strata.cache import routes as strata_cache

    app.include_router(strata_cache.manage)
    app.include_router(strata_cache.router)
    app.include_router(strata_dataplane.router)
    app.include_router(strata_site.router)
    # Outermost of the app's own middleware: no body past CP_MAX_BODY_BYTES reaches any route.
    from .bodylimit import BodyLimit

    app.add_middleware(BodyLimit, default=settings.max_body_bytes)
    return app


def _then(response, task) -> None:
    """Run `task` after the response is sent, after whatever already runs then."""
    from starlette.background import BackgroundTask

    if response.background is None:
        response.background = task
        return
    earlier = response.background

    async def both():
        await earlier()
        await task()
    response.background = BackgroundTask(both)


# Who counts as a person or their app on a management call: not the platform's own identities.
_ACTIVE_KINDS = ("user", "service", "agent")


def _activity_of(request: Request, dp, info: dict | None, status: int) -> tuple[str, str] | None:
    """(project, source) when this request is activity on a Strata project (strata/inactivity.py):
    a data-plane request whose key or token was accepted, or a management call that changed or ran
    something, made by a person, a service identity or an agent, and succeeded. Looking (GET) isn't."""
    from .strata import obs as strata_obs

    if dp is not None:
        role = (info or {}).get("role")
        if dp[1] in strata_obs.DASHBOARD and request.method in ("GET", "HEAD", "OPTIONS"):
            return None  # the console's assistant and analytics pages: reading them is looking
        if role and role != strata_obs.UNAUTHENTICATED:
            return dp[0], dp[1]
        return None
    if request.method in ("GET", "HEAD", "OPTIONS") or status >= 400:
        return None
    m = MANAGED_PROJECT_PATH.match(request.url.path)
    if m is None or getattr(request.state, "actor_kind", None) not in _ACTIVE_KINDS:
        return None
    if request.url.path.endswith(":restore"):
        return None  # a restore resets the clock itself, when it has finished
    return m.group(1), "console" if request.url.path.startswith("/strata/") else "management"


def _record_activity(platform: Platform, project_id: str, source: str) -> None:
    """After the response: move the project's activity clock (throttled already). Never raises."""
    try:
        from .strata import inactivity

        with platform.sessions() as db:
            inactivity.record(db, project_id, source)
            db.commit()
    except Exception:  # noqa: BLE001 - bookkeeping must never break a request
        log.warning("recording activity failed", exc_info=True)


def _flush_sli(app, platform: Platform) -> None:
    with platform.sessions() as db:
        app.state.sli.flush(db)
        db.commit()
    _flush_strata(app, platform)


def _observe_strata(app, dp: tuple[str, str], method: str, path: str, status: int, elapsed_ms: float,
                    info: dict) -> bool:
    """Buffer one data-plane request (strata/obs.py); True when a flush is due. Never raises."""
    try:
        return app.state.strata_obs.observe(dp[0], dp[1], method, path, status, elapsed_ms, info)
    except Exception:  # noqa: BLE001 - logging must never break a request
        log.exception("recording a data-plane request failed")
        return False


def _flush_strata(app, platform: Platform) -> None:
    """Strata's buffered data-plane request logs and series (strata/obs.py). Never raises."""
    if not platform.standby:
        app.state.strata_obs.flush(platform)


def _log_request(platform: Platform, project_id: str, method: str, path: str, query: str, err: str | None,
                 status: int, rid: str, elapsed_ms: float = 0.0) -> None:
    """Every management request against a project lands in that project's logs (OBS-02) and in its
    request rate and latency series (OBS-03)."""
    try:
        with platform.sessions() as db:
            proj = db.get(Project, project_id)
            if proj is None:
                return
            write_log(db, tenant_id=proj.tenant_id, project_id=proj.id, region=proj.region, service="management-api",
                      request_id=rid, level="error" if status >= 500 else ("warn" if status >= 400 else "info"),
                      message=f"{method} {path} -> {status}" + (f": {err}" if err else ""),
                      method=method, status=status, query=query,
                      latency_ms=round(elapsed_ms, 3))
            from .series import record

            record(db, tenant_id=proj.tenant_id, project_id=proj.id, metric="management.requests",
                   latencies_ms=[elapsed_ms], errors=1 if status >= 500 else 0)
            db.commit()
    except Exception:  # noqa: BLE001 - logging must never break a request
        log.exception("request log failed")
