import logging
import threading
from contextlib import asynccontextmanager
from datetime import timedelta
from typing import Annotated, Iterator

from fastapi import APIRouter, Depends, FastAPI, Header, Query, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import or_, select, update
from sqlalchemy.orm import Session

from . import errors, migrate, services
from .config import Settings
from .db import make_engine, make_sessionmaker
from .models import ApiKey, Tenant, TenantStatus, utcnow
from .duckdb_provisioner import DuckDBProvisioner
from .provisioner import InMemoryProvisioner, KindRouter, Provisioner
from .reconciler import Reconciler
from .schemas import (
    ApiKeyCreate, ApiKeyCreated, ApiKeyOut, AuditEventOut, Page, ResourceCreate, ResourceOut,
    ResourceUpdate, TenantCreate, TenantCreated, TenantOut, TenantUpdate, UsageOut,
)
from .security import Principal, constant_time_eq, hash_secret, parse_api_key

log = logging.getLogger(__name__)


def create_app(settings: Settings | None = None, provisioner: Provisioner | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    engine = make_engine(settings.database_url)
    if settings.auto_migrate:
        migrate.upgrade(engine)
    sessions = make_sessionmaker(engine)
    if provisioner is None:
        # `duckdb` resources are real files; other kinds are simulated until a real
        # data plane is plugged in.
        provisioner = KindRouter({"duckdb": DuckDBProvisioner(settings.duckdb_dir)},
                                 default=InMemoryProvisioner())
    reconciler = Reconciler(sessions, provisioner, settings)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        stop = threading.Event()
        thread = None
        if settings.reconcile_interval > 0:
            def loop() -> None:
                while not stop.is_set():
                    try:
                        reconciler.run_once()
                    except Exception:  # keep the loop alive
                        log.exception("reconcile pass failed")
                    stop.wait(settings.reconcile_interval)

            thread = threading.Thread(target=loop, name="reconciler", daemon=True)
            thread.start()
        yield
        stop.set()
        if thread:
            thread.join(timeout=5)

    app = FastAPI(title="Multi-tenant Control Plane", version="0.1.0", lifespan=lifespan)
    app.state.settings = settings
    app.state.sessions = sessions
    app.state.reconciler = reconciler

    @app.exception_handler(errors.ControlPlaneError)
    async def _handle(_: Request, exc: errors.ControlPlaneError):
        headers = {"WWW-Authenticate": "Bearer"} if exc.status_code == 401 else None
        return JSONResponse(status_code=exc.status_code, headers=headers,
                            content={"error": {"code": exc.code, "message": exc.message,
                                               "details": exc.details}})

    # ---- dependencies ----------------------------------------------------------

    def get_db() -> Iterator[Session]:
        with sessions() as db:
            yield db

    def get_principal(db: Annotated[Session, Depends(get_db)],
                      authorization: Annotated[str | None, Header()] = None) -> Principal:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise errors.Unauthorized("missing bearer token")
        token = authorization[7:].strip()
        if settings.admin_token and constant_time_eq(token, settings.admin_token):
            return Principal(actor="platform:admin", tenant_id=None, role=None,
                             is_platform_admin=True)
        prefix = parse_api_key(token)
        if prefix is None:
            raise errors.Unauthorized("invalid credentials")
        row = db.execute(
            select(ApiKey, Tenant.status).join(Tenant).where(ApiKey.prefix == prefix)
        ).first()
        if row is None:
            raise errors.Unauthorized("invalid credentials")
        key, tenant_status = row
        if not constant_time_eq(key.secret_hash, hash_secret(token)) or key.revoked_at is not None \
                or tenant_status in (TenantStatus.deleting, TenantStatus.deleted):
            raise errors.Unauthorized("invalid credentials")
        now = utcnow()
        db.execute(update(ApiKey).where(
            ApiKey.id == key.id,
            or_(ApiKey.last_used_at.is_(None), ApiKey.last_used_at < now - timedelta(seconds=60)),
        ).values(last_used_at=now).execution_options(synchronize_session=False))
        db.commit()
        return Principal(actor=f"key:{key.id}", tenant_id=key.tenant_id, role=key.role)

    DB = Annotated[Session, Depends(get_db)]
    P = Annotated[Principal, Depends(get_principal)]
    Limit = Annotated[int, Query(ge=1, le=200)]

    def page(rows, nxt, schema) -> Page:
        return Page(items=[schema.model_validate(r) for r in rows], next_cursor=nxt)

    # ---- routes --------------------------------------------------------------

    @app.get("/healthz", tags=["ops"])
    def healthz():
        return {"status": "ok"}

    @app.get("/v1/whoami", tags=["auth"])
    def whoami(p: P):
        return {"actor": p.actor, "tenant_id": p.tenant_id,
                "role": p.role.value if p.role else None, "platform_admin": p.is_platform_admin}

    r = APIRouter(prefix="/v1/tenants")

    @r.post("", status_code=201, response_model=TenantCreated, tags=["tenants"])
    def create_tenant(body: TenantCreate, db: DB, p: P):
        t, key = services.create_tenant(db, p, body.slug, body.display_name, body.plan,
                                        body.owner_key_name)
        return TenantCreated(tenant=TenantOut.model_validate(t), owner_api_key=key)

    @r.get("", response_model=Page, tags=["tenants"])
    def list_tenants(db: DB, p: P, limit: Limit = 50, cursor: str | None = None,
                     include_deleted: bool = False):
        return page(*services.list_tenants(db, p, limit, cursor, include_deleted), TenantOut)

    @r.get("/{tenant_id}", response_model=TenantOut, tags=["tenants"])
    def get_tenant(tenant_id: str, db: DB, p: P):
        return services.get_tenant(db, p, tenant_id)

    @r.patch("/{tenant_id}", response_model=TenantOut, tags=["tenants"])
    def update_tenant(tenant_id: str, body: TenantUpdate, db: DB, p: P):
        return services.update_tenant(db, p, tenant_id, display_name=body.display_name,
                                      plan=body.plan, status=body.status)

    @r.delete("/{tenant_id}", status_code=202, response_model=TenantOut, tags=["tenants"])
    def delete_tenant(tenant_id: str, db: DB, p: P):
        return services.delete_tenant(db, p, tenant_id)

    @r.get("/{tenant_id}/usage", response_model=UsageOut, tags=["tenants"])
    def usage(tenant_id: str, db: DB, p: P):
        return services.usage(db, p, tenant_id)

    @r.post("/{tenant_id}/api-keys", status_code=201, response_model=ApiKeyCreated, tags=["api-keys"])
    def create_key(tenant_id: str, body: ApiKeyCreate, db: DB, p: P):
        key, secret = services.create_api_key(db, p, tenant_id, body.name, body.role)
        return ApiKeyCreated(api_key=ApiKeyOut.model_validate(key), secret=secret)

    @r.get("/{tenant_id}/api-keys", response_model=Page, tags=["api-keys"])
    def list_keys(tenant_id: str, db: DB, p: P, limit: Limit = 50, cursor: str | None = None,
                  include_revoked: bool = False):
        return page(*services.list_api_keys(db, p, tenant_id, limit, cursor, include_revoked),
                    ApiKeyOut)

    @r.delete("/{tenant_id}/api-keys/{key_id}", response_model=ApiKeyOut, tags=["api-keys"])
    def revoke_key(tenant_id: str, key_id: str, db: DB, p: P):
        return services.revoke_api_key(db, p, tenant_id, key_id)

    @r.post("/{tenant_id}/resources", status_code=202, response_model=ResourceOut, tags=["resources"])
    def create_resource(tenant_id: str, body: ResourceCreate, db: DB, p: P, response: Response):
        res = services.create_resource(db, p, tenant_id, name=body.name, kind=body.kind,
                                       size=body.size, spec=body.spec)
        response.headers["ETag"] = str(res.generation)
        response.headers["Location"] = f"/v1/tenants/{tenant_id}/resources/{res.id}"
        return res

    @r.get("/{tenant_id}/resources", response_model=Page, tags=["resources"])
    def list_resources(tenant_id: str, db: DB, p: P, limit: Limit = 50,
                       cursor: str | None = None, kind: str | None = None):
        return page(*services.list_resources(db, p, tenant_id, limit, cursor, kind), ResourceOut)

    @r.get("/{tenant_id}/resources/{resource_id}", response_model=ResourceOut, tags=["resources"])
    def get_resource(tenant_id: str, resource_id: str, db: DB, p: P, response: Response):
        res = services.get_resource(db, p, tenant_id, resource_id)
        response.headers["ETag"] = str(res.generation)
        return res

    @r.patch("/{tenant_id}/resources/{resource_id}", status_code=202, response_model=ResourceOut,
             tags=["resources"])
    def update_resource(tenant_id: str, resource_id: str, body: ResourceUpdate, db: DB, p: P,
                        response: Response,
                        if_match: Annotated[str | None, Header()] = None):
        expected = None
        if if_match is not None:
            try:
                expected = int(if_match.strip('"W/ '))
            except ValueError:
                raise errors.InvalidRequest("If-Match must be a resource generation")
        res = services.update_resource(db, p, tenant_id, resource_id, size=body.size,
                                       spec=body.spec, if_match=expected)
        response.headers["ETag"] = str(res.generation)
        return res

    @r.post("/{tenant_id}/resources/{resource_id}/retry", status_code=202,
            response_model=ResourceOut, tags=["resources"])
    def retry_resource(tenant_id: str, resource_id: str, db: DB, p: P):
        return services.retry_resource(db, p, tenant_id, resource_id)

    @r.delete("/{tenant_id}/resources/{resource_id}", status_code=202, response_model=ResourceOut,
              tags=["resources"])
    def delete_resource(tenant_id: str, resource_id: str, db: DB, p: P):
        return services.delete_resource(db, p, tenant_id, resource_id)

    @r.get("/{tenant_id}/audit", response_model=Page, tags=["audit"])
    def audit_log(tenant_id: str, db: DB, p: P, limit: Limit = 50, cursor: str | None = None,
                  action: str | None = None):
        return page(*services.list_audit(db, p, tenant_id, limit, cursor, action), AuditEventOut)

    app.include_router(r)
    return app
