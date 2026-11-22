from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_serializer

from .models import ResourceStatus, Role, TenantStatus

SLUG = r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$"


class _Out(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    @field_serializer("*", when_used="json", check_fields=False)
    def _utc(self, v: Any) -> Any:
        # SQLite drops tzinfo; everything we store is UTC.
        if isinstance(v, datetime) and v.tzinfo is None:
            return v.replace(tzinfo=timezone.utc)
        return v


# ---- tenants -----------------------------------------------------------------

class TenantCreate(BaseModel):
    slug: str = Field(pattern=SLUG)
    display_name: str = Field(min_length=1, max_length=200)
    plan: str = "free"
    owner_key_name: str = Field(default="owner", min_length=1, max_length=100)


class TenantUpdate(BaseModel):
    display_name: str | None = Field(default=None, min_length=1, max_length=200)
    plan: str | None = None
    status: TenantStatus | None = None  # only active <-> suspended via this route


class TenantOut(_Out):
    id: str
    slug: str
    display_name: str
    plan: str
    status: TenantStatus
    created_at: datetime
    updated_at: datetime


class TenantCreated(BaseModel):
    tenant: TenantOut
    owner_api_key: str = Field(description="Shown once. Store it securely.")


# ---- api keys ----------------------------------------------------------------

class ApiKeyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    role: Role = Role.member


class ApiKeyOut(_Out):
    id: str
    tenant_id: str
    name: str
    role: Role
    prefix: str
    created_at: datetime
    last_used_at: datetime | None
    revoked_at: datetime | None


class ApiKeyCreated(BaseModel):
    api_key: ApiKeyOut
    secret: str = Field(description="Shown once. Store it securely.")


# ---- resources ---------------------------------------------------------------

class ResourceCreate(BaseModel):
    name: str = Field(pattern=SLUG)
    kind: str
    size: int = Field(default=1, ge=1, le=1000)
    spec: dict[str, Any] = Field(default_factory=dict)


class ResourceUpdate(BaseModel):
    size: int | None = Field(default=None, ge=1, le=1000)
    spec: dict[str, Any] | None = None


class ResourceOut(_Out):
    id: str
    tenant_id: str
    name: str
    kind: str
    size: int
    spec: dict[str, Any]
    status: ResourceStatus
    status_message: str | None
    outputs: dict[str, Any]
    generation: int
    observed_generation: int
    created_at: datetime
    updated_at: datetime


# ---- misc --------------------------------------------------------------------

class QuotaLine(BaseModel):
    used: int
    limit: int


class UsageOut(BaseModel):
    tenant_id: str
    plan: str
    resources: QuotaLine
    units: QuotaLine
    api_keys: QuotaLine
    allowed_kinds: list[str]


class AuditEventOut(_Out):
    id: int
    tenant_id: str | None
    actor: str
    action: str
    target: str | None
    details: dict[str, Any]
    created_at: datetime


class Page(BaseModel):
    items: list[Any]
    next_cursor: str | None = None
