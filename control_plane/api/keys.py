"""Customer-managed keys (CMP-02): connect a tenant's key, see its state."""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

from .. import clock, errors
from ..authz import audit, require_tenant_admin
from ..models import TenantKey
from .common import accept, get_tenant
from .deps import CTX, DB, IdemKey

router = APIRouter(prefix="/v1")


class KeyIn(BaseModel):
    provider: Literal["vault-transit"] = "vault-transit"
    address: str  # the key service, e.g. https://vault.example.com:8200
    key_name: str = Field(min_length=1, max_length=200)
    token: str = Field(min_length=1)  # a credential allowed to encrypt and decrypt with that key only
    mount: str = "transit"
    namespace: str | None = None


@router.put("/tenants/{tenant_id}/keys", status_code=202, tags=["security"])
def connect_key(tenant_id: str, body: KeyIn, request: Request, db: DB, ctx: CTX, key: IdemKey = None):
    """Use the tenant's own key for its data at rest. The key never leaves the key service: a data
    key is wrapped by it, unwrapped again to prove the round trip, and only the wrapped form is
    stored. Existing backups are then re-encrypted under it."""
    from cryptography.fernet import Fernet

    from ..crypto import put_secret, secret_ref
    from ..keys import ELIGIBLE_PLANS, SERVICES, KeyRefused, KeyUnreachable, key_view
    from ..metering import tenant_plan
    from ..notify import validate_target

    p = request.app.state.platform
    t = get_tenant(db, tenant_id)
    require_tenant_admin(db, ctx, tenant_id, "key.connect")
    from ..authz import refuse_operator_lasting

    # The tenant's data at rest would be wrapped by a key of the operator's choosing (and its token
    # kept in the vault): that outlives the grant (TM-ACCESS-3).
    refuse_operator_lasting(db, ctx, tenant_id, "key.connect",
                            "it changes the key the tenant's data at rest is encrypted with")
    plan = tenant_plan(t)
    if not plan.customer_managed_keys:
        raise errors.Forbidden(f"customer-managed keys are not part of the {plan.name} plan", scope=t.id,
                               next_step=f"Available on {', '.join(ELIGIBLE_PLANS)} plans.")
    validate_target("webhook", body.address, p.settings)
    existing = db.get(TenantKey, t.id)
    if existing is not None and existing.state not in ("active",):
        raise errors.Conflict(f"the current key is {existing.state}", scope=t.id,
                              next_step="Restore access to the current key first.")
    svc = SERVICES[body.provider]
    cfg = {"address": body.address, "key_name": body.key_name, "namespace": body.namespace, "mount": body.mount,
           "allow_private": p.settings.allow_private_webhooks}
    # Changing keys keeps the same data key, rewrapped by the new one, so nothing is re-encrypted.
    dek = p.keyring.data_key(t.id) if existing is not None else Fernet.generate_key()
    try:
        wrapped = svc.wrap(cfg, body.token, dek)
        if svc.unwrap(cfg, body.token, wrapped) != dek:
            raise KeyRefused("the key service did not return the data key it wrapped")
    except (KeyRefused, KeyUnreachable) as exc:
        raise errors.InvalidRequest(f"the key could not be used: {exc}",
                                    next_step="Check the address, key name and that the token may encrypt "
                                              "and decrypt with this key.") from None
    sec = put_secret(db, p.vault, tenant_id=t.id, project_id=None, region=t.home_region, name="cmk-token",
                     value=body.token)
    k = existing or TenantKey(tenant_id=t.id, history=[])
    k.provider, k.address, k.key_name, k.mount, k.namespace = (body.provider, body.address, body.key_name,
                                                               body.mount, body.namespace)
    k.token_ref, k.wrapped_dek, k.state, k.state_reason = secret_ref(sec), wrapped, "active", None
    k.last_ok_at = k.last_check_at = clock.now()
    k.history = [*(k.history or []), {"at": clock.now().isoformat(), "event": "connected" if existing is None
                                      else "key changed", "key_name": body.key_name, "address": body.address}]
    if existing is None:
        db.add(k)
    db.flush()
    p.keyring.remember(t.id, dek)
    audit(db, ctx, "key.connect", tenant_id=t.id, result="ok", provider=body.provider, key_name=body.key_name)
    return accept(db, ctx, p, type="tenant.key_enable", tenant_id=t.id, scope_id=t.id,
                  request={"address": body.address, "key_name": body.key_name}, key=key,
                  extra=lambda op: {"key": key_view(k, p.settings.key_check_interval_s)})


@router.get("/tenants/{tenant_id}/keys", tags=["security"])
def key_status(tenant_id: str, request: Request, db: DB, ctx: CTX):
    from ..keys import key_view

    get_tenant(db, tenant_id)
    require_tenant_admin(db, ctx, tenant_id, "key.read")
    k = db.get(TenantKey, tenant_id)
    if k is None:
        raise errors.NotFound("this tenant uses platform-managed keys")
    return key_view(k, request.app.state.platform.settings.key_check_interval_s)
