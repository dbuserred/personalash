"""Customer-managed keys (CMP-02).

A tenant on an eligible plan keeps a key in its own key service. The control plane never holds
that key. It generates a data key per tenant, has the customer's key service wrap it, and stores
only the wrapped form. Data written for that tenant is encrypted with the data key: backups and
parked analytics sessions while the key works; and, once the key is refused, the live databases
themselves.

The key service is checked every `check_interval_s`. When it refuses the key, cutoff begins:
  1. every data path for the tenant returns `customer_key_unavailable` (management API, data-plane
     connect, credential reveal, backup download and restore, the gateway);
  2. running compute is suspended and open sessions are cut;
  3. live data is sealed: each Postgres branch is dumped, encrypted with the data key still
     held in memory, verified, then dropped, and analytics session files are encrypted and their
     plaintext removed;
  4. the data key is purged from memory.
The published bound (`CUTOFF_BOUND_S`, 10 minutes from the moment the key service refuses the
key) covers detection, cutting access and sealing. When the key works again, the data key is
unwrapped once more and sealed data is restored; compute resumes on the next connection.

The key service protocol is HashiCorp Vault's Transit engine (`/v1/transit/encrypt|decrypt/<key>`),
behind the `KeyService` interface so other services can be added.
"""
from __future__ import annotations

import base64
import threading
from typing import Protocol

from cryptography.fernet import Fernet
from sqlalchemy import select

from . import clock, errors

CHECK_INTERVAL_S = 60
CACHE_TTL_S = 300  # longer than the check interval, so cutoff can still seal what it must
UNREACHABLE_GRACE_S = 600  # a key service that can't be reached is treated as refusing after this
CUTOFF_BOUND_S = 600
ELIGIBLE_PLANS = ("committed",)
HEADER = b"CMK1:"


class KeyRefused(Exception):
    """The key service answered and refused (revoked, disabled, deleted, permission removed)."""


class KeyUnreachable(Exception):
    """The key service could not be asked."""


class KeyService(Protocol):
    name: str

    def wrap(self, cfg: dict, token: str, plaintext: bytes) -> str: ...

    def unwrap(self, cfg: dict, token: str, wrapped: str) -> bytes: ...


class VaultTransit:
    name = "vault-transit"

    def _call(self, cfg: dict, token: str, op: str, body: dict) -> dict:
        import json

        from .outbound import OutboundFailed, OutboundRefused, request

        headers = {"X-Vault-Token": token, "Content-Type": "application/json"}
        if cfg.get("namespace"):
            headers["X-Vault-Namespace"] = cfg["namespace"]
        url = f"{cfg['address'].rstrip('/')}/v1/{cfg.get('mount', 'transit')}/{op}/{cfg['key_name']}"
        try:
            r = request("POST", url, content=json.dumps(body).encode(), headers=headers, timeout=5.0,
                        allow_private=cfg.get("allow_private", False), max_bytes=64_000)
        except OutboundRefused as exc:
            raise KeyRefused(f"the key service address is not allowed: {exc}") from None
        except OutboundFailed as exc:
            raise KeyUnreachable(str(exc)) from None
        if r.status_code >= 500:
            raise KeyUnreachable(f"key service answered {r.status_code}")
        if r.status_code >= 400:
            # The status only: the body is the key service's, not ours to relay.
            raise KeyRefused(f"key service refused the key ({r.status_code})")
        try:
            return r.json()["data"]
        except (ValueError, KeyError, TypeError):
            raise KeyUnreachable("the key service's answer was not understood") from None

    def wrap(self, cfg: dict, token: str, plaintext: bytes) -> str:
        return self._call(cfg, token, "encrypt", {"plaintext": base64.b64encode(plaintext).decode()})["ciphertext"]

    def unwrap(self, cfg: dict, token: str, wrapped: str) -> bytes:
        return base64.b64decode(self._call(cfg, token, "decrypt", {"ciphertext": wrapped})["plaintext"])


SERVICES: dict[str, KeyService] = {"vault-transit": VaultTransit()}


def unavailable(tenant_id: str, reason: str | None = None) -> errors.ControlPlaneError:
    return errors.KeyUnavailable(
        "the tenant's customer-managed key is unavailable, so its data can't be read"
        + (f" ({reason})" if reason else ""), scope=f"tenant:{tenant_id}/key",
        next_step="Restore the control plane's access to the key in your key service; data becomes "
                  "available again within one check interval.")


class Keyring:
    """Per-tenant data keys, unwrapped by the customer's key service and held in memory for at most
    CACHE_TTL_S."""

    def __init__(self, sessions, vault, services: dict[str, KeyService] | None = None, settings=None):
        self.sessions, self.vault, self.settings = sessions, vault, settings
        self.services = services or SERVICES
        self._cache: dict[str, tuple[bytes, float]] = {}
        self._lock = threading.Lock()

    # -- configuration
    def _row(self, db, tenant_id: str):
        from .models import TenantKey

        return db.get(TenantKey, tenant_id)

    def config(self, k) -> tuple[KeyService, dict, str]:
        from .crypto import read_secret

        with self.sessions() as db:
            token = read_secret(db, self.vault, k.token_ref, tenant_id=k.tenant_id)
        cfg = {"address": k.address, "key_name": k.key_name, "namespace": k.namespace, "mount": k.mount,
               "allow_private": bool(self.settings and self.settings.allow_private_webhooks)}
        return self.services[k.provider], cfg, token

    def uses_cmk(self, tenant_id: str | None) -> bool:
        if not tenant_id:
            return False
        with self.sessions() as db:
            k = self._row(db, tenant_id)
            return k is not None and k.state != "disabled"

    # -- data keys
    def data_key(self, tenant_id: str) -> bytes:
        with self.sessions() as db:
            k = self._row(db, tenant_id)
            if k is None:
                raise errors.NotFound("no customer-managed key")
            if k.state in ("revoked", "sealing", "sealed", "restoring"):
                raise unavailable(tenant_id, k.state_reason)
        with self._lock:
            hit = self._cache.get(tenant_id)
            if hit and clock.now().timestamp() - hit[1] < CACHE_TTL_S:
                return hit[0]
        svc, cfg, token = self.config(k)
        try:
            dek = svc.unwrap(cfg, token, k.wrapped_dek)
        except (KeyRefused, KeyUnreachable) as exc:
            raise unavailable(tenant_id, str(exc)) from None
        with self._lock:
            self._cache[tenant_id] = (dek, clock.now().timestamp())
        return dek

    def cached(self, tenant_id: str) -> bytes | None:
        """The data key if still in memory, whatever the key service says now (cutoff uses it to seal)."""
        with self._lock:
            hit = self._cache.get(tenant_id)
            return hit[0] if hit and clock.now().timestamp() - hit[1] < CACHE_TTL_S else None

    def remember(self, tenant_id: str, dek: bytes) -> None:
        with self._lock:
            self._cache[tenant_id] = (dek, clock.now().timestamp())

    def purge(self, tenant_id: str) -> None:
        with self._lock:
            self._cache.pop(tenant_id, None)

    # -- envelope encryption
    def encrypt(self, tenant_id: str, data: bytes, dek: bytes | None = None) -> bytes:
        dek = dek or self.data_key(tenant_id)
        return HEADER + tenant_id.encode() + b":" + Fernet(dek).encrypt(data)

    def decrypt(self, blob: bytes, dek: bytes | None = None) -> bytes:
        tenant_id, _, body = blob[len(HEADER):].partition(b":")
        return Fernet(dek or self.data_key(tenant_id.decode())).decrypt(body)


def require_key(db, tenant_id: str | None) -> None:
    """Refuse access to a tenant's data while its key is unavailable."""
    if not tenant_id:
        return
    from .models import TenantKey

    k = db.get(TenantKey, tenant_id)
    if k is not None and k.state in ("revoked", "sealing", "sealed", "restoring"):
        raise unavailable(tenant_id, k.state_reason)


def key_view(k, check_interval_s: float = CHECK_INTERVAL_S) -> dict:
    ts = lambda d: d.isoformat() if d else None  # noqa: E731
    return {"tenant_id": k.tenant_id, "provider": k.provider, "address": k.address, "key_name": k.key_name,
            "state": k.state, "state_reason": k.state_reason, "last_ok_at": ts(k.last_ok_at),
            "last_check_at": ts(k.last_check_at), "refused_at": ts(k.refused_at), "sealed_at": ts(k.sealed_at),
            "restored_at": ts(k.restored_at), "history": k.history,
            "published": {"cutoff_bound_s": CUTOFF_BOUND_S, "check_interval_s": check_interval_s,
                          "data_key_cache_s": CACHE_TTL_S, "unreachable_grace_s": UNREACHABLE_GRACE_S}}


def _note(k, event: str, **kw) -> None:
    k.history = [*(k.history or []), {"at": clock.now().isoformat(), "event": event, **kw}][-50:]


def check(db, platform, k) -> str | None:
    """Ask the key service. Returns the workflow to start, if any."""
    kr = platform.keyring
    now = clock.now()
    interval = getattr(platform.settings, "key_check_interval_s", CHECK_INTERVAL_S)
    if k.last_check_at and (now - k.last_check_at).total_seconds() < interval:
        return None
    k.last_check_at = now
    svc, cfg, token = kr.config(k)
    try:
        dek = svc.unwrap(cfg, token, k.wrapped_dek)
    except KeyRefused as exc:
        if k.state == "active":
            k.state, k.state_reason, k.refused_at = "revoked", str(exc)[:300], now
            _note(k, "refused", reason=str(exc)[:300])
            return "tenant.key_cutoff"
        return None
    except KeyUnreachable as exc:
        if k.state == "active" and k.last_ok_at and (now - k.last_ok_at).total_seconds() > UNREACHABLE_GRACE_S:
            k.state, k.state_reason, k.refused_at = "revoked", f"unreachable for {UNREACHABLE_GRACE_S}s: {exc}"[:300], now
            _note(k, "unreachable", reason=str(exc)[:300])
            return "tenant.key_cutoff"
        return None
    k.last_ok_at = now
    if k.state == "active":
        kr.remember(k.tenant_id, dek)
        return None
    if k.state in ("revoked", "sealed"):
        k.state, k.state_reason = "restoring", "the key service accepts the key again"
        kr.remember(k.tenant_id, dek)
        _note(k, "accepted again")
        return "tenant.key_restore"
    return None


# ---- workflows -------------------------------------------------------------------------------------------

def _tenant_resources(w, kinds: tuple[str, ...]):
    from .models import Resource

    return list(w.db.scalars(select(Resource).where(Resource.tenant_id == w.op.tenant_id,
                                                    Resource.deleted_at.is_(None), Resource.kind.in_(kinds))))


def _cut(w):
    """Stop serving: the gateway drops the tenant at once, then compute is suspended."""
    from .models import TenantKey
    from .workflows import suspend_one, sync_project_state

    k = w.db.get(TenantKey, w.op.tenant_id)
    if w.p.gateway is not None:
        w.p.gateway.cut_tenant(k.tenant_id)  # raises if unreachable: the step retries
    for r in _tenant_resources(w, ("endpoint", "session")):
        if r.state in ("ready", "degraded", "suspending"):
            suspend_one(w, r, "customer-managed key unavailable: data access stopped")
        elif r.state in ("resuming", "scaling", "creating", "updating"):
            raise errors.StepError(f"{r.kind} {r.name} is {r.state}; cutting it once that settles", "conflict")
    from .models import Project

    for pid in {r.project_id for r in _tenant_resources(w, ("endpoint", "session"))}:
        sync_project_state(w, w.db.get(Project, pid))
    k.state = "sealing"
    _note(k, "access cut", after_s=round((clock.now() - k.refused_at).total_seconds(), 3))
    return None


def _seal(w):
    from .models import TenantKey

    k = w.db.get(TenantKey, w.op.tenant_id)
    dek = w.p.keyring.cached(k.tenant_id)
    sealed, blocked = [], []
    for r in _tenant_resources(w, ("branch", "session")):
        adapter = w.adapter(r)
        if r.observed.get("sealed") or not hasattr(adapter, "seal"):
            continue
        if dek is None:
            blocked.append(r.id)
            continue
        art = adapter.seal(w.snapshot(r), lambda data: w.p.keyring.encrypt(k.tenant_id, data, dek=dek))
        r.observed = {**r.observed, "sealed": art}
        if r.kind == "branch" and r.state == "ready":
            w.transition(r, "unavailable", "sealed: the customer-managed key is unavailable")
        sealed.append(r.id)
    w.p.keyring.purge(k.tenant_id)
    k.state, k.sealed_at = "sealed", clock.now()
    k.state_reason = k.state_reason if not blocked else \
        f"{k.state_reason}; {len(blocked)} item(s) not sealed: the data key was no longer in memory"
    _note(k, "sealed", resources=len(sealed), blocked=len(blocked),
          after_s=round((clock.now() - k.refused_at).total_seconds(), 3))
    w.log(f"customer-managed key unavailable: access cut and {len(sealed)} item(s) sealed", level="warning")
    return {"sealed": sealed, "blocked": blocked}


def _unseal(w):
    from .models import Resource, TenantKey

    k = w.db.get(TenantKey, w.op.tenant_id)
    dek = w.p.keyring.cached(k.tenant_id)  # check() unwrapped it when the key service accepted it again
    if dek is None:
        svc, cfg, token = w.p.keyring.config(k)
        try:
            dek = svc.unwrap(cfg, token, k.wrapped_dek)
        except (KeyRefused, KeyUnreachable) as exc:
            raise errors.StepError(f"key service: {exc}", "dependency")
    restored = []
    for r in _tenant_resources(w, ("branch", "session")):
        art = r.observed.get("sealed")
        if not art:
            continue
        children = [w.snapshot(c) for c in w.db.scalars(select(Resource).where(
            Resource.parent_id == r.id, Resource.deleted_at.is_(None)))]
        extra = w.adapter(r).unseal(w.snapshot(r), art, lambda blob: w.p.keyring.decrypt(blob, dek=dek), children)
        r.observed = {**{k_: v for k_, v in r.observed.items() if k_ != "sealed"}, **(extra or {})}
        if r.kind == "branch" and r.state == "unavailable":
            w.transition(r, "ready")
        restored.append(r.id)
    w.p.keyring.remember(k.tenant_id, dek)
    k.state, k.state_reason, k.restored_at = "active", None, clock.now()
    _note(k, "restored", resources=len(restored))
    if w.p.gateway is not None:
        w.p.gateway.restore_tenant(k.tenant_id)
    w.log(f"customer-managed key available again: {len(restored)} item(s) restored")
    return {"restored": restored}


def _enable(w):
    """Re-encrypt the tenant's existing backups under its own key."""
    from .models import Backup, TenantKey
    from pathlib import Path

    k = w.db.get(TenantKey, w.op.tenant_id)
    dek = w.p.keyring.data_key(k.tenant_id)
    n = 0
    for b in w.db.scalars(select(Backup).where(Backup.tenant_id == k.tenant_id, Backup.deleted_at.is_(None),
                                               Backup.state == "ready")):
        path = Path(b.artifact.get("path", ""))
        if not path.exists():
            continue
        blob = path.read_bytes()
        if blob.startswith(HEADER):
            continue
        path.write_bytes(w.p.keyring.encrypt(k.tenant_id, w.p.vault.decrypt(blob), dek=dek))
        b.artifact = {**b.artifact, "key": "customer"}
        n += 1
    _note(k, "enabled", backups_reencrypted=n)
    return {"backups_reencrypted": n}


def register() -> None:
    from .operations import Step, workflow

    workflow("tenant.key_cutoff", Step("cut", _cut), Step("seal", _seal))
    workflow("tenant.key_restore", Step("unseal", _unseal))
    workflow("tenant.key_enable", Step("reencrypt", _enable))


def published(check_interval_s: float = CHECK_INTERVAL_S) -> dict:
    return {"eligible_plans": list(ELIGIBLE_PLANS), "providers": sorted(SERVICES), "cutoff_bound_s": CUTOFF_BOUND_S,
            "check_interval_s": check_interval_s, "data_key_cache_s": CACHE_TTL_S,
            "unreachable_grace_s": UNREACHABLE_GRACE_S,
            "covers": ["backups", "parked analytics sessions", "live databases and sessions, sealed at cutoff"]}
