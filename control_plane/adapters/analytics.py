"""Short-Lived Analytics on DuckDB: sessions with admission, run budgets, expiry and cleanup.

Each session is a real DuckDB file at <data_dir>/analytics/<tenant_id>/<session_id>.duckdb.
Tenant SQL never runs on the control-plane host: DuckDB can read local files and ATTACH other
databases, which would cross tenant boundaries.
"""
from __future__ import annotations

import re
import shutil
import threading
from datetime import datetime
from pathlib import Path

from .. import clock
from ..crypto import Vault
from .base import (CONTRACT_VERSION, COMPUTE_ACTIONS, ActionRequest, Adapter, ApplyResult, EntityKind,
                   Manifest, Observation, PlanResult, Snapshot, Trigger, UsageRecord)

_SAFE = re.compile(r"^[a-z]{3}_[0-9a-f]{20}$")
SESSION_SPEC = {"min_cu", "max_cu", "suspend_when_idle", "ttl_s", "run_budget_cu_s"}

MANIFEST = Manifest(
    service="analytics", display_name="Short-Lived Analytics (DuckDB)", version="duckdb-1-cp1",
    contract_version=CONTRACT_VERSION,
    kinds={
        "service": EntityKind("service", None),
        "session": EntityKind("session", "service", compute=True, expires=True,
                              actions=COMPUTE_ACTIONS | {"backup", "restore", "recover"}),
    },
    isolation_tiers=("shared-workload", "dedicated"),
    readiness_target_s=5, resume_target_s=2,
    # max_session_bytes caps one session's file on the shared volume (TM-SANDBOX-3): queries and
    # imports run under RLIMIT_FSIZE at this size, and a session at it is refused new work.
    limits={"free": {"concurrent_sessions": 2, "max_session_ttl_s": 4 * 3600, "max_session_bytes": 1024 ** 3},
            "payg": {"concurrent_sessions": 20, "max_session_ttl_s": 7 * 24 * 3600,
                     "max_session_bytes": 10 * 1024 ** 3},
            "committed": {"concurrent_sessions": 200, "max_session_ttl_s": 30 * 24 * 3600,
                          "max_session_bytes": 50 * 1024 ** 3}},
    meters={"analytics.cu_s": "Session compute, CU-seconds while active",
            "storage.byte_hour": "Session file storage, byte-hours"},
    triggers=(Trigger("schedule:300", "warm_pool_maintenance"),),
    recovery={"rto_s": 30, "rpo_s": 0, "note": "session files are durable on the volume"},
    backup_coverage=("session database file",),
    # Different internal vocabulary from Mercury, same published states (API-08).
    state_map={"warming": "creating", "active": "ready", "parking": "suspending", "parked": "suspended",
               "waking": "resuming", "expiring": "deleting", "broken": "failed", "lost": "unavailable"},
    workload_classes={"serving": 0.5, "ingestion": 0.3, "build": 0.2},
)


class AnalyticsAdapter(Adapter):
    manifest = MANIFEST

    def __init__(self, vault: Vault, data_dir: str):
        self.vault = vault
        self.root = (Path(data_dir) / "analytics").resolve()
        self.parked: set[str] = set()
        self.calls: list[tuple[str, str, str]] = []
        self._lock = threading.Lock()

    def path_for(self, res: Snapshot) -> Path:
        if not (_SAFE.match(res.tenant_id) and _SAFE.match(res.id)):
            raise ValueError(f"unsafe identifier {res.id!r}")
        return self.root / res.tenant_id / f"{res.id}.duckdb"

    def validate(self, req: ActionRequest) -> list[str]:
        problems = super().validate(req)
        if req.resource.kind == "session":
            extra = set(req.resource.spec) - SESSION_SPEC
            if extra:
                problems.append(f"unknown session settings {sorted(extra)}")
            ttl = req.resource.spec.get("ttl_s", 3600)
            max_ttl = self.manifest.limits.get(req.plan, {}).get("max_session_ttl_s", 0)
            if max_ttl and ttl > max_ttl:
                problems.append(f"ttl_s {ttl} exceeds the {req.plan} limit max_session_ttl_s={max_ttl}")
        return problems

    def plan(self, req: ActionRequest) -> PlanResult:
        if req.resource.kind != "session":
            return PlanResult()
        cu = max(float(req.resource.spec.get("min_cu", 0)), min(float(req.resource.spec.get("max_cu", 1)), 1.0))
        return PlanResult(estimate={"analytics.cu_s": cu * min(3600, req.resource.spec.get("ttl_s", 3600))},
                          capacity_cu=cu)

    def apply(self, req: ActionRequest) -> ApplyResult:
        kind = self.manifest.kinds[req.resource.kind]
        if req.action not in kind.actions:
            return ApplyResult.not_supported(req.action, f"analytics {req.resource.kind}")
        with self._lock:
            self.calls.append((req.operation_id, req.resource.id, req.action))
            if req.resource.kind == "service":
                return ApplyResult("expiring" if req.action == "delete" else "active")
            return self._session(req)

    def _session(self, req: ActionRequest) -> ApplyResult:
        import duckdb

        res = req.resource
        path = self.path_for(res)
        if req.action == "delete":
            for p in (path, path.with_name(path.name + ".wal"), self._sealed_path(path),
                      path.with_name(path.name + ".lock"), *path.parent.glob(path.name + ".import-*")):
                p.unlink(missing_ok=True)
            shutil.rmtree(path.with_name(path.name + ".tmp"), ignore_errors=True)  # DuckDB's spill directory
            try:
                path.parent.rmdir()
            except OSError:
                pass
            self.parked.discard(res.id)
            return ApplyResult("expiring")
        if req.action == "suspend":
            self.parked.add(res.id)
            self._park_encrypted(res, path)
            return ApplyResult("parked")
        if req.action in ("resume", "recover"):
            self._unpark(res, path)
            self.parked.discard(res.id)
            return ApplyResult("active")
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        con = duckdb.connect(str(path))
        try:
            con.execute("CREATE TABLE IF NOT EXISTS _control_plane (key VARCHAR PRIMARY KEY, value VARCHAR)")
            con.executemany("INSERT OR REPLACE INTO _control_plane VALUES (?, ?)",
                            [("session_id", res.id), ("tenant_id", res.tenant_id), ("project_id", res.project_id),
                             ("generation", str(res.generation))])
            con.execute("CHECKPOINT")
        finally:
            con.close()
        return ApplyResult("active", observed={"size_bytes": path.stat().st_size},
                           outputs={"path": str(path), "uri": f"duckdb:///{path}", "duckdb_version": duckdb.__version__})

    # -- customer-managed keys (CMP-02) -----------------------------------------------------------------
    def _sealed_path(self, path: Path) -> Path:
        return path.with_name(path.name + ".cmk")

    def _park_encrypted(self, res: Snapshot, path: Path) -> None:
        """A parked session of a tenant with its own key rests encrypted under that key."""
        from .. import errors

        kr = self.vault.keyring
        if kr is None or not kr.uses_cmk(res.tenant_id) or not path.exists():
            return
        try:
            blob = kr.encrypt(res.tenant_id, path.read_bytes())
        except errors.KeyUnavailable:
            return  # cutoff in progress: its seal step encrypts this file with the data key still in memory
        self._sealed_path(path).write_bytes(blob)
        path.unlink()
        path.with_name(path.name + ".wal").unlink(missing_ok=True)

    def _unpark(self, res: Snapshot, path: Path) -> None:
        sealed = self._sealed_path(path)
        if sealed.exists() and not path.exists():
            path.write_bytes(self.vault.decrypt(sealed.read_bytes()))  # needs the key: refused if revoked
            sealed.unlink()

    def seal(self, res: Snapshot, encrypt) -> dict:
        path = self.path_for(res)
        sealed = self._sealed_path(path)
        if path.exists():
            sealed.write_bytes(encrypt(path.read_bytes()))
            path.unlink()
            path.with_name(path.name + ".wal").unlink(missing_ok=True)
        return {"path": str(sealed)} if sealed.exists() else {"path": None}

    def unseal(self, res: Snapshot, artifact: dict, decrypt, children: list) -> dict:
        path = self.path_for(res)
        sealed = self._sealed_path(path)
        if sealed.exists() and res.id not in self.parked:
            path.write_bytes(decrypt(sealed.read_bytes()))
            sealed.unlink()
        return {}  # a parked session stays encrypted until it resumes

    def observe(self, res: Snapshot) -> Observation:
        if res.kind == "service":
            return Observation("active")
        path = self.path_for(res)
        if not path.exists() and self._sealed_path(path).exists():
            return Observation("parked", observed={"size_bytes": self._sealed_path(path).stat().st_size})
        if not path.exists():
            return Observation("warming", ready=False)
        return Observation("parked" if res.id in self.parked else "active",
                           observed={"size_bytes": path.stat().st_size})

    def usage(self, res: Snapshot, since: datetime, until: datetime) -> list[UsageRecord]:
        if res.kind != "session":
            return []
        path = self.path_for(res)
        size = path.stat().st_size if path.exists() else 0
        hours = (until - since).total_seconds() / 3600
        return [UsageRecord("storage.byte_hour", size * hours, until,
                            f"{res.id}:storage:{since.timestamp():.0f}-{until.timestamp():.0f}")]

    def backup(self, res: Snapshot, backup_id: str) -> dict:
        path = self.path_for(res)
        data = path.read_bytes() if path.exists() else self.vault.decrypt(self._sealed_path(path).read_bytes())
        out = self.root.parent / "backups" / "analytics" / f"{backup_id}.duckdb.enc"
        out.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        out.write_bytes(self.vault.encrypt_for(res.tenant_id, data))
        return {"path": str(out), "size_bytes": len(data), "taken_at": clock.now().isoformat()}

    def restore(self, artifact: dict, target: Snapshot, operation_id: str) -> ApplyResult:
        path = self.path_for(target)
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.write_bytes(self.vault.decrypt(Path(artifact["path"]).read_bytes()))
        return ApplyResult("active", outputs={"path": str(path), "uri": f"duckdb:///{path}"})

    def run_workflow(self, name: str, res: Snapshot | None, params: dict) -> dict:
        if name == "warm_pool_maintenance":
            return {"warm_pool": "ok", "slot": params.get("slot")}
        return {}

    def move_session(self, session_id: str, from_tenant: str, to_tenant: str) -> Path:
        """A session's files from one tenant's folder to another's, for a project transfer
        (transfers.py): the database, its write-ahead log, its parked (encrypted) form and DuckDB's
        spill directory. Idempotent: what is already in the new folder stays. Returns the new path."""
        for t in (session_id, from_tenant, to_tenant):
            if not _SAFE.match(t):
                raise ValueError(f"unsafe identifier {t!r}")
        src_dir, dst_dir = self.root / from_tenant, self.root / to_tenant
        dst_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        name = f"{session_id}.duckdb"
        with self._lock:
            for suffix in ("", ".wal", ".cmk", ".tmp"):
                src, dst = src_dir / (name + suffix), dst_dir / (name + suffix)
                if src.exists() and not dst.exists():
                    src.rename(dst)
            try:
                src_dir.rmdir()
            except OSError:
                pass
        return dst_dir / name

    def destroy_tenant(self, tenant_id: str) -> None:  # pragma: no cover - ops helper
        if _SAFE.match(tenant_id):
            shutil.rmtree(self.root / tenant_id, ignore_errors=True)
