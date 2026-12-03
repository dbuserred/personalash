"""Mercury (Agent DB): Postgres.

Model: service > database > branch > endpoint (PRJ-02, PRJ-03, PRJ-04).
  * database: a logical database, with an owner role that owns every branch's objects
  * branch:   a physical Postgres database; child branches are copied from their source
              with CREATE DATABASE ... TEMPLATE
  * endpoint: compute + credentials: a login role. read_write endpoints act as the owner role;
              read_only endpoints get SELECT in their own database only, and read-only
              transactions. Suspend = NOLOGIN and terminate sessions (compute released, data kept).
              Endpoint identity (its host name) never changes across resize, suspend, resume or
              recovery.

Isolation: CONNECT is revoked from PUBLIC on every branch database, so a role can only reach
the branches it was granted. The cluster's own databases (`postgres`, `template1`, CloudNativePG's
`app`, and any other database sharing the server, such as a control plane store) are closed the
same way on every start (harden_cluster), keeping CONNECT on `postgres` only for the platform roles
that need it (CLUSTER_CONNECT). Other databases' activity counters (pg_stat_database and the
pg_stat_get_db_* functions under it) are readable only by the superuser and pg_read_all_stats, in
every branch, in template1 (so new databases start that way) and in the cluster's own databases.
Database and role names stay visible in the shared catalogs (pg_database, pg_roles): they are
opaque ids, never a tenant's or project's name (docs/threat-model.md, "Open, accepted or
documented").

Point-in-time restore (DAT-02): branches share one Postgres cluster, so physical WAL replay cannot
restore one branch alone. Instead each branch database keeps a change journal in schema
`_cp_pitr`: row triggers record every insert, update, delete and truncate, and an event trigger
records schema changes and attaches the row triggers to new tables. Writing the journal is part of
the customer's own transaction, so every committed write is in it (recovery point 0). A backup
records the snapshot it was taken at; restoring to time T restores the newest backup taken
before T and replays the journal entries that backup did not see, transaction by transaction, up
to T. The journal is owned by the platform; tenant roles can neither read nor change it.

Runs against real Postgres when given an admin URL, otherwise against an in-memory simulation
with the same behaviour.
"""
from __future__ import annotations

import contextlib
import os
import shutil
import subprocess
import tempfile
import threading
from datetime import datetime
from pathlib import Path
from urllib.parse import unquote, urlparse

from .. import clock
from ..crypto import Vault
from .base import (CONTRACT_VERSION, COMPUTE_ACTIONS, ActionRequest, Adapter, ApplyResult, EntityKind,
                   Manifest, Observation, PlanResult, Snapshot, Trigger, UsageRecord)

ENDPOINT_SPEC = {"mode", "min_cu", "max_cu", "suspend_when_idle"}
BRANCH_SPEC = {"from_branch", "ttl_s", "restore_from_backup"}


def _short(rid: str) -> str:
    return rid.split("_", 1)[1][:20]


def db_name(branch_id: str) -> str:
    return f"b_{_short(branch_id)}"


def owner_role(database_id: str) -> str:
    return f"o_{_short(database_id)}"


def ep_role(endpoint_id: str) -> str:
    return f"e_{_short(endpoint_id)}"


MANIFEST = Manifest(
    service="mercury", display_name="Mercury (Postgres)", version="16.0-cp1", contract_version=CONTRACT_VERSION,
    kinds={
        "service": EntityKind("service", None),
        "database": EntityKind("database", "service"),
        "branch": EntityKind("branch", "database", expires=True,
                             actions=frozenset({"create", "update", "delete", "backup", "restore"})),
        "endpoint": EntityKind("endpoint", "branch", compute=True,
                               actions=COMPUTE_ACTIONS | {"rotate_credentials", "recover", "upgrade"}),
    },
    isolation_tiers=("shared-workload", "dedicated"),
    readiness_target_s=60, resume_target_s=5,
    limits={
        "free": {"connections_per_endpoint": 20, "databases_per_service": 3, "storage_bytes": 512 * 1024 ** 2},
        "payg": {"connections_per_endpoint": 200, "databases_per_service": 50, "storage_bytes": 0},
        "committed": {"connections_per_endpoint": 1000, "databases_per_service": 500, "storage_bytes": 0},
    },
    meters={"compute.cu_s": "Endpoint compute, CU-seconds while active",
            "storage.byte_hour": "Branch storage, byte-hours"},
    triggers=(Trigger("event:credentials.rotated", "refresh_connection_pooler"),
              Trigger("failure:host_lost", "verify_storage_after_host_loss")),
    recovery={"rto_s": 60, "rpo_s": 0, "note": "storage is separate from compute; committed writes survive"},
    backup_coverage=("database rows", "schema", "sequences"),
    state_map={"init": "creating", "provisioning": "creating", "available": "ready", "modifying": "updating",
               "resizing": "scaling", "stopping": "suspending", "stopped": "suspended", "starting": "resuming",
               "impaired": "degraded", "unreachable": "unavailable", "dropping": "deleting", "error": "failed"},
    data_retention_on_disable="All Mercury databases, branches and endpoints are deleted. Backups follow "
                              "the plan's retention.",
    workload_classes={"serving": 0.7, "build": 0.2, "maintenance": 0.1},
)


class MercuryAdapter(Adapter):
    manifest = MANIFEST

    supports_pitr = True

    def __init__(self, vault: Vault, data_dir: str, admin_url: str = "", require_tls: bool = False,
                 public_address: str = ""):
        self.vault = vault
        self.backup_dir = Path(data_dir) / "backups" / "mercury"
        self.backend = (RealPostgres(admin_url, require_tls=require_tls, public_address=public_address)
                        if admin_url else SimulatedPostgres())
        self.applied: dict[tuple, dict] = {}  # (op, resource, action, target) -> result
        self.broken_versions: set[str] = set()  # test hook: versions that fail validation
        self._lock = threading.Lock()

    @property
    def real(self) -> bool:
        return isinstance(self.backend, RealPostgres)

    # -- contract ---------------------------------------------------------------------------------
    def validate(self, req: ActionRequest) -> list[str]:
        problems = super().validate(req)
        spec = req.resource.spec
        if req.resource.kind == "endpoint":
            extra = set(spec) - ENDPOINT_SPEC
            if extra:
                problems.append(f"unknown endpoint settings {sorted(extra)}; capacity is set only as "
                                f"min_cu/max_cu and suspend_when_idle")
            if spec.get("mode", "read_write") not in ("read_write", "read_only"):
                problems.append("mode must be read_write or read_only")
        if req.resource.kind == "branch" and set(spec) - BRANCH_SPEC:
            problems.append(f"unknown branch settings {sorted(set(spec) - BRANCH_SPEC)}")
        return problems

    def plan(self, req: ActionRequest) -> PlanResult:
        if req.resource.kind != "endpoint":
            return PlanResult()
        lo, hi = float(req.resource.spec.get("min_cu", 0)), float(req.resource.spec.get("max_cu", 1))
        cu = max(lo, min(hi, 1.0))
        return PlanResult(estimate={"compute.cu_s": cu * 3600}, capacity_cu=cu)

    def apply(self, req: ActionRequest) -> ApplyResult:
        kind = self.manifest.kinds[req.resource.kind]
        if req.action not in kind.actions:
            return ApplyResult.not_supported(req.action, f"mercury {req.resource.kind}")
        # Same operation, resource, action and target: the same effect. A different target version
        # (an upgrade, then its rollback) is a different effect.
        key = (req.operation_id, req.resource.id, req.action, req.params.get("to_version"))
        with self._lock:
            if key in self.applied and req.action != "create":
                return ApplyResult(**self.applied[key])  # same operation ID: no second effect
            result = getattr(self, f"_{req.resource.kind}")(req)
            self.applied[key] = {"internal_state": result.internal_state, "observed": result.observed,
                                 "outputs": result.outputs, "secrets": result.secrets}
            return result

    def _service(self, req: ActionRequest) -> ApplyResult:
        if req.action == "delete":
            return ApplyResult("dropping")
        return ApplyResult("available", observed={"engine": "postgres", "major_version": 16,
                                                  "backend": "postgres" if self.real else "simulated"})

    def _database(self, req: ActionRequest) -> ApplyResult:
        role = owner_role(req.resource.id)
        if req.action == "delete":
            # Roles derived from the owner's name (`<owner>_<suffix>`, e.g. the anon and
            # authenticated roles a product such as Strata creates) go with it.
            for derived in self.backend.roles_with_prefix(f"{role}_"):
                self.backend.drop_role(derived)
            self.backend.drop_role(role)
            return ApplyResult("dropping")
        self.backend.ensure_owner_role(role)
        return ApplyResult("available", observed={"owner_role": role})

    def _branch(self, req: ActionRequest) -> ApplyResult:
        name = db_name(req.resource.id)
        database_id = req.resource.parent_id
        if req.action == "delete":
            self.backend.drop_database(name)
            return ApplyResult("dropping")
        if req.action == "create":
            from ..plans import PLANS

            src = req.resource.spec.get("from_branch")
            self.backend.ensure_database(name, owner_role(database_id), template=db_name(src) if src else None)
            if self.real:  # the plan's limit on temporary files (TM-ENGINE-4)
                self.backend.set_temp_file_limit(name, temp_file_limit(req.plan))
            plan = PLANS.get(req.plan)
            pitr = bool(plan and plan.pitr_window_s)
            self.backend.install_pitr(name, enabled=pitr, fresh=bool(src))
            observed = {"database": name, "parent_branch": src}
            if pitr and not req.resource.observed.get("pitr_since"):
                observed["pitr_since"] = clock.now().isoformat()
            return ApplyResult("available", observed=observed, outputs={"database": name})
        return ApplyResult("available")

    def _endpoint(self, req: ActionRequest) -> ApplyResult:
        res, branch = req.resource, req.parent
        role, database = ep_role(res.id), db_name(branch.id)
        mode = res.spec.get("mode", "read_write")
        host = f"ep-{_short(res.id)}.{res.region}.mercury.cp.internal"
        if req.action == "delete":
            self.backend.drop_role(role, database)
            return ApplyResult("dropping")
        if req.action == "suspend":
            self.backend.set_login(role, False)
            return ApplyResult("stopped")
        if req.action in ("resume", "recover"):
            self.backend.set_login(role, True)
            return ApplyResult("available")
        if req.action == "update":
            return ApplyResult("available", observed={"mode": mode})
        if req.action == "upgrade":
            # Patch the software behind the endpoint in place: same role, database and host (HA-08).
            version = req.params["to_version"]
            if version in self.broken_versions:
                return ApplyResult("error", observed={"engine_version": version,
                                                         "error": f"version {version} failed validation"})
            return ApplyResult("available", observed={"engine_version": version})
        max_conn = req.params.get("cell_config", {}).get("max_connections_per_endpoint")
        if max_conn is not None and int(max_conn) <= 0:
            return ApplyResult("error", observed={"error": f"invalid cell configuration: "
                                                           f"max_connections_per_endpoint={max_conn}"})
        password = req.params["secret_seed"]
        if req.action == "rotate_credentials":
            password = self.vault.derive(f"rotate:{req.operation_id}:{res.id}")
            self.backend.set_password(role, password)
            return ApplyResult("available", secrets={"password": password})
        # create: the database owner role of this branch's database
        owner = owner_role(_database_of(req))
        self.backend.ensure_endpoint_role(role, password, database, owner, read_only=(mode == "read_only"))
        conn = self.backend.connection_info(database, role)
        return ApplyResult("available", observed={"mode": mode},
                           outputs={"host": host, "port": 5432, "database": database, "user": role,
                                    "mode": mode, "connect": conn},
                           secrets={"password": password})

    def observe(self, res: Snapshot) -> Observation:
        if res.kind == "endpoint":
            exists, can_login = self.backend.role_state(ep_role(res.id))
            if not exists:
                return Observation("init", ready=False)
            return Observation("available" if can_login else "stopped", ready=True,
                               observed={"connections": self.backend.connections(ep_role(res.id))})
        if res.kind == "branch":
            if not self.backend.database_exists(db_name(res.id)):
                return Observation("init", ready=False)
            return Observation("available", observed={"size_bytes": self.backend.size(db_name(res.id))})
        return Observation("available")

    def health(self) -> dict:
        try:
            self.backend.ping()
            return {"status": "healthy", "backend": "postgres" if self.real else "simulated"}
        except Exception:  # noqa: BLE001
            # The exception names the engine's hosts and ports; tenants see only that it's degraded.
            import logging

            logging.getLogger("control_plane.engine").warning("engine health check failed", exc_info=True)
            return {"status": "degraded", "detail": "the database engine is not answering"}

    def usage(self, res: Snapshot, since: datetime, until: datetime) -> list[UsageRecord]:
        if res.kind != "branch":
            return []
        hours = (until - since).total_seconds() / 3600
        size = self.backend.size(db_name(res.id))
        return [UsageRecord("storage.byte_hour", size * hours, until,
                            f"{res.id}:storage:{since.timestamp():.0f}-{until.timestamp():.0f}")]

    # -- backups (DAT-01, DAT-03): encrypted at rest --------------------------------------------------
    def backup(self, res: Snapshot, backup_id: str) -> dict:
        data, point = self.backend.dump_point(db_name(res.id))
        self.backup_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = self.backup_dir / f"{backup_id}.dump.enc"
        path.write_bytes(self.vault.encrypt_for(res.tenant_id, data))  # the tenant's own key, if it has one
        out = {"path": str(path), "size_bytes": len(data), "format": "pg_dump-custom" if self.real else "sim",
               "source_branch": res.id, "taken_at": (point or {}).get("at") or clock.now().isoformat()}
        if point and point.get("journaling"):
            out["pitr_point"] = point  # where in the change journal this backup stands
        return out

    def restore(self, artifact: dict, target: Snapshot, operation_id: str) -> ApplyResult:
        data = self.vault.decrypt(Path(artifact["path"]).read_bytes())
        name = db_name(target.id)
        self.backend.restore(name, owner_role(target.parent_id), data)
        # A restored database starts a new history: journaling is re-enabled by the control plane.
        return ApplyResult("available", observed={"database": name, "pitr_since": None}, outputs={"database": name})

    # -- customer-managed keys (CMP-02): sealing a branch when its tenant's key is refused ----------------
    def seal(self, res: Snapshot, encrypt) -> dict:
        """Dump the branch, encrypt it with the tenant's data key, write and re-read it, then drop the
        database: what stays on disk is ciphertext only."""
        import hashlib

        name = db_name(res.id)
        if not self.backend.database_exists(name):
            return {"path": None, "missing": True}
        data = self.backend.dump(name)
        blob = encrypt(data)
        path = self.backup_dir.parent / "sealed" / f"{res.id}.enc"
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.write_bytes(blob)
        if path.read_bytes() != blob:
            raise RuntimeError("sealed copy did not verify; the database was kept")
        self.backend.drop_database(name)
        return {"path": str(path), "sha256": hashlib.sha256(data).hexdigest(), "size_bytes": len(data),
                "sealed_at": clock.now().isoformat()}

    def unseal(self, res: Snapshot, artifact: dict, decrypt, children: list) -> dict:
        import hashlib

        if not artifact.get("path"):
            return {}
        data = decrypt(Path(artifact["path"]).read_bytes())
        if hashlib.sha256(data).hexdigest() != artifact["sha256"]:
            raise RuntimeError("sealed copy failed its integrity check")
        name, owner = db_name(res.id), owner_role(res.parent_id)
        self.backend.restore(name, owner, data)
        for ep in children:  # endpoint roles regain their grants on the recreated database
            if ep.kind == "endpoint":
                self.backend.regrant(ep_role(ep.id), name, owner, ep.spec.get("mode") == "read_only")
        Path(artifact["path"]).unlink(missing_ok=True)
        return {"pitr_since": None}

    def harden_cluster(self) -> list[str]:
        """Close the cluster's own databases to tenant logins and hide other databases' activity
        counters (TM-DATAPLANE-8, TM-DATAPLANE-9); idempotent, run by each controller on start.
        Returns the databases it went over (none on the simulation)."""
        if not self.real:
            return []
        return self.backend.harden_cluster()

    def harden(self, branch_id: str, plan: str | None = None) -> bool:
        """Re-apply the platform's safe function definitions to one existing branch database
        (TM-DATAPLANE-1), its statistics and activity privileges (TM-DATAPLANE-9, TM-ENGINE-6, -7),
        and, given the project's `plan`, its temp_file_limit (TM-ENGINE-4); a no-op once done, and
        for a database that isn't there. Raises psycopg.errors.LockNotAvailable when the tenant keeps
        the database busy: never waits for it (TM-ENGINE-8)."""
        name = db_name(branch_id)
        if not self.backend.database_exists(name):
            return False
        return self.backend.harden(name, temp_file_limit(plan) if plan else None)

    def enable_pitr(self, res: Snapshot, on: bool = True) -> dict:
        name = db_name(res.id)
        self.backend.install_pitr(name, enabled=on, fresh=False)
        return {"pitr_since": clock.now().isoformat() if on else None}

    def restore_to_point(self, base: dict, source: Snapshot, target: Snapshot, until: datetime,
                         operation_id: str) -> ApplyResult:
        data = self.vault.decrypt(Path(base["path"]).read_bytes())
        name = db_name(target.id)
        owner = owner_role(target.parent_id)
        self.backend.restore(name, owner, data)
        applied = self.backend.replay(db_name(source.id), name, owner, base["pitr_point"], until)
        return ApplyResult("available", observed={"database": name, "pitr_since": None,
                                                  "restored_to": until.isoformat(), "replayed_changes": applied},
                           outputs={"database": name})

    def run_workflow(self, name: str, res: Snapshot | None, params: dict) -> dict:
        if name == "refresh_connection_pooler":
            return {"refreshed": res.id if res else None}
        if name == "verify_storage_after_host_loss":
            return {"verified": True}
        return {}


def temp_file_limit(plan: str | None) -> str:
    """A plan's per-session limit on temporary files (TEMP_FILE_LIMITS; the strictest when unknown)."""
    return TEMP_FILE_LIMITS.get(plan or "", TEMP_FILE_LIMITS["free"])


def _database_of(req: ActionRequest) -> str:
    return req.params.get("database_id") or req.parent.parent_id


# ---- backends --------------------------------------------------------------------------------------

class SimulatedPostgres:
    """In-memory stand-in with the same observable behaviour, including a tiny key/value 'table'
    per branch so restore and branching can be tested without Postgres."""

    def __init__(self) -> None:
        self.databases: dict[str, dict] = {}
        self.roles: dict[str, dict] = {}
        self._seq = 0

    def ping(self) -> None:
        return None

    def ensure_owner_role(self, role: str) -> None:
        self.roles.setdefault(role, {"login": False, "owner": True})

    def ensure_database(self, name: str, owner: str, template: str | None) -> None:
        if name not in self.databases:
            rows = dict(self.databases[template]["rows"]) if template else {}
            self.databases[name] = {"owner": owner, "rows": rows, "pitr": False, "journal": []}

    def install_pitr(self, name: str, enabled: bool, fresh: bool) -> None:
        d = self.databases[name]
        d["pitr"] = enabled
        if fresh:
            d["journal"] = []

    def _journal(self, database: str, key: str, value: str | None) -> None:
        d = self.databases[database]
        if d.get("pitr"):
            self._seq += 1
            d.setdefault("journal", []).append({"seq": self._seq, "at": clock.now().isoformat(), "key": key,
                                                "value": value})

    def install_vector(self, name: str, max_dimensions: int) -> None:
        self.vector = getattr(self, "vector", {})
        self.vector[name] = max_dimensions

    def remove_vector(self, name: str) -> None:
        getattr(self, "vector", {}).pop(name, None)

    def harden(self, name: str, temp_file_limit: str | None = None) -> bool:
        return False  # no platform SQL runs in a simulated database

    def drop_database(self, name: str) -> None:
        self.databases.pop(name, None)

    def ensure_endpoint_role(self, role, password, database, owner, read_only) -> None:
        r = self.roles.setdefault(role, {})
        r.update(login=True, password=password, database=database, owner_of=owner, read_only=read_only)

    def drop_role(self, role: str, database: str | None = None, reassign_to: str | None = None) -> None:
        self.roles.pop(role, None)

    def roles_with_prefix(self, prefix: str) -> list[str]:
        return [r for r in self.roles if r.startswith(prefix)]

    def regrant(self, role: str, database: str, owner: str, read_only: bool) -> None:
        return None  # simulated roles name their database; nothing is lost when it is recreated

    def set_login(self, role: str, on: bool) -> None:
        if role in self.roles:
            self.roles[role]["login"] = on

    def set_password(self, role: str, password: str) -> None:
        if role in self.roles:
            self.roles[role]["password"] = password

    def role_state(self, role: str) -> tuple[bool, bool]:
        r = self.roles.get(role)
        return (r is not None, bool(r and r.get("login")))

    def connections(self, role: str) -> int:
        return 0

    def database_exists(self, name: str) -> bool:
        return name in self.databases

    def list_databases(self, prefix: str) -> list[str]:
        return sorted(n for n in self.databases if n.startswith(prefix))

    def size(self, name: str) -> int:
        return 8192 + 64 * len(self.databases.get(name, {}).get("rows", {}))

    def connection_info(self, database: str, role: str) -> dict:
        return {"driver": "simulated", "database": database, "user": role}

    def login(self, role: str, password: str, database: str) -> bool:
        r = self.roles.get(role)
        return bool(r and r.get("login") and r.get("password") == password and r.get("database") == database)

    # data-path helpers for tests / the simulated data plane
    def write(self, role: str, password: str, database: str, key: str, value: str) -> None:
        if not self.login(role, password, database):
            raise PermissionError("authentication failed")
        if self.roles[role]["read_only"]:
            raise PermissionError("cannot execute INSERT in a read-only transaction")
        self.databases[database]["rows"][key] = value
        self._journal(database, key, value)

    def delete(self, role: str, password: str, database: str, key: str) -> None:
        if not self.login(role, password, database) or self.roles[role]["read_only"]:
            raise PermissionError("not allowed")
        self.databases[database]["rows"].pop(key, None)
        self._journal(database, key, None)

    def read(self, role: str, password: str, database: str, key: str) -> str | None:
        if not self.login(role, password, database):
            raise PermissionError("authentication failed")
        return self.databases[database]["rows"].get(key)

    def dump(self, name: str) -> bytes:
        import json

        return json.dumps(self.databases[name]["rows"]).encode()

    def dump_point(self, name: str) -> tuple[bytes, dict | None]:
        d = self.databases[name]
        point = {"journaling": bool(d.get("pitr")), "seq": max((e["seq"] for e in d.get("journal", [])), default=0),
                 "at": clock.now().isoformat()}
        return self.dump(name), point

    def restore(self, name: str, owner: str, data: bytes) -> None:
        import json

        self.databases[name] = {"owner": owner, "rows": json.loads(data), "pitr": False, "journal": []}

    def replay(self, source: str, target: str, owner: str, point: dict, until: datetime) -> int:
        n = 0
        rows = self.databases[target]["rows"]
        for e in self.databases[source].get("journal", []):
            if e["seq"] <= point["seq"] or datetime.fromisoformat(e["at"]) > until:
                continue
            if e["value"] is None:
                rows.pop(e["key"], None)
            else:
                rows[e["key"]] = e["value"]
            n += 1
        return n


class RoleNotDropped(RuntimeError):
    """drop_role made the role unusable (no LOGIN, no password, no memberships, no CONNECT, its
    sessions ended) but couldn't drop it: dropping it again later (the operation's retry, the
    endpoint controller's pass) finishes the job."""


# Every platform session pins these in its startup packet (libpq `options`), TM-PGEP-17. A
# database's owner (a tenant) may `ALTER DATABASE <its own> SET ...` almost any setting, and
# Postgres applies those to EVERY new session in that database, the superuser's included: `role` or
# `session_authorization` (the platform's DDL would run as the tenant: a `_cp_*` schema or function
# made by "the platform" would be the tenant's), `default_transaction_read_only` or a 1 ms
# `statement_timeout` (the platform's teardown fails there, for good), `standard_conforming_strings`
# (a backslash in platform SQL changes meaning), and so on. A setting given at startup outranks a
# database's (or a role's) default, so these always hold in platform sessions; the tenant's own
# sessions are left as the tenant configured them.
PLATFORM_SESSION = {
    "role": "none",                      # first: session_authorization (below) is applied after it
    "default_transaction_read_only": "off", "transaction_read_only": "off",
    "default_transaction_isolation": "read committed", "default_transaction_deferrable": "off",
    "idle_session_timeout": "0", "exit_on_error": "off", "session_replication_role": "origin",
    "standard_conforming_strings": "on", "backslash_quote": "safe_encoding", "array_nulls": "on",
    "check_function_bodies": "on", "row_security": "on", "client_min_messages": "notice",
    "DateStyle": "ISO", "IntervalStyle": "postgres",
}
# (lock_timeout, statement_timeout, idle_in_transaction_session_timeout) of platform sessions: a
# tenant holding a lock can stall a platform statement for this long at most, never forever.
PLATFORM_TIMEOUTS = ("30s", "1h", "10min")
# Removing a role (drop_role): each statement in each database it touches gets 5 s to take its
# locks and a minute to finish; the sessions holding locks on the objects it must change are then
# ended and the statement is tried once more (_clear_role_in).
TEARDOWN_TIMEOUTS = ("5s", "60s", "1min")
# Bringing a database's platform functions up to date (harden) runs inline in the controller's pass:
# it never waits on a tenant. Its advisory lock is only tried (pg_try_advisory_xact_lock, a tenant can
# take the same key in its own database), and any other lock gets 2 s; a busy database is skipped and
# tried again on a later pass (Controller._harden_databases).
HARDEN_TIMEOUTS = ("2s", "10min", "1min")

# Platform steps that read or re-run a tenant's data (TM-ENGINE-9, -10): every one is bounded. A step
# gets max(its minimum, the database's size at DATA_RATE): a fixed limit would fail large databases,
# none at all lets a tenant's lock or a replayed statement hold the controller's pass for ever. On
# expiry the step's sessions are ended and it fails, class "timeout" (_timed_out: a backup is
# retried, a restore or replay isn't).
DATA_RATE = 2 * 1024 ** 2         # bytes per second: pg_dump/pg_restore are much faster, this is the floor
DUMP_MIN_S = 600                  # pg_dump of one branch (backups, the pause backup, sealing)
RESTORE_MIN_S = 600               # pg_restore into a branch (restores, unsealing, restore to a point)
REPLAY_MIN_S = 60                 # re-running the journal (restore to a point)
DUMP_LOCK_WAIT = "30s"            # pg_dump --lock-wait-timeout: a tenant's lock fails the dump, never stalls it
# temp_file_limit is superuser-only (PGC_SUSET): a value the platform sets on a branch database
# (ALTER DATABASE ... SET) holds for every tenant session there, which can neither SET it higher
# nor RESET it (TM-ENGINE-4). Per session, by plan; the engine's own default (deploy/aws/deploy.sh,
# postgresql.parameters) covers every other session. Chosen against the staging engine's 50 Gi
# volume (data, WAL and temporary files share it): no single session can take more than a fifth.
TEMP_FILE_LIMITS = {"free": "1GB", "payg": "5GB", "committed": "10GB"}
# The platform's own restore sessions (pg_restore, replay) rebuild indexes and constraints.
RESTORE_TEMP_FILE_LIMIT = "10GB"
# Database- and role-in-database settings a restored branch never keeps (reset_settings): superuser
# parameters a tenant could only have set through a platform session (session_replication_role
# above all: replica mode turns off every trigger, the journal's and the platform's event triggers
# included, and foreign keys), and the journal's own switch.
RESET_SETTINGS = ("session_replication_role", "cp_pitr.busy")


def step_seconds(size_bytes: int, minimum: int) -> int:
    """How long a platform step on a database of `size_bytes` may take (DATA_RATE)."""
    return int(max(minimum, (size_bytes or 0) / DATA_RATE))


def _timed_out(what: str, seconds: int, retryable: bool = True):
    """The error of a platform step that ran out of time (step_seconds). A backup is retried (a
    tenant's lock passes); a restore or replay is not: it runs the same SQL on a database nobody
    else can reach yet, and would time out the same way again."""
    from .. import errors

    if retryable:
        return errors.StepError(f"{what} did not finish within {seconds} s and was stopped; it will be retried",
                                failure_class="timeout",
                                next_step="If a session in the database holds locks for a long time, end it; "
                                          "the step is retried automatically.")
    return errors.PermanentStepError(
        f"{what} did not finish within {seconds} s and was stopped",
        failure_class="timeout",
        next_step="A statement in the database's history or a constraint's function ran too long when replayed "
                  "or restored; restore to another point in time, or from another backup.")


def _option_value(v: str) -> str:
    """A value inside libpq's `options`: whitespace and backslashes escaped with a backslash."""
    return "".join("\\" + ch if ch in " \t\\" else ch for ch in str(v))


class RealPostgres:
    def __init__(self, admin_url: str, require_tls: bool = False, public_address: str = ""):
        import psycopg  # noqa: F401  (fail fast if the driver is missing)

        self.url = admin_url.replace("postgresql+psycopg://", "postgresql://")
        if require_tls:
            # CMP-01: admin, endpoint and replay connections, and pg_dump/pg_restore, all use TLS.
            self.url += ("&" if "?" in self.url else "?") + "sslmode=require"
        self.sslmode = "require" if require_tls else None
        parsed = urlparse(self.url)
        self.host, self.port = parsed.hostname or "localhost", parsed.port or 5432
        # What customers are told to connect to; the control plane itself keeps using the admin host.
        self.public_host, self.public_port = self.host, self.port
        if public_address:
            host, _, port = public_address.rpartition(":") if ":" in public_address else (public_address, "", "")
            self.public_host, self.public_port = host or public_address, int(port) if port else 5432
        self._bin: Path | None = None

    def _tls(self) -> dict:
        return {"sslmode": self.sslmode} if self.sslmode else {}

    @property
    def bin(self) -> Path:
        """pg_dump/pg_restore matching the server's major version when installed, so dumps carry no
        settings the server doesn't know."""
        if self._bin is None:
            major = int(self._run("SHOW server_version_num", fetch=True)[0][0]) // 10000
            self._bin = _pg_bin(major)
        return self._bin

    def options(self, tenant_db: bool, timeouts: tuple[str, str, str] | None = None) -> str:
        """libpq `options` for a platform session (PLATFORM_SESSION): what a database's own settings
        can't change. In a tenant's database the platform also runs next to schemas the tenant owns
        (public): a fixed search_path keeps an unqualified name in platform SQL (format(),
        pg_namespace...) from resolving to the tenant's own function or temp relation."""
        lock, statement, idle = timeouts or PLATFORM_TIMEOUTS
        pins = {**PLATFORM_SESSION, "lock_timeout": lock, "statement_timeout": statement,
                "idle_in_transaction_session_timeout": idle}
        user = unquote(urlparse(self.url).username or "")
        if user:
            pins["session_authorization"] = user  # the login itself, whatever the database says
        if tenant_db:
            pins["search_path"] = "pg_catalog,pg_temp"
        return " ".join(f"-c {k}={_option_value(v)}" for k, v in pins.items())

    def _tenant_db(self, dbname: str | None) -> bool:
        return dbname is not None and dbname != (urlparse(self.url).path.lstrip("/") or "postgres")

    def _run(self, sql: str, params=None, dbname: str | None = None, fetch: bool = False,
             timeouts: tuple[str, str, str] | None = None):
        import psycopg

        url = self.url if dbname is None else _with_db(self.url, dbname)
        with psycopg.connect(url, autocommit=True, options=self.options(self._tenant_db(dbname), timeouts)) as conn:
            cur = conn.execute(sql, params)
            return cur.fetchall() if fetch else None

    def ping(self) -> None:
        self._run("SELECT 1")

    def _exists(self, sql: str, param) -> bool:
        return bool(self._run(sql, (param,), fetch=True))

    def ensure_owner_role(self, role: str) -> None:
        if not self._exists("SELECT 1 FROM pg_roles WHERE rolname = %s", role):
            self._run(f'CREATE ROLE "{role}" NOLOGIN')

    def database_exists(self, name: str) -> bool:
        return self._exists("SELECT 1 FROM pg_database WHERE datname = %s", name)

    def list_databases(self, prefix: str) -> list[str]:
        like = prefix.replace("\\", "\\\\").replace("_", "\\_").replace("%", "\\%") + "%"
        return [r[0] for r in self._run("SELECT datname FROM pg_database WHERE datname LIKE %s ORDER BY 1",
                                        (like,), fetch=True)]

    def _terminate(self, name: str) -> None:
        self._run("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s "
                  "AND pid <> pg_backend_pid()", (name,))

    def install_pitr(self, name: str, enabled: bool, fresh: bool) -> None:
        """Install (or update) the change journal in a branch database. `fresh`: the database was
        copied from another branch, whose history is not this branch's."""
        self._run(PITR_SQL, dbname=name)
        self._ensure_pitr_trigger(name)
        if fresh:
            self._run("TRUNCATE _cp_pitr.journal", dbname=name)
        self._run("SELECT _cp_pitr.attach_all()", dbname=name)
        self._run("DELETE FROM _cp_pitr.settings", dbname=name)
        self._run("INSERT INTO _cp_pitr.settings (enabled, since) VALUES (%s, clock_timestamp())", (enabled,),
                  dbname=name)

    def _ensure_pitr_trigger(self, name: str) -> None:
        if not self._run("SELECT 1 FROM pg_event_trigger WHERE evtname = '_cp_pitr_ddl'", dbname=name, fetch=True):
            self._run("CREATE EVENT TRIGGER _cp_pitr_ddl ON ddl_command_end EXECUTE FUNCTION _cp_pitr.on_ddl()",
                      dbname=name)

    def harden(self, name: str, temp_file_limit: str | None = None) -> bool:
        """Bring an existing branch database up to the platform's current, safe state: the _cp_pitr
        and _cp_vector functions and their privileges (PLATFORM_HARDENING; the journal, the PITR
        settings and the vector limit are left as they are), the statistics and activity privileges
        and the _cp_monitor views (STATS_SQL, MONITOR_SQL), no superuser setting the tenant could not
        have made (reset_settings), the plan's temp_file_limit, and read-only endpoints kept off
        the project's secrets (_exclude_secrets). Idempotent and cheap once done (a few catalog
        queries); True when something was changed.

        Never waits on the tenant (it runs inline in the controller's pass): the advisory lock that
        serialises concurrent passes is only tried, and other locks get HARDEN_TIMEOUTS; a database
        the tenant keeps busy raises psycopg.errors.LockNotAvailable and is tried again later."""
        t = HARDEN_TIMEOUTS
        # Current means: the marker, on a schema the superuser owns (a tenant can comment on a
        # schema of its own making).
        rows = self._run("SELECT n.nspname, pg_catalog.obj_description(n.oid, 'pg_namespace'), r.rolsuper, "
                         "EXISTS (SELECT 1 FROM pg_catalog.pg_extension e WHERE e.extname = 'vector') "
                         "FROM pg_catalog.pg_namespace n JOIN pg_catalog.pg_roles r ON r.oid = n.nspowner "
                         "WHERE n.nspname IN ('_cp_pitr', '_cp_vector')", dbname=name, fetch=True, timeouts=t)
        stale = {nsp: has_vector for nsp, note, su, has_vector in rows if note != PLATFORM_HARDENING or not su}
        # One implicit transaction per script; concurrent passes on the same database: the second
        # finds the lock taken and comes back later, as it does when the tenant holds the key.
        stats_open = self._run(STATS_OPEN_SQL, dbname=name, fetch=True, timeouts=t)[0][0]
        changed = bool(stats_open)
        if stats_open:
            self._run(HARDEN_TRY_LOCK + STATS_SQL + MONITOR_SQL, dbname=name, timeouts=t)
        changed |= self.reset_settings(name)
        if temp_file_limit:
            changed |= self.set_temp_file_limit(name, temp_file_limit)
        changed |= self._regrant_read_only(name)
        if not stale:
            return changed
        if "_cp_pitr" in stale:
            self._run(HARDEN_TRY_LOCK + PITR_SQL, dbname=name, timeouts=t)
            if not self._run("SELECT 1 FROM pg_event_trigger WHERE evtname = '_cp_pitr_ddl'", dbname=name,
                             fetch=True, timeouts=t):
                self._run("CREATE EVENT TRIGGER _cp_pitr_ddl ON ddl_command_end EXECUTE FUNCTION _cp_pitr.on_ddl()",
                          dbname=name, timeouts=t)
            self._run("SELECT _cp_pitr.attach_all()", dbname=name, timeouts=t)  # e.g. partitions (v3)
        if "_cp_vector" in stale:
            # A `_cp_vector` the tenant made (it may create schemas) is moved aside here, so the
            # database is current afterwards and stops counting as pending (TM-ENGINE-8).
            self._run(HARDEN_TRY_LOCK + VECTOR_SQL, dbname=name, timeouts=t)
            if stale["_cp_vector"]:
                self._ensure_vector_trigger(name)
        return True

    def set_temp_file_limit(self, name: str, value: str) -> bool:
        """The plan's temp_file_limit on a branch database (TEMP_FILE_LIMITS); True when changed."""
        from psycopg import sql

        if self._db_setting(name, "temp_file_limit") == value:
            return False
        self._run(sql.SQL("ALTER DATABASE {} SET temp_file_limit = {}").format(sql.Identifier(name), sql.Literal(value)),
                  timeouts=HARDEN_TIMEOUTS)
        return True

    def _db_setting(self, name: str, key: str, role_oid: int = 0) -> str | None:
        rows = self._run(
            "SELECT c FROM pg_catalog.pg_db_role_setting s JOIN pg_catalog.pg_database d "
            "ON d.oid OPERATOR(pg_catalog.=) s.setdatabase, pg_catalog.unnest(s.setconfig) c "
            "WHERE d.datname = %s AND s.setrole OPERATOR(pg_catalog.=) %s", (name, role_oid), fetch=True)
        for (c,) in rows or []:
            k, _, v = c.partition("=")
            if k.lower() == key.lower():
                return v
        return None

    def reset_settings(self, name: str) -> bool:
        """Remove, from `name`'s database and role-in-database settings, every superuser-only
        parameter and the RESET_SETTINGS (TM-PITR-1). A database's owner can set only user-settable
        parameters itself; a superuser one there came from code of the tenant's that ran in a
        session the platform made for it (a replay, a restore), so it is never kept. The platform's
        own temp_file_limit is put back by its caller. True when something was removed."""
        from psycopg import sql

        rows = self._run(
            "SELECT s.setrole, r.rolname, pg_catalog.split_part(c, '=', 1) AS k "
            "FROM pg_catalog.pg_db_role_setting s JOIN pg_catalog.pg_database d ON d.oid OPERATOR(pg_catalog.=) s.setdatabase "
            "LEFT JOIN pg_catalog.pg_roles r ON r.oid OPERATOR(pg_catalog.=) s.setrole, pg_catalog.unnest(s.setconfig) c "
            "WHERE d.datname = %s", (name,), fetch=True)
        if not rows:
            return False
        superuser = {k for (k,) in self._run(
            "SELECT pg_catalog.lower(name) FROM pg_catalog.pg_settings WHERE context IN "
            "('superuser', 'superuser-backend', 'backend', 'postmaster', 'sighup', 'internal')", fetch=True)}
        keep_ours = {"temp_file_limit"}  # the platform's own (set_temp_file_limit), only on the database itself
        changed = False
        for setrole, rolname, k in rows:
            key = k.lower()
            if key not in superuser and key not in RESET_SETTINGS:
                continue
            if setrole == 0 and key in keep_ours:
                continue
            target = sql.SQL("ALTER DATABASE {}").format(sql.Identifier(name)) if setrole == 0 else \
                sql.SQL("ALTER ROLE {} IN DATABASE {}").format(sql.Identifier(rolname), sql.Identifier(name))
            self._run(target + sql.SQL(" RESET {}").format(sql.Identifier(k)), timeouts=HARDEN_TIMEOUTS)
            changed = True
        return changed

    def ensure_database(self, name: str, owner: str, template: str | None,
                        temp_file_limit: str = TEMP_FILE_LIMITS["free"]) -> None:
        if self.database_exists(name):
            return
        if template:
            # Copy-on-create needs the source idle; production Mercury branches without this.
            self._terminate(template)
            self._run(f'CREATE DATABASE "{name}" TEMPLATE "{template}" OWNER "{owner}"')
        else:
            self._run(f'CREATE DATABASE "{name}" OWNER "{owner}"')
            self._run(f'ALTER SCHEMA public OWNER TO "{owner}"', dbname=name)
        self._run(f'REVOKE ALL ON DATABASE "{name}" FROM PUBLIC')
        # Database settings don't come with a template: the plan's limit, set by the caller, or the
        # strictest until it is (TM-ENGINE-4).
        self.set_temp_file_limit(name, temp_file_limit)
        # template1 carries the statistics privileges once harden_cluster has run; a copy of a
        # branch from before it doesn't, nor does a database made before this controller's first pass.
        self._run(STATS_SQL + MONITOR_SQL, dbname=name)

    def harden_cluster(self) -> list[str]:
        """Every database on the server that isn't a branch: no CONNECT or TEMPORARY for PUBLIC
        (the owner, the superuser, CLUSTER_CONNECT's roles on `postgres` and APP_CONNECT's on `app` keep
        theirs), and the
        statistics privileges of STATS_SQL. template0 accepts no connections and is left alone."""
        from psycopg import sql

        lock = "SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext('cp-platform-harden'));\n"
        dbs = [r[0] for r in self._run(
            "SELECT datname FROM pg_catalog.pg_database WHERE datallowconn AND datname <> 'template0' "
            "AND datname !~ '^b_[0-9a-f]+$' ORDER BY 1", fetch=True)]
        stmts = [sql.SQL("REVOKE CONNECT, TEMPORARY ON DATABASE {} FROM PUBLIC").format(sql.Identifier(d))
                 for d in dbs]
        if "postgres" in dbs:
            keep = [r[0] for r in self._run("SELECT rolname FROM pg_catalog.pg_roles WHERE rolname = ANY(%s)",
                                            (list(CLUSTER_CONNECT),), fetch=True)]
            stmts += [sql.SQL("GRANT CONNECT ON DATABASE postgres TO {}").format(sql.Identifier(r))
                      for r in sorted(keep)]
        if APP_DATABASE in dbs:
            keep = [r[0] for r in self._run("SELECT rolname FROM pg_catalog.pg_roles WHERE rolname = ANY(%s)",
                                            (list(APP_CONNECT),), fetch=True)]
            stmts += [sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(APP_DATABASE),
                                                                           sql.Identifier(r)) for r in sorted(keep)]
        if stmts:
            self._run(sql.SQL(lock) + sql.SQL(";\n").join(stmts))
        for d in dbs:
            self._run(lock + STATS_SQL, dbname=d)
        return dbs

    def install_vector(self, name: str, max_dimensions: int) -> None:
        """pgvector in a branch database, with the plan's dimension limit enforced on DDL. The
        extension lives in public, so branches (CREATE DATABASE ... TEMPLATE), dumps and restores
        carry it with no other setup. It isn't a trusted extension: only the platform installs it."""
        try:
            self._run("CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA public", dbname=name)
        except Exception as exc:
            if "vector" in str(exc) and ("not available" in str(exc) or "could not open" in str(exc)):
                raise RuntimeError("pgvector isn't installed on this Postgres server") from None
            raise
        self._run(VECTOR_SQL, dbname=name)
        self._run("DELETE FROM _cp_vector.settings", dbname=name)
        self._run("INSERT INTO _cp_vector.settings (max_dimensions) VALUES (%s)", (max_dimensions,), dbname=name)
        self._ensure_vector_trigger(name)

    def _ensure_vector_trigger(self, name: str) -> None:
        if not self._run("SELECT 1 FROM pg_event_trigger WHERE evtname = '_cp_vector_dims'", dbname=name, fetch=True):
            self._run("CREATE EVENT TRIGGER _cp_vector_dims ON ddl_command_end WHEN TAG IN ('CREATE TABLE', "
                      "'ALTER TABLE', 'CREATE TABLE AS', 'SELECT INTO', 'CREATE MATERIALIZED VIEW') "
                      "EXECUTE FUNCTION _cp_vector.check_dimensions()", dbname=name)

    def remove_vector(self, name: str) -> None:
        """Disable: vector columns and their indexes go with the extension (the engine's
        data_retention_on_disable says so before anyone confirms)."""
        self._run("DROP EVENT TRIGGER IF EXISTS _cp_vector_dims", dbname=name)
        self._run("DROP SCHEMA IF EXISTS _cp_vector CASCADE", dbname=name)
        self._run("DROP EXTENSION IF EXISTS vector CASCADE", dbname=name)

    def drop_database(self, name: str) -> None:
        """DROP DATABASE ... WITH (FORCE). Its owner (the tenant) may have marked it a template,
        which DROP refuses even forced, or closed it to connections (TM-ENGINE-5): both are put back
        first, by the superuser."""
        from psycopg import sql

        found = self._run("SELECT datistemplate OR NOT datallowconn, datconnlimit = -2 FROM pg_catalog.pg_database "
                          "WHERE datname = %s", (name,), fetch=True)
        if found:
            d = sql.Identifier(name)
            flagged, invalid = found[0]
            if flagged and not invalid:  # an invalid database (a DROP that died half-way) can only be dropped
                self._run(sql.SQL("ALTER DATABASE {} WITH IS_TEMPLATE false ALLOW_CONNECTIONS true").format(d))
            self._run(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(d))

    def ensure_endpoint_role(self, role, password, database, owner, read_only) -> None:
        from psycopg import sql

        verb = "ALTER" if self._exists("SELECT 1 FROM pg_roles WHERE rolname = %s", role) else "CREATE"
        self._run(sql.SQL(verb + " ROLE {} LOGIN PASSWORD {}").format(sql.Identifier(role), sql.Literal(password)))
        self._run(f'GRANT CONNECT ON DATABASE "{database}" TO "{role}"')
        if read_only:
            self._grant_reads(role, database, owner)
            self._run(f'ALTER ROLE "{role}" SET default_transaction_read_only = on')
        else:
            self._run(f'GRANT "{owner}" TO "{role}"')
            self._run(f'ALTER ROLE "{role}" IN DATABASE "{database}" SET role = "{owner}"')
        # Query-ready, not merely created (CX-04).
        import psycopg

        with psycopg.connect(host=self.host, port=self.port, dbname=database, user=role, password=password,
                             **self._tls()) as c:
            c.execute("SELECT 1")

    def regrant(self, role: str, database: str, owner: str, read_only: bool) -> None:
        """Grants that lived on a dropped database, put back on its restored copy."""
        if not self._exists("SELECT 1 FROM pg_roles WHERE rolname = %s", role):
            return
        self._run(f'GRANT CONNECT ON DATABASE "{database}" TO "{role}"')
        if read_only:
            self._grant_reads(role, database, owner)
        else:
            self._run(f'ALTER ROLE "{role}" IN DATABASE "{database}" SET role = "{owner}"')

    def _grant_reads(self, role: str, database: str, owner: str) -> None:
        """A read-only endpoint reads its own database and nothing else. `pg_read_all_data` would
        cover every database on the server that lets PUBLIC connect (the server's `postgres`
        database, or a control plane store sharing the server), so reads are granted here, in this
        database only: what the owner has now, and what it creates later. The point-in-time journal
        is not the customer's to read."""
        self._run(f'REVOKE pg_read_all_data FROM "{role}"')  # endpoints created before this change
        self._run(f"""
DO $$
DECLARE s text;
BEGIN
  FOR s IN SELECT n.nspname FROM pg_catalog.pg_namespace n
           WHERE n.nspname NOT LIKE 'pg\\_%' AND n.nspname NOT IN ('information_schema', '_cp_pitr', '_cp_vector') LOOP
    EXECUTE pg_catalog.format('GRANT USAGE ON SCHEMA %I TO %I', s, '{role}');
    EXECUTE pg_catalog.format('GRANT SELECT ON ALL TABLES IN SCHEMA %I TO %I', s, '{role}');
    EXECUTE pg_catalog.format('GRANT SELECT ON ALL SEQUENCES IN SCHEMA %I TO %I', s, '{role}');
  END LOOP;
END $$""", dbname=database)
        for what, priv in (("TABLES", "SELECT"), ("SEQUENCES", "SELECT"), ("SCHEMAS", "USAGE")):
            self._run(f'ALTER DEFAULT PRIVILEGES FOR ROLE "{owner}" GRANT {priv} ON {what} TO "{role}"',
                      dbname=database)
        # set_config isn't PUBLIC's in a Strata project's database (strata/auth_schema.py CLAIMS_SQL);
        # a read-only login keeps it (pg_dump and drivers call it).
        self._run(f'GRANT EXECUTE ON FUNCTION pg_catalog.set_config(text, text, boolean) TO "{role}"', dbname=database)
        self._exclude_secrets(role, database, owner)

    def _exclude_secrets(self, role: str, database: str, owner: str) -> None:
        """A read-only endpoint reads the auth and storage schemas exactly as the project's read-only
        tools' role (`<owner>_readonly`, strata/dataplane.py BOOTSTRAP_SQL and the auth modules'
        REVOKEs) does: not password hashes, refresh tokens, one-time codes, SAML or OAuth secrets.
        That role's privileges are the list: a table it can't read is revoked here too, with the
        columns it may read granted back. A database without that role (no Strata project) has no
        such tables. Re-applied on every harden pass, so tables added later are covered too."""
        self._run(EXCLUDE_SECRETS_SQL.format(role=role, ro=f"{owner}_readonly"), dbname=database,
                  timeouts=HARDEN_TIMEOUTS)

    def _regrant_read_only(self, database: str) -> bool:
        """_exclude_secrets for every read-only endpoint of this database (TM-DATAPLANE-15): an endpoint
        login (e_*) with CONNECT here and read-only transactions by default. True when there was one."""
        found = self._run(
            "SELECT r.rolname, pg_catalog.pg_get_userbyid(d.datdba) FROM pg_catalog.pg_database d, "
            "pg_catalog.aclexplode(d.datacl) a JOIN pg_catalog.pg_roles r ON r.oid OPERATOR(pg_catalog.=) a.grantee "
            "WHERE d.datname = %s AND a.privilege_type = 'CONNECT' AND r.rolname LIKE 'e\\_%%' "
            "AND 'default_transaction_read_only=on' = ANY(coalesce(r.rolconfig, '{}'))", (database,), fetch=True)
        for role, owner in found or []:
            self._exclude_secrets(role, database, owner)
        return False  # idempotent: nothing to report as a change

    def roles_with_prefix(self, prefix: str) -> list[str]:
        like = prefix.replace("\\", "\\\\").replace("_", "\\_").replace("%", "\\%") + "%"
        return [r[0] for r in self._run("SELECT rolname FROM pg_roles WHERE rolname LIKE %s", (like,), fetch=True)]

    def disarm_role(self, role: str) -> bool:
        """Make `role` unusable at once, before anything that could fail or wait: no LOGIN, no
        password, no membership in any role, no role settings, no privilege on any database, and
        its sessions ended. False when there is no such role."""
        from psycopg import sql

        found = self._run("SELECT oid FROM pg_catalog.pg_roles WHERE rolname = %s", (role,), fetch=True)
        if not found:
            return False
        oid, r = found[0][0], sql.Identifier(role)
        self._run(sql.SQL("ALTER ROLE {} NOLOGIN PASSWORD NULL").format(r))
        for granted, grantor in self._run(
                "SELECT g.rolname, b.rolname FROM pg_catalog.pg_auth_members m "
                "JOIN pg_catalog.pg_roles g ON g.oid OPERATOR(pg_catalog.=) m.roleid "
                "JOIN pg_catalog.pg_roles b ON b.oid OPERATOR(pg_catalog.=) m.grantor "
                "WHERE m.member OPERATOR(pg_catalog.=) %s", (oid,), fetch=True):
            self._run(sql.SQL("REVOKE {} FROM {} GRANTED BY {} CASCADE").format(
                sql.Identifier(granted), r, sql.Identifier(grantor)))
        self._run(sql.SQL("ALTER ROLE {} RESET ALL").format(r))
        for (d,) in self._run("SELECT d.datname FROM pg_catalog.pg_db_role_setting s "
                              "JOIN pg_catalog.pg_database d ON d.oid OPERATOR(pg_catalog.=) s.setdatabase "
                              "WHERE s.setrole OPERATOR(pg_catalog.=) %s", (oid,), fetch=True):
            self._run(sql.SQL("ALTER ROLE {} IN DATABASE {} RESET ALL").format(r, sql.Identifier(d)))
        self._revoke_databases(role)
        self._run("SELECT pg_catalog.pg_terminate_backend(pid) FROM pg_catalog.pg_stat_activity "
                  "WHERE usesysid OPERATOR(pg_catalog.=) %s", (oid,))
        return True

    def _revoke_databases(self, role: str) -> None:
        from psycopg import sql

        rows = self._run(
            "SELECT d.datname FROM pg_catalog.pg_database d, pg_catalog.aclexplode(d.datacl) a "
            "WHERE a.grantee OPERATOR(pg_catalog.=) (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = %s)",
            (role,), fetch=True)
        for other in sorted({r[0] for r in rows}):
            self._run(sql.SQL("REVOKE ALL ON DATABASE {} FROM {}").format(sql.Identifier(other), sql.Identifier(role)))

    def _role_databases(self, role: str, own: str | None) -> list[str]:
        """The databases holding something of `role`'s: its own first, then every one pg_shdepend
        names. A branch's database is copied from its parent's (CREATE DATABASE ... TEMPLATE),
        grants included, and any tenant may name any role in a grant, a default privilege or a
        policy in its own database: either way the DROP ROLE fails ("some objects depend on it")
        until each of those databases is cleared. A database its owner closed to connections
        (ALLOW_CONNECTIONS false) is included: _clear_role_in opens it for the time it takes
        (TM-ENGINE-5). template0 never holds a tenant's grant."""
        rows = self._run(
            "SELECT DISTINCT d.datname FROM pg_catalog.pg_shdepend s "
            "JOIN pg_catalog.pg_database d ON d.oid OPERATOR(pg_catalog.=) s.dbid "
            "WHERE s.refclassid OPERATOR(pg_catalog.=) 'pg_catalog.pg_authid'::pg_catalog.regclass "
            "AND s.refobjid OPERATOR(pg_catalog.=) (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = %s) "
            "AND d.datname <> 'template0' ORDER BY 1", (role,), fetch=True)
        out = [own] if own and self.database_exists(own) else []
        return out + [d for (d,) in rows if d not in out]

    def _clear_role_in(self, database: str, role: str, reassign_to: str | None) -> None:
        from psycopg import sql

        closed = self._run("SELECT NOT datallowconn FROM pg_catalog.pg_database WHERE datname = %s",
                           (database,), fetch=True) == [(True,)]
        if not closed:
            return self._clear_role(database, role, reassign_to)
        d = sql.Identifier(database)
        self._run(sql.SQL("ALTER DATABASE {} WITH ALLOW_CONNECTIONS true").format(d))
        try:
            self._clear_role(database, role, reassign_to)
        finally:
            self._run(sql.SQL("ALTER DATABASE {} WITH ALLOW_CONNECTIONS false").format(d))

    def _clear_role(self, database: str, role: str, reassign_to: str | None) -> None:
        """REASSIGN (in a database `reassign_to` owns) and DROP OWNED, in bounded time: each try has
        TEARDOWN_TIMEOUTS; when it can't get its locks, the sessions holding locks on the objects it
        must change (tables granted to the role, with a policy naming it, or owned by it) are ended
        and it tries once more. Those sessions are the database's own, on objects that name a role
        being removed."""
        import psycopg
        from psycopg import sql

        r = sql.Identifier(role)
        stmt = sql.SQL("DROP OWNED BY {}").format(r)
        if reassign_to and self._run("SELECT pg_catalog.pg_get_userbyid(datdba) FROM pg_catalog.pg_database "
                                     "WHERE datname = %s", (database,), fetch=True) == [(reassign_to,)]:
            stmt = sql.SQL("REASSIGN OWNED BY {} TO {}; ").format(r, sql.Identifier(reassign_to)) + stmt
        try:
            self._run(stmt, dbname=database, timeouts=TEARDOWN_TIMEOUTS)
            return
        except (psycopg.errors.LockNotAvailable, psycopg.errors.QueryCanceled):
            pass
        ended = self._run(END_LOCKERS_SQL, (role,), dbname=database, fetch=True, timeouts=TEARDOWN_TIMEOUTS)
        import logging

        logging.getLogger("control_plane.mercury").warning(
            "removing role %s: ended %d session(s) in %s holding locks on objects that name it",
            role, len(ended or []), database)
        self._run(stmt, dbname=database, timeouts=TEARDOWN_TIMEOUTS)

    def drop_role(self, role: str, database: str | None = None, reassign_to: str | None = None) -> None:
        """Remove a role: first made unusable (disarm_role), then what it owns or is granted in
        every database is reassigned (to `reassign_to`, where that role owns the database) or
        dropped, in bounded time each (_clear_role_in), then DROP ROLE. Settings a tenant put on its
        own database don't reach these sessions (PLATFORM_SESSION). A failure after the role was
        disarmed raises RoleNotDropped: the role stays unusable and dropping it again finishes."""
        import psycopg
        from psycopg import sql

        if not self.disarm_role(role):
            return
        try:
            for attempt in range(3):
                for d in self._role_databases(role, database):
                    self._clear_role_in(d, role, reassign_to)
                self._revoke_databases(role)
                try:
                    self._run(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(role)),
                              timeouts=TEARDOWN_TIMEOUTS)
                    return
                except psycopg.errors.DependentObjectsStillExist:
                    if attempt == 2:  # someone keeps granting it things: the next pass tries again
                        raise
                except (psycopg.errors.LockNotAvailable, psycopg.errors.QueryCanceled):
                    # A session anywhere on the engine holds a lock on the role itself: an
                    # uncommitted GRANT ... TO it, ALTER DEFAULT PRIVILEGES or CREATE POLICY naming
                    # it (TM-ENGINE-3). Not in pg_shdepend until it commits; ended here, then the
                    # next attempt drops the role.
                    ended = self._run(END_ROLE_LOCKERS_SQL, (role,), fetch=True, timeouts=TEARDOWN_TIMEOUTS)
                    import logging

                    logging.getLogger("control_plane.mercury").warning(
                        "removing role %s: ended %d session(s) holding a lock on it", role, len(ended or []))
                    if attempt == 2:
                        raise
        except Exception as exc:
            why = str(exc).strip().splitlines()[0] if str(exc).strip() else type(exc).__name__
            raise RoleNotDropped(f"role {role} can no longer sign in, but dropping it failed: {why}") from exc

    def set_login(self, role: str, on: bool) -> None:
        self._run(f'ALTER ROLE "{role}" {"LOGIN" if on else "NOLOGIN"}')
        if not on:
            self._run("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = %s", (role,))

    def set_password(self, role: str, password: str) -> None:
        from psycopg import sql

        self._run(sql.SQL("ALTER ROLE {} PASSWORD {}").format(sql.Identifier(role), sql.Literal(password)))
        self._run("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = %s", (role,))

    def role_state(self, role: str) -> tuple[bool, bool]:
        rows = self._run("SELECT rolcanlogin FROM pg_roles WHERE rolname = %s", (role,), fetch=True)
        return (bool(rows), bool(rows and rows[0][0]))

    def connections(self, role: str) -> int:
        return self._run("SELECT count(*) FROM pg_stat_activity WHERE usename = %s", (role,), fetch=True)[0][0]

    def size(self, name: str) -> int:
        if not self.database_exists(name):
            return 0
        return int(self._run("SELECT pg_database_size(%s)", (name,), fetch=True)[0][0])

    def connection_info(self, database: str, role: str) -> dict:
        info = {"driver": "postgres", "host": self.public_host, "port": self.public_port, "database": database,
                "user": role}
        if self.sslmode:
            info["sslmode"] = self.sslmode  # CMP-01: customer connections are encrypted too
        return info

    def dump(self, name: str) -> bytes:
        return self.dump_point(name)[0]

    def dump_point(self, name: str) -> tuple[bytes, dict | None]:
        """pg_dump from an exported snapshot, recording that snapshot, so a restore knows exactly
        which journal entries the dump already contains. The journal itself is not dumped."""
        import secrets as _secrets

        import psycopg

        # Both sessions (this one, which holds the snapshot while pg_dump runs, and pg_dump's) are the
        # platform's in the tenant's database: its settings pinned (PLATFORM_SESSION). The dump runs
        # inline in the controller's pass, so it is bounded (TM-ENGINE-9): pg_dump waits at most
        # DUMP_LOCK_WAIT for each table's lock (it resets lock_timeout itself, so PGOPTIONS alone
        # would not do), and the whole dump step_seconds(size, DUMP_MIN_S); then its sessions are
        # ended and the step fails, retryable.
        limit = step_seconds(self.size(name), DUMP_MIN_S)
        bounded = (PLATFORM_TIMEOUTS[0], f"{limit}s", f"{limit}s")
        app = f"cp-dump-{_secrets.token_hex(6)}"
        env = {**os.environ, **_pg_env(self.url), "PGOPTIONS": self.options(True, bounded), "PGAPPNAME": app}
        with psycopg.connect(_with_db(self.url, name), options=self.options(True, bounded),
                             application_name=app) as conn:
            conn.isolation_level = psycopg.IsolationLevel.REPEATABLE_READ
            snap = conn.execute("SELECT pg_export_snapshot()").fetchone()[0]
            current, at = conn.execute("SELECT pg_current_snapshot()::text, clock_timestamp()").fetchone()
            has = conn.execute("SELECT to_regclass('_cp_pitr.journal') IS NOT NULL").fetchone()[0]
            journaling = bool(has and conn.execute(
                "SELECT coalesce((SELECT enabled FROM _cp_pitr.settings LIMIT 1), false)").fetchone()[0])
            try:
                # nosemgrep: dangerous-subprocess-use-audit -- argument list, no shell: the platform's pg_dump on a database and snapshot the platform named
                out = subprocess.run([str(self.bin / "pg_dump"), "-Fc", "--no-owner", "--no-privileges",
                                      f"--lock-wait-timeout={DUMP_LOCK_WAIT}", f"--snapshot={snap}",
                                      "--exclude-schema=_cp_pitr", "--exclude-schema=_cp_monitor", "-d", name],
                                     env=env, capture_output=True, timeout=limit)
            except subprocess.TimeoutExpired:
                self._end_sessions("application_name", app)
                raise _timed_out("the database's backup", limit) from None
            conn.rollback()
        if out.returncode != 0:
            err = out.stderr.decode("utf-8", "replace")
            if "lock" in err.lower():
                from .. import errors

                raise errors.StepError(
                    f"a session in the database held a lock on a table for more than {DUMP_LOCK_WAIT}, so the "
                    "backup could not start; it will be retried", failure_class="timeout",
                    next_step="End long transactions that lock tables (LOCK TABLE, ALTER TABLE); the backup "
                              "is retried automatically.")
            raise RuntimeError(f"pg_dump failed: {err.strip()[-500:]}")
        return out.stdout, {"journaling": journaling, "snapshot": current, "at": at.isoformat()}

    def _end_sessions(self, column: str, value: str) -> None:
        """End every session whose `column` (usename or application_name) is `value`: a platform
        step that ran out of time (step_seconds) or a temporary login being removed."""
        if column not in ("usename", "application_name"):
            raise ValueError(column)
        # nosemgrep: sqlalchemy-execute-raw-query, formatted-sql-query -- `column` is one of two constant names; the value is bound
        self._run(f"SELECT pg_catalog.pg_terminate_backend(pid) FROM pg_catalog.pg_stat_activity "
                  f"WHERE {column} OPERATOR(pg_catalog.=) %s AND pid OPERATOR(pg_catalog.<>) pg_catalog.pg_backend_pid()",
                  (value,))

    @contextlib.contextmanager
    def _deadline(self, user: str, seconds: int):
        """Bound everything `user` (a temporary login, _owner_login) runs to `seconds` in all: its
        sessions are ended when the time is up, whatever the tenant's SQL did to its own timeouts
        (statement_timeout is a user setting: replayed code can SET it to 0). Yields a dict whose
        "expired" says whether that happened."""
        state = {"expired": False}

        def expire():
            state["expired"] = True
            try:
                self._end_sessions("usename", user)
            except Exception:  # noqa: BLE001 - the subprocess timeout still bounds pg_restore
                import logging

                logging.getLogger("control_plane.mercury").warning("could not end %s's sessions", user, exc_info=True)

        timer = threading.Timer(seconds, expire)
        timer.daemon = True
        timer.start()
        try:
            yield state
        finally:
            timer.cancel()

    def _login_options(self, seconds: int, replica: bool = False) -> str:
        """libpq `options` for a temporary login's session: its own statements bounded (the tenant's
        code can lift these; _deadline can't be lifted), and, for replica mode, the one superuser
        setting the platform needs, which the login may set only while it connects (_owner_login)."""
        pins = {"statement_timeout": f"{seconds}s", "lock_timeout": PLATFORM_TIMEOUTS[0],
                "idle_in_transaction_session_timeout": f"{seconds}s"}
        if replica:
            pins["session_replication_role"] = "replica"
        return " ".join(f"-c {k}={_option_value(v)}" for k, v in pins.items())

    @contextlib.contextmanager
    def _owner_login(self, owner: str, database: str):
        """A temporary login role that is only a member of `owner`, for running customer-controlled
        SQL (a dump, journaled statements) in `database`. A superuser session with SET ROLE would
        not do: the customer's code could RESET ROLE back to the superuser. Yields (user, password).

        The customer's code runs as this login and may change it: its own password (ALTER ROLE
        CURRENT_USER), CONNECT on another of the owner's databases, grants to it anywhere. It is
        therefore removed by drop_role, which makes it unusable first (no LOGIN, no password, no
        memberships, no CONNECT anywhere, its sessions ended) and then clears every database
        (TM-PITR-2). It holds no privilege on any superuser parameter (TM-PITR-1)."""
        import logging
        import secrets as _secrets

        from psycopg import sql

        tmp, pw = f"r_{_secrets.token_hex(8)}", _secrets.token_urlsafe(24)
        self._run(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {} IN ROLE {}").format(
            sql.Identifier(tmp), sql.Literal(pw), sql.Identifier(owner)))
        try:
            # Rebuilding indexes and constraints needs room the tenant's own sessions don't get
            # (TEMP_FILE_LIMITS); still bounded, and not a value the login can change.
            self._run(sql.SQL("ALTER ROLE {} SET temp_file_limit = {}").format(
                sql.Identifier(tmp), sql.Literal(RESTORE_TEMP_FILE_LIMIT)))
            self._run(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(database),
                                                                            sql.Identifier(tmp)))
            yield tmp, pw
        finally:
            try:
                self.drop_role(tmp, database if self.database_exists(database) else None, reassign_to=owner)
            except RoleNotDropped:  # unusable already (disarm_role); the role stays, harmless
                logging.getLogger("control_plane.mercury").warning("temporary login %s could not be dropped", tmp,
                                                                   exc_info=True)

    def restore(self, name: str, owner: str, data: bytes) -> None:
        """`data` (a pg_dump of a branch) into a new database `name`, replacing one that is there.
        Bounded (TM-ENGINE-10): pg_restore and its session get step_seconds of the dump's size."""
        keep = self._db_setting(name, "temp_file_limit") if self.database_exists(name) else None
        self.drop_database(name)
        self._run(f'CREATE DATABASE "{name}" OWNER "{owner}"')
        self._run(f'ALTER SCHEMA public OWNER TO "{owner}"', dbname=name)
        self._run(f'REVOKE ALL ON DATABASE "{name}" FROM PUBLIC')
        self.set_temp_file_limit(name, keep or TEMP_FILE_LIMITS["free"])
        self._run(STATS_SQL + MONITOR_SQL, dbname=name)
        # The dump's tables carry journal triggers; their function must exist before they do.
        # Journaling stays off until the control plane turns it on for this branch.
        self.install_pitr(name, enabled=False, fresh=True)
        env = {**os.environ, **_pg_env(self.url)}
        # A custom-format dump is compressed: the database it makes is several times its size.
        limit = step_seconds(len(data) * 4, RESTORE_MIN_S)
        with tempfile.TemporaryDirectory() as tmp, self._owner_login(owner, name) as (user, pw), \
                self._deadline(user, limit) as deadline:
            dump, listing = Path(tmp) / "data.dump", Path(tmp) / "list.txt"
            dump.write_bytes(data)
            # nosemgrep: dangerous-subprocess-use-audit -- argument list, no shell: pg_restore -l on a dump file in a private temporary directory
            toc = subprocess.run([str(self.bin / "pg_restore"), "-l", str(dump)], env=env, capture_output=True,
                                 text=True, check=True, timeout=limit).stdout
            # Event triggers are the platform's, created by install_pitr; never from a dump. Nor are
            # the journal's row triggers: the owner restoring the dump may not execute
            # _cp_pitr.capture(), and attach_all() below puts them back on every table. Nor is the
            # platform's _cp_monitor (made above; dumps from before it was excluded carry it).
            listing.write_text("\n".join(line for line in toc.splitlines()
                                         if "EVENT TRIGGER" not in line
                                         and not (" TRIGGER " in line and " _cp_pitr_" in line)
                                         and " _cp_monitor " not in line))
            # The dump is the customer's: its CHECK constraints, defaults and the like run their
            # functions while rows load. pg_restore therefore logs in as a role that can never be
            # more than the owner; a superuser session with --role could be RESET by that code.
            # pg_restore resets statement_timeout itself, and the customer's code may too: the
            # deadline ends the login's sessions, the subprocess timeout ends pg_restore.
            try:
                # nosemgrep: dangerous-subprocess-use-audit -- argument list, no shell: pg_restore logs in as a role that can be no more than the owner
                out = subprocess.run([str(self.bin / "pg_restore"), "--no-owner", "--no-privileges",
                                      f"--role={owner}", "-L", str(listing), "-d", name, str(dump)],
                                     env={**env, "PGUSER": user, "PGPASSWORD": pw,
                                          "PGOPTIONS": self._login_options(limit)},
                                     capture_output=True, text=True, timeout=limit)
            except subprocess.TimeoutExpired:
                deadline["expired"] = True
                self._end_sessions("usename", user)
                raise _timed_out("restoring the database", limit, retryable=False) from None
        if deadline["expired"]:
            raise _timed_out("restoring the database", limit, retryable=False)
        if not restore_succeeded(out.returncode, out.stderr):
            raise RuntimeError(f"pg_restore failed: {out.stderr.strip()[-500:]}")
        self._run("SELECT _cp_pitr.attach_all()", dbname=name)
        self.reset_settings(name)

    def replay(self, source: str, target: str, owner: str, point: dict, until: datetime) -> int:
        """Apply, in order, the journal entries of every transaction the base dump did not see and
        whose last change is at or before `until`.

        A schema change is journaled as the client statement that made it (current_query(): the
        whole simple-query string, DO block or CALL), and replay executes that statement again. Its
        re-execution makes the row changes that statement made, so the row entries recorded by the
        same client statement (same backend and statement_timestamp(), see journal.stmt_at) are not
        applied again; the statement runs at the place of its first entry. Row entries of other
        statements, in the same transaction or not, are applied as usual.

        Two sessions of the temporary login (_owner_login): row entries are applied in replica mode
        (the target's triggers and foreign-key actions stay quiet: their effects are journaled
        already), set while that session connects, the one moment the login may set it; schema
        changes run in a second session, in origin mode. The login can't set the parameter at any
        moment the customer's code runs (TM-PITR-1). Each schema change commits the row entries
        before it, and is committed itself: a failed replay leaves a partly replayed branch, which
        the operation's retry restores again from the backup. Bounded (TM-ENGINE-10):
        step_seconds(the source's size, REPLAY_MIN_S) for everything the login runs."""
        import psycopg
        from psycopg import sql

        rows = self._run(
            """SELECT j.seq, j.tbl, j.op, j.old_row::text, j.new_row::text, j.stmt, j.pid, j.stmt_at
                 FROM _cp_pitr.journal j
                 JOIN (SELECT xid FROM _cp_pitr.journal
                        WHERE NOT pg_visible_in_snapshot(xid, %s::pg_snapshot)
                        GROUP BY xid HAVING max(at) <= %s) t USING (xid)
                ORDER BY j.seq""", (point["snapshot"], until), dbname=source, fetch=True)
        kept = self._db_setting(source, "temp_file_limit")
        if kept:
            self.set_temp_file_limit(target, kept)  # the source's plan limit, on its restored copy
        if not rows:
            return 0
        # Where each sequence stands in the source now: at least where it stood at `until`.
        sequences = self._run(
            "SELECT pg_catalog.format('%I.%I', s.schemaname, s.sequencename), s.last_value "
            "FROM pg_catalog.pg_sequences s WHERE s.last_value IS NOT NULL AND NOT s.cycle "
            "AND s.schemaname NOT IN ('pg_catalog', 'information_schema', '_cp_pitr', '_cp_vector', '_cp_monitor')",
            dbname=source, fetch=True)
        # The client statements that changed the schema: statement key -> the statement.
        ddl: dict = {}
        for _seq, _tbl, op, _old, _new, stmt, pid, stmt_at in rows:
            if op == "X" and pid is not None and stmt_at is not None:
                ddl.setdefault((pid, stmt_at), stmt)
        major = int(self._run("SHOW server_version_num", fetch=True)[0][0]) // 10000
        replica = major >= 15  # GRANT SET ON PARAMETER
        limit = step_seconds(self.size(source), REPLAY_MIN_S)
        # Customer statements are replayed in sessions that can never be more than the branch's
        # owner (see _owner_login).
        with self._owner_login(owner, target) as (tmp, pw), self._deadline(tmp, limit) as deadline:
            def connect(rep: bool):
                return psycopg.connect(host=self.host, port=self.port, dbname=target, user=tmp, password=pw,
                                       options=self._login_options(limit, replica=rep), **self._tls())

            p = sql.Identifier(tmp)
            try:
                with contextlib.ExitStack() as stack:
                    if replica:
                        self._run(sql.SQL("GRANT SET ON PARAMETER session_replication_role TO {}").format(p))
                        try:
                            rows_conn = stack.enter_context(connect(True))
                        finally:
                            self._run(sql.SQL("REVOKE SET ON PARAMETER session_replication_role FROM {}").format(p))
                        ddl_conn = stack.enter_context(connect(False))
                    else:
                        rows_conn = ddl_conn = stack.enter_context(connect(False))
                    self._replay_rows(rows, ddl, sequences, rows_conn, ddl_conn, owner)
            except (psycopg.Error, OSError):
                if deadline["expired"]:
                    raise _timed_out("replaying the database's changes", limit, retryable=False) from None
                raise
            if deadline["expired"]:
                raise _timed_out("replaying the database's changes", limit, retryable=False)
        self._run("SELECT _cp_pitr.attach_all()", dbname=target)
        self.reset_settings(target)
        return len(rows)

    @staticmethod
    def _replay_rows(rows, ddl, sequences, rows_conn, ddl_conn, owner) -> None:
        from psycopg import sql

        set_role = sql.SQL("SET ROLE {}").format(sql.Identifier(owner))
        for c in {id(rows_conn): rows_conn, id(ddl_conn): ddl_conn}.values():
            # nosemgrep: sqlalchemy-execute-raw-query -- psycopg sql.SQL with sql.Identifier: the owner's role, quoted by psycopg
            c.execute(set_role)
        done: set = set()
        columns: dict = {}
        for _seq, tbl, op, old, new, stmt, pid, stmt_at in rows:
            key = (pid, stmt_at)
            if key in ddl:
                # A statement that changed the schema: run once, where it first shows; the row
                # changes it made come from running it, with the triggers and foreign-key actions it
                # fired then (so in the origin-mode session), and are not applied again.
                if key not in done:
                    if ddl_conn is not rows_conn:
                        rows_conn.commit()  # the rows before it, visible to it
                    ddl_conn.execute(ddl[key])
                    ddl_conn.commit()
                    done.add(key)
                    columns.clear()
                continue
            if op == "X":  # journaled before entries named their statement
                rows_conn.execute(stmt)
                columns.clear()
                continue
            rel = sql.SQL(tbl)  # quoted by format('%I.%I') in the platform-owned trigger
            if op in ("U", "D"):
                # x.*, the whole row: a bare x would be a column of that name, if the table has one.
                # nosemgrep: sqlalchemy-execute-raw-query -- table name as the platform's journal trigger quoted it (format('%I.%I')), in a session that can be no more than the owner; the row is a bound parameter
                rows_conn.execute(sql.SQL("DELETE FROM {t} WHERE ctid = (SELECT ctid FROM {t} x "
                                          "WHERE to_jsonb(x.*) = %s::jsonb LIMIT 1)").format(t=rel), (old,))
            if op in ("I", "U"):
                if tbl not in columns:
                    # Generated columns are computed again, never inserted.
                    columns[tbl] = [sql.Identifier(a) for (a,) in rows_conn.execute(
                        "SELECT a.attname FROM pg_catalog.pg_attribute a "
                        "WHERE a.attrelid = pg_catalog.to_regclass(%s) AND a.attnum > 0 "
                        "AND NOT a.attisdropped AND a.attgenerated = '' ORDER BY a.attnum",
                        (tbl,)).fetchall()]
                if columns[tbl]:
                    # nosemgrep: sqlalchemy-execute-raw-query -- table name as the platform's journal trigger quoted it, columns as sql.Identifier, the row a bound parameter; the session can be no more than the owner
                    rows_conn.execute(sql.SQL("INSERT INTO {t} ({c}) OVERRIDING SYSTEM VALUE SELECT {c} FROM "
                                              "jsonb_populate_record(NULL::{t}, %s::jsonb)").format(
                                                  t=rel, c=sql.SQL(", ").join(columns[tbl])), (new,))
                else:  # a table without columns
                    # nosemgrep: sqlalchemy-execute-raw-query -- table name as the platform's journal trigger quoted it (format('%I.%I')), in a session that can be no more than the owner
                    rows_conn.execute(sql.SQL("INSERT INTO {t} DEFAULT VALUES").format(t=rel))
            if op == "T":
                # nosemgrep: sqlalchemy-execute-raw-query -- table name as the platform's journal trigger quoted it (format('%I.%I')), in a session that can be no more than the owner
                rows_conn.execute(sql.SQL("DELETE FROM {t}").format(t=rel))
        # Sequences never go back: each continues after the furthest of where it stands in the
        # restored base, where it stands in the source now (at least where it stood at `until`), and
        # the highest value its column holds.
        for name, value in sequences:
            rows_conn.execute(ADVANCE_SEQUENCE_SQL, {"name": name, "value": value})
        rows_conn.execute(SYNC_SEQUENCES_SQL)
        rows_conn.commit()
        if ddl_conn is not rows_conn:
            ddl_conn.commit()


# The change journal (DAT-02). Installed by the admin role.
#
# These functions live in a database whose owner is a tenant, so everything in them is written to
# be safe against that tenant (TM-DATAPLANE-1):
# - `SET search_path = pg_catalog, pg_temp`: pg_temp listed explicitly, and last. Left out, it is
#   searched FIRST for relations, and a tenant's TEMP VIEW named pg_roles / pg_class would be read
#   by a function running as the superuser, calling the tenant's own functions as the superuser.
# - every catalog relation and function is schema-qualified as well;
# - no PUBLIC EXECUTE: triggers and event triggers fire without it, and nobody else needs to call
#   them (the platform calls attach_all as the superuser);
# - the row trigger evaluates to_jsonb(OLD/NEW), which calls any cast to json the tenant defines on
#   their own types (an enum, a range...). It therefore runs as PITR_ROLE, a NOLOGIN role that can
#   only append to the journal and read its settings, never as the superuser.
# The event trigger (on_ddl) and attach/attach_all evaluate nothing the tenant defines: they read
# catalogs and create triggers on the tenant's tables, which needs the superuser.
# PLATFORM_HARDENING is recorded on the schema; harden() re-applies these definitions to databases
# that carry an older one.
PITR_ROLE = "cp_pitr_journal"
PLATFORM_HARDENING = "cp-platform-functions v3"

# Roles that keep CONNECT on the cluster's `postgres` database once PUBLIC's is revoked
# (harden_cluster), when they exist: PgBouncer's auth_query user (strata/pipelines/endpoint.py,
# which grants it too), CloudNativePG's replication user (pg_rewind connects to `postgres`; physical
# replication itself needs no CONNECT) and its default pooler auth user, and pg_monitor, the
# predefined role metrics exporters are made members of. The superuser needs no grant.
CLUSTER_CONNECT = ("cp_pooler_auth", "streaming_replica", "cnpg_pooler_pgbouncer", "pg_monitor")
# CloudNativePG's metrics exporter runs its queries (deploy/monitoring/cnpg-queries.yaml) in the
# cluster's application database, `app`: pg_monitor (its cnpg_metrics_exporter role) keeps CONNECT
# there too, or every metric the alerts use is missing. Nothing of a tenant's is in `app`.
APP_DATABASE, APP_CONNECT = "app", ("pg_monitor",)

# TM-DATAPLANE-9: pg_stat_database (and its conflicts view) lists every database on the server with
# its sessions, commits, rows written and blocks read: another project's activity. The view's
# privilege is per database, and the pg_stat_get_db_* functions behind it take any database's oid,
# so both are revoked from PUBLIC in each database; pg_read_all_stats (pg_monitor) keeps them for
# monitoring. A project still sees its own database's size (pg_database_size).
# TM-ENGINE-6: the same for every backend on the engine: pg_stat_activity (another project's
# database, login, application name and whether it is writing), pg_locks (its relations and lock
# modes), the views and functions under them, and txid_status()/pg_xact_status() (the commit status
# of any transaction). A project sees its own database's sessions and locks in _cp_monitor
# (MONITOR_SQL).
# TM-ENGINE-7: pg_shdescription (COMMENT ON DATABASE) and pg_db_role_setting (ALTER DATABASE /
# ALTER ROLE ... IN DATABASE ... SET), shared catalogs a database's owner writes and every login
# read: an exfiltration channel between projects. Their own database's settings are in _cp_monitor.
# Privileges on a catalog are per database (each database has its own pg_class), so this runs in
# every database: branches (ensure_database, restore, harden) and the cluster's own (harden_cluster).
STATS_VIEWS = ("pg_stat_database", "pg_stat_database_conflicts", "pg_stat_activity", "pg_locks", "pg_stat_ssl",
               "pg_stat_gssapi", "pg_prepared_xacts", "pg_shdescription")
STATS_VIEWS_RE = "^pg_stat_progress_"
STATS_FUNCS_RE = ("^(pg_stat_get_db_|pg_stat_get_backend_|pg_stat_get_activity$|pg_stat_get_progress_info$"
                  "|pg_lock_status$|pg_blocking_pids$|pg_safe_snapshot_blocking_pids$|txid_status$|pg_xact_status$"
                  "|pg_prepared_xact$)")
_STATS_RELS = ("(c.relname OPERATOR(pg_catalog.=) ANY (ARRAY['" + "', '".join(STATS_VIEWS) + "']) "
               "OR c.relname OPERATOR(pg_catalog.~) '" + STATS_VIEWS_RE + "')")
STATS_SQL = r"""
DO $cp_stats$ DECLARE f regprocedure; v regclass;
BEGIN
    FOR v IN SELECT c.oid::regclass FROM pg_catalog.pg_class c
              WHERE c.relnamespace OPERATOR(pg_catalog.=) 'pg_catalog'::regnamespace AND """ + _STATS_RELS + r""" LOOP
        EXECUTE pg_catalog.format('REVOKE SELECT ON %s FROM PUBLIC', v);
        EXECUTE pg_catalog.format('GRANT SELECT ON %s TO pg_read_all_stats', v);
    END LOOP;
    REVOKE SELECT ON pg_catalog.pg_db_role_setting FROM PUBLIC;
    GRANT SELECT ON pg_catalog.pg_db_role_setting TO pg_read_all_settings;
    FOR f IN SELECT p.oid::regprocedure FROM pg_catalog.pg_proc p
              WHERE p.pronamespace OPERATOR(pg_catalog.=) 'pg_catalog'::regnamespace
                AND p.proname OPERATOR(pg_catalog.~) '""" + STATS_FUNCS_RE + r"""' LOOP
        EXECUTE pg_catalog.format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC', f);
        EXECUTE pg_catalog.format('GRANT EXECUTE ON FUNCTION %s TO pg_read_all_stats', f);
    END LOOP;
END $cp_stats$;
"""
MONITOR_VERSION = "cp-monitor v1"
# True while PUBLIC can still read another database's counters, sessions, locks or shared settings
# here, or the platform's _cp_monitor (MONITOR_SQL) is missing or not current.
STATS_OPEN_SQL = r"""
SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_class c
                WHERE c.relnamespace OPERATOR(pg_catalog.=) 'pg_catalog'::regnamespace AND """ + _STATS_RELS + r"""
                  AND pg_catalog.has_table_privilege('public', c.oid, 'SELECT'))
    OR pg_catalog.has_table_privilege('public', 'pg_catalog.pg_db_role_setting', 'SELECT')
    OR EXISTS (SELECT 1 FROM pg_catalog.pg_proc p
                WHERE p.pronamespace OPERATOR(pg_catalog.=) 'pg_catalog'::regnamespace
                  AND p.proname OPERATOR(pg_catalog.~) '""" + STATS_FUNCS_RE + r"""'
                  AND pg_catalog.has_function_privilege('public', p.oid, 'EXECUTE'))
    OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_namespace n JOIN pg_catalog.pg_roles r ON r.oid OPERATOR(pg_catalog.=) n.nspowner
                    WHERE n.nspname = '_cp_monitor' AND r.rolsuper
                      AND pg_catalog.obj_description(n.oid, 'pg_namespace') = '""" + MONITOR_VERSION + r"""')
"""
# harden() and the controller's pass never wait for the platform's advisory lock: in a tenant's
# database the tenant can take the same key (TM-ENGINE-8). Not free: the script stops here, with
# lock_not_available, and the database is tried again later.
HARDEN_TRY_LOCK = r"""
DO $cp_try$ BEGIN
    IF NOT pg_catalog.pg_try_advisory_xact_lock(pg_catalog.hashtext('cp-platform-harden')) THEN
        RAISE EXCEPTION 'cp-platform-harden is busy in this database' USING ERRCODE = '55P03';
    END IF;
END $cp_try$;
"""

# drop_role, when DROP OWNED couldn't take its locks in time (_clear_role_in): the sessions in this
# database holding (or queued for) locks on the relations that name the role being removed: granted
# to it, owned by it, or carrying a policy for it. Ended, so the next try gets its locks.
END_LOCKERS_SQL = r"""
WITH me AS (SELECT oid FROM pg_catalog.pg_roles WHERE rolname OPERATOR(pg_catalog.=) %s),
     here AS (SELECT oid FROM pg_catalog.pg_database WHERE datname OPERATOR(pg_catalog.=) pg_catalog.current_database()),
     dep AS (SELECT s.classid, s.objid FROM pg_catalog.pg_shdepend s, me, here
              WHERE s.dbid OPERATOR(pg_catalog.=) here.oid AND s.refobjid OPERATOR(pg_catalog.=) me.oid
                AND s.refclassid OPERATOR(pg_catalog.=) 'pg_catalog.pg_authid'::pg_catalog.regclass),
     rels AS (SELECT dep.objid AS rel FROM dep WHERE dep.classid OPERATOR(pg_catalog.=) 'pg_catalog.pg_class'::pg_catalog.regclass
              UNION
              SELECT p.polrelid FROM dep JOIN pg_catalog.pg_policy p ON p.oid OPERATOR(pg_catalog.=) dep.objid
               WHERE dep.classid OPERATOR(pg_catalog.=) 'pg_catalog.pg_policy'::pg_catalog.regclass)
SELECT x.pid, pg_catalog.pg_terminate_backend(x.pid)
  FROM (SELECT DISTINCT l.pid FROM pg_catalog.pg_locks l, here
         WHERE l.database OPERATOR(pg_catalog.=) here.oid AND l.relation IN (SELECT rel FROM rels)
           AND l.pid OPERATOR(pg_catalog.<>) pg_catalog.pg_backend_pid()) x
"""

# drop_role, when DROP ROLE couldn't take its lock on the role in time: the sessions, in any database,
# holding (or queued for) a lock on the role object itself (TM-ENGINE-3). GRANT ... TO, ALTER DEFAULT
# PRIVILEGES and CREATE POLICY naming a role lock it until their transaction ends, and an
# uncommitted grant is in no catalog yet. Ended, so the next try gets its lock.
END_ROLE_LOCKERS_SQL = r"""
SELECT x.pid, pg_catalog.pg_terminate_backend(x.pid)
  FROM (SELECT DISTINCT l.pid FROM pg_catalog.pg_locks l
         WHERE l.locktype = 'object'
           AND l.classid OPERATOR(pg_catalog.=) 'pg_catalog.pg_authid'::pg_catalog.regclass
           AND l.objid OPERATOR(pg_catalog.=) (SELECT oid FROM pg_catalog.pg_roles WHERE rolname OPERATOR(pg_catalog.=) %s)
           AND l.pid OPERATOR(pg_catalog.<>) pg_catalog.pg_backend_pid()) x
"""

# The database's owner (the tenant) may create schemas, so a `_cp_*` schema that exists but isn't
# the superuser's is the tenant's: its functions would run in platform sessions (an event trigger
# fires on the platform's own DDL too), and its tables' triggers on the platform's writes. Before
# any other statement, the event trigger pointing into such a schema is dropped, then the schema is
# moved aside (kept, under another name) and the platform's is created afresh.
RESERVED_SCHEMAS_SQL = r"""
DO $guard$ DECLARE g record;
BEGIN
    FOR g IN SELECT n.nspname, v.trg
               FROM (VALUES ('_cp_pitr', '_cp_pitr_ddl'), ('_cp_vector', '_cp_vector_dims'),
                            ('_cp_fivetran', '_cp_fivetran_guard')) v (nsp, trg)
               JOIN pg_catalog.pg_namespace n ON n.nspname = v.nsp
               LEFT JOIN pg_catalog.pg_roles r ON r.oid = n.nspowner
              WHERE NOT coalesce(r.rolsuper, false) LOOP
        EXECUTE pg_catalog.format('DROP EVENT TRIGGER IF EXISTS %I', g.trg);
    END LOOP;
    FOR g IN SELECT n.nspname
               FROM pg_catalog.pg_namespace n LEFT JOIN pg_catalog.pg_roles r ON r.oid = n.nspowner
              WHERE n.nspname IN ('_cp_pitr', '_cp_vector', '_cp_pooler', '_cp_fivetran', '_cp_monitor')
                AND NOT coalesce(r.rolsuper, false) LOOP
        EXECUTE pg_catalog.format('ALTER SCHEMA %I RENAME TO %I', g.nspname,
            g.nspname || '_moved_' || pg_catalog.to_char(pg_catalog.clock_timestamp(), 'YYYYMMDDHH24MISSUS'));
    END LOOP;
END $guard$;
"""

# A project's own view of its database (TM-ENGINE-6, -7), now that the catalogs above are closed:
# _cp_monitor.pg_stat_activity and _cp_monitor.pg_locks (this database's sessions and their locks;
# the query, state, client and timings only of sessions of roles the caller's login has the
# privileges of, as pg_stat_activity shows them) and _cp_monitor.pg_db_role_setting (this
# database's settings). SECURITY DEFINER functions owned by the superuser, which evaluate nothing
# the tenant defines: catalog functions over oids, search_path fixed with pg_temp last. The caller
# is session_user (the login): inside them current_user is the definer.
MONITOR_SQL = RESERVED_SCHEMAS_SQL + r"""
CREATE SCHEMA IF NOT EXISTS _cp_monitor;
REVOKE ALL ON SCHEMA _cp_monitor FROM PUBLIC;
GRANT USAGE ON SCHEMA _cp_monitor TO PUBLIC;
CREATE OR REPLACE FUNCTION _cp_monitor.activity() RETURNS SETOF pg_catalog.pg_stat_activity
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE r pg_catalog.pg_stat_activity; here oid; everything boolean;
BEGIN
    SELECT d.oid INTO here FROM pg_catalog.pg_database d WHERE d.datname OPERATOR(pg_catalog.=) pg_catalog.current_database();
    everything := pg_catalog.pg_has_role(session_user, 'pg_read_all_stats', 'USAGE');
    FOR r IN SELECT a.* FROM pg_catalog.pg_stat_activity a WHERE a.datid OPERATOR(pg_catalog.=) here LOOP
        IF NOT (everything OR (r.usesysid IS NOT NULL AND pg_catalog.pg_has_role(session_user, r.usesysid, 'USAGE'))) THEN
            r := pg_catalog.jsonb_populate_record(r, '{"query": "<insufficient privilege>", "state": null,
                "query_id": null, "backend_xid": null, "backend_xmin": null, "xact_start": null,
                "query_start": null, "state_change": null, "backend_start": null, "wait_event_type": null,
                "wait_event": null, "client_addr": null, "client_hostname": null, "client_port": null}'::jsonb);
        END IF;
        RETURN NEXT r;
    END LOOP;
END $f$;
CREATE OR REPLACE FUNCTION _cp_monitor.locks() RETURNS SETOF pg_catalog.pg_locks
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
    SELECT l.* FROM pg_catalog.pg_locks l
     WHERE l.pid IN (SELECT a.pid FROM pg_catalog.pg_stat_activity a
                      WHERE a.datid OPERATOR(pg_catalog.=) (SELECT d.oid FROM pg_catalog.pg_database d
                                                            WHERE d.datname OPERATOR(pg_catalog.=) pg_catalog.current_database()))
$f$;
CREATE OR REPLACE FUNCTION _cp_monitor.db_role_setting() RETURNS SETOF pg_catalog.pg_db_role_setting
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
    SELECT s.* FROM pg_catalog.pg_db_role_setting s
     WHERE s.setdatabase OPERATOR(pg_catalog.=) (SELECT d.oid FROM pg_catalog.pg_database d
                                                 WHERE d.datname OPERATOR(pg_catalog.=) pg_catalog.current_database())
$f$;
CREATE OR REPLACE VIEW _cp_monitor.pg_stat_activity AS SELECT * FROM _cp_monitor.activity();
CREATE OR REPLACE VIEW _cp_monitor.pg_locks AS SELECT * FROM _cp_monitor.locks();
CREATE OR REPLACE VIEW _cp_monitor.pg_db_role_setting AS SELECT * FROM _cp_monitor.db_role_setting();
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA _cp_monitor FROM PUBLIC;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA _cp_monitor TO PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA _cp_monitor FROM PUBLIC;
GRANT SELECT ON ALL TABLES IN SCHEMA _cp_monitor TO PUBLIC;
""" + f"COMMENT ON SCHEMA _cp_monitor IS '{MONITOR_VERSION}';\n"

# A read-only endpoint (formatted with {role}) reads the auth and storage tables only as the
# project's read-only tools' role ({ro}) does (RealPostgres._exclude_secrets, TM-DATAPLANE-15).
EXCLUDE_SECRETS_SQL = r"""
DO $cp_ro$ DECLARE t record; cols text;
BEGIN
    IF pg_catalog.to_regrole('{ro}') IS NULL OR pg_catalog.to_regrole('{role}') IS NULL THEN
        RETURN;
    END IF;
    FOR t IN SELECT c.oid, c.oid::pg_catalog.regclass AS rel, c.relkind
               FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid OPERATOR(pg_catalog.=) c.relnamespace
              WHERE n.nspname IN ('auth', 'storage') AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
                AND NOT pg_catalog.has_table_privilege('{ro}', c.oid, 'SELECT') LOOP
        EXECUTE pg_catalog.format('REVOKE ALL ON %s FROM %I', t.rel, '{role}');
        IF t.relkind <> 'S' THEN
            SELECT pg_catalog.string_agg(pg_catalog.quote_ident(a.attname), ', ' ORDER BY a.attnum) INTO cols
              FROM pg_catalog.pg_attribute a
             WHERE a.attrelid OPERATOR(pg_catalog.=) t.oid AND a.attnum > 0 AND NOT a.attisdropped
               AND pg_catalog.has_column_privilege('{ro}', t.oid, a.attnum, 'SELECT');
            IF cols IS NOT NULL THEN
                EXECUTE pg_catalog.format('GRANT SELECT (%s) ON %s TO %I', cols, t.rel, '{role}');
            END IF;
        END IF;
    END LOOP;
END $cp_ro$;
"""

PITR_SQL = RESERVED_SCHEMAS_SQL + r"""
CREATE SCHEMA IF NOT EXISTS _cp_pitr;
REVOKE ALL ON SCHEMA _cp_pitr FROM PUBLIC;
GRANT USAGE ON SCHEMA _cp_pitr TO PUBLIC;
CREATE TABLE IF NOT EXISTS _cp_pitr.settings (enabled boolean NOT NULL, since timestamptz);
CREATE TABLE IF NOT EXISTS _cp_pitr.journal (
    seq bigserial PRIMARY KEY,
    at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    xid xid8 NOT NULL DEFAULT pg_catalog.pg_current_xact_id(),
    tbl text NOT NULL,
    op char(1) NOT NULL,
    old_row jsonb,
    new_row jsonb,
    stmt text);
-- Which client statement (one message from the client: a simple-query string, possibly holding many
-- statements, a DO block, a CALL, or one Execute) recorded the entry: its backend and
-- statement_timestamp(). Replay uses it to tell the row changes a re-executed schema-change
-- statement makes itself from those of other statements. Added without a default first, so entries
-- recorded before it existed stay NULL (unknown) rather than all getting one value.
ALTER TABLE _cp_pitr.journal ADD COLUMN IF NOT EXISTS pid int;
ALTER TABLE _cp_pitr.journal ADD COLUMN IF NOT EXISTS stmt_at timestamptz;
ALTER TABLE _cp_pitr.journal ALTER COLUMN pid SET DEFAULT pg_catalog.pg_backend_pid();
ALTER TABLE _cp_pitr.journal ALTER COLUMN stmt_at SET DEFAULT pg_catalog.statement_timestamp();
CREATE INDEX IF NOT EXISTS journal_xid ON _cp_pitr.journal (xid);
REVOKE ALL ON ALL TABLES IN SCHEMA _cp_pitr FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA _cp_pitr FROM PUBLIC;
""" + f"""
DO $do$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = '{PITR_ROLE}') THEN
        CREATE ROLE {PITR_ROLE} NOLOGIN NOINHERIT;
    END IF;
EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;  -- another database's install won the race
END $do$;
GRANT USAGE ON SCHEMA _cp_pitr TO {PITR_ROLE};
GRANT SELECT ON _cp_pitr.settings TO {PITR_ROLE};
GRANT INSERT ON _cp_pitr.journal TO {PITR_ROLE};
GRANT USAGE ON SEQUENCE _cp_pitr.journal_seq_seq TO {PITR_ROLE};
""" + r"""

CREATE OR REPLACE FUNCTION _cp_pitr.capture() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT coalesce((SELECT s.enabled FROM _cp_pitr.settings s LIMIT 1), false) THEN
        RETURN NULL;
    END IF;
    INSERT INTO _cp_pitr.journal (tbl, op, old_row, new_row) VALUES (
        pg_catalog.format('%I.%I', TG_TABLE_SCHEMA, TG_TABLE_NAME), pg_catalog.left(TG_OP, 1),
        CASE WHEN TG_OP IN ('UPDATE', 'DELETE') THEN pg_catalog.to_jsonb(OLD) END,
        CASE WHEN TG_OP IN ('UPDATE', 'INSERT') THEN pg_catalog.to_jsonb(NEW) END);
    RETURN NULL;
END $$;
""" + f"ALTER FUNCTION _cp_pitr.capture() OWNER TO {PITR_ROLE};" + r"""

CREATE OR REPLACE FUNCTION _cp_pitr.attach(rel regclass) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    -- Ordinary tables only. A partitioned table holds no rows itself, and a row trigger on it would be
    -- cloned onto every partition the customer creates, which fails: the customer may not execute
    -- capture(). Each partition is a table of its own and gets its own triggers (on_ddl, attach_all).
    IF (SELECT c.relkind FROM pg_catalog.pg_class c WHERE c.oid = rel) IS DISTINCT FROM 'r' THEN
        RETURN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t WHERE t.tgrelid = rel AND t.tgname = '_cp_pitr_row') THEN
        EXECUTE pg_catalog.format('CREATE TRIGGER _cp_pitr_row AFTER INSERT OR UPDATE OR DELETE ON %s '
                                  'FOR EACH ROW EXECUTE FUNCTION _cp_pitr.capture()', rel);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t WHERE t.tgrelid = rel AND t.tgname = '_cp_pitr_truncate') THEN
        EXECUTE pg_catalog.format('CREATE TRIGGER _cp_pitr_truncate AFTER TRUNCATE ON %s '
                                  'FOR EACH STATEMENT EXECUTE FUNCTION _cp_pitr.capture()', rel);
    END IF;
END $$;

CREATE OR REPLACE FUNCTION _cp_pitr.attach_all() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE r record;
BEGIN
    PERFORM pg_catalog.set_config('cp_pitr.busy', 'on', true);
    FOR r IN SELECT c.oid::pg_catalog.regclass AS rel
               FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
              WHERE c.relkind = 'r' AND n.nspname NOT IN ('pg_catalog', 'information_schema', '_cp_pitr')
                AND n.nspname NOT LIKE 'pg_toast%' AND n.nspname NOT LIKE 'pg_temp%' LOOP
        PERFORM _cp_pitr.attach(r.rel);
    END LOOP;
    PERFORM pg_catalog.set_config('cp_pitr.busy', 'off', true);
END $$;

-- Schema changes: recorded once per client statement (see journal.stmt_at), and new tables get the
-- row triggers. The
-- platform's own maintenance (superuser sessions) is not customer history and is not recorded.
CREATE OR REPLACE FUNCTION _cp_pitr.on_ddl() RETURNS event_trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE r record;
BEGIN
    IF coalesce(pg_catalog.current_setting('cp_pitr.busy', true), '') = 'on'
       OR (SELECT a.rolsuper FROM pg_catalog.pg_roles a WHERE a.rolname = session_user) THEN
        RETURN;
    END IF;
    PERFORM pg_catalog.set_config('cp_pitr.busy', 'on', true);
    IF coalesce((SELECT s.enabled FROM _cp_pitr.settings s LIMIT 1), false) AND NOT EXISTS (
            SELECT 1 FROM _cp_pitr.journal j WHERE j.xid = pg_catalog.pg_current_xact_id() AND j.op = 'X'
               AND j.pid = pg_catalog.pg_backend_pid() AND j.stmt_at = pg_catalog.statement_timestamp()) THEN
        INSERT INTO _cp_pitr.journal (tbl, op, stmt) VALUES ('', 'X', pg_catalog.current_query());
    END IF;
    FOR r IN SELECT d.objid FROM pg_catalog.pg_event_trigger_ddl_commands() d
              WHERE d.object_type = 'table' AND d.command_tag IN ('CREATE TABLE', 'CREATE TABLE AS', 'SELECT INTO') LOOP
        PERFORM _cp_pitr.attach(r.objid::pg_catalog.regclass);
    END LOOP;
    PERFORM pg_catalog.set_config('cp_pitr.busy', 'off', true);
END $$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA _cp_pitr FROM PUBLIC;

-- Journal triggers an earlier attach() put on partitioned tables are removed (with the copies
-- PostgreSQL made of them on partitions); attach_all() then gives each partition its own.
DO $parts$ DECLARE t record;
BEGIN
    FOR t IN SELECT tg.tgname, tg.tgrelid::pg_catalog.regclass AS rel
               FROM pg_catalog.pg_trigger tg JOIN pg_catalog.pg_class c ON c.oid = tg.tgrelid
              WHERE c.relkind = 'p' AND tg.tgname IN ('_cp_pitr_row', '_cp_pitr_truncate')
                AND tg.tgparentid = 0 LOOP
        EXECUTE pg_catalog.format('DROP TRIGGER %I ON %s', t.tgname, t.rel);
    END LOOP;
END $parts$;
""" + f"COMMENT ON SCHEMA _cp_pitr IS '{PLATFORM_HARDENING}';\n"

# After a replay, a sequence of the restored database is moved forward to `value` (where the
# source's sequence of that name stands), never back: only when `value` is within its range and
# ahead of where it stands (beyond, for a descending one). Cycling sequences are left alone.
ADVANCE_SEQUENCE_SQL = """
SELECT pg_catalog.setval(q.rel, %(value)s, true)
  FROM (SELECT pg_catalog.to_regclass(%(name)s) AS rel) q
  JOIN pg_catalog.pg_sequence s ON s.seqrelid = q.rel
  CROSS JOIN LATERAL (SELECT pg_catalog.pg_sequence_last_value(q.rel) AS cur) c
 WHERE NOT s.seqcycle AND %(value)s BETWEEN s.seqmin AND s.seqmax
   AND (c.cur IS NULL OR (s.seqincrement > 0 AND %(value)s > c.cur) OR (s.seqincrement < 0 AND %(value)s < c.cur))
"""

# After a replay, every identity or serial sequence continues after the highest value restored (the
# lowest, for a descending one) unless it is already past it: a sequence never goes back, so the
# ids of rows deleted before the restore point are not handed out again.
SYNC_SEQUENCES_SQL = r"""
DO $$
DECLARE r record; seq text; mx bigint; cur bigint; inc bigint;
BEGIN
    FOR r IN SELECT table_schema, table_name, column_name FROM information_schema.columns
              WHERE table_schema NOT IN ('pg_catalog', 'information_schema', '_cp_pitr')
                AND (column_default LIKE 'nextval(%' OR is_identity = 'YES') LOOP
        seq := pg_get_serial_sequence(format('%I.%I', r.table_schema, r.table_name), r.column_name);
        IF seq IS NOT NULL THEN
            SELECT s.seqincrement INTO inc FROM pg_catalog.pg_sequence s WHERE s.seqrelid = seq::regclass;
            EXECUTE format(CASE WHEN inc > 0 THEN 'SELECT max(%I) FROM %I.%I' ELSE 'SELECT min(%I) FROM %I.%I' END,
                           r.column_name, r.table_schema, r.table_name) INTO mx;
            cur := pg_catalog.pg_sequence_last_value(seq::regclass);
            IF mx IS NOT NULL AND (cur IS NULL OR (inc > 0 AND mx > cur) OR (inc < 0 AND mx < cur)) THEN
                PERFORM setval(seq, mx, true);
            END IF;
        END IF;
    END LOOP;
END $$;
"""


def _with_db(url: str, dbname: str) -> str:
    p = urlparse(url)
    return p._replace(path=f"/{dbname}").geturl()


def _pg_env(url: str) -> dict:
    p = urlparse(url)
    env = {"PGHOST": p.hostname or "localhost", "PGPORT": str(p.port or 5432), "PGUSER": p.username or "postgres"}
    if p.password:
        env["PGPASSWORD"] = p.password
    if "sslmode=" in (p.query or ""):
        env["PGSSLMODE"] = dict(kv.split("=", 1) for kv in p.query.split("&") if "=" in kv)["sslmode"]
    return env


# Settings a newer pg_dump/pg_restore emits that an older server rejects. Skipping them changes
# nothing about the restored data.
_HARMLESS_ON_OLDER_SERVERS = ("transaction_timeout",)


def restore_succeeded(returncode: int, stderr: str) -> bool:
    """pg_restore exits 1 when it ignored any error. Accept that only when every error is an
    unknown setting from a newer client; anything else is a real failure."""
    if returncode == 0:
        return True
    errors = [line for line in stderr.splitlines() if "error:" in line.lower() or line.startswith("ERROR")]
    if not errors:
        return False
    return all(any(h in line for h in _HARMLESS_ON_OLDER_SERVERS) or "errors ignored on restore" in line
               for line in errors)


def _pg_bin(major: int | None = None) -> Path:
    versioned = Path("/usr/lib/postgresql")
    if major is not None and (versioned / str(major) / "bin" / "pg_dump").exists():
        return versioned / str(major) / "bin"
    found = shutil.which("pg_dump")
    if found:
        return Path(found).parent
    for cand in sorted(versioned.glob("*/bin"), key=lambda p: int(p.parent.name) if p.parent.name.isdigit() else 0,
                       reverse=True):
        if (cand / "pg_dump").exists():
            return cand
    return Path("/usr/bin")


# Vector search: the plan's dimension limit, checked after each table change (TM-DATAPLANE-2).
# The checker runs as the session's own user (SECURITY INVOKER): it needs nothing the tenant lacks,
# since the limit itself is not a secret, so nothing in it can ever run with more than the tenant's
# privileges. The search_path is fixed with pg_temp last, and every catalog is qualified, so a temp
# table or view can't hide a column from it either. Each column's type is resolved through domains
# (typbasetype), arrays (typelem) and ranges (rngsubtype), and a vector column that stores data must
# declare its dimension count.
VECTOR_SQL = RESERVED_SCHEMAS_SQL + r"""
CREATE SCHEMA IF NOT EXISTS _cp_vector;
REVOKE ALL ON SCHEMA _cp_vector FROM PUBLIC;
GRANT USAGE ON SCHEMA _cp_vector TO PUBLIC;
CREATE TABLE IF NOT EXISTS _cp_vector.settings (max_dimensions int NOT NULL);
REVOKE ALL ON _cp_vector.settings FROM PUBLIC;
GRANT SELECT ON _cp_vector.settings TO PUBLIC;
CREATE OR REPLACE FUNCTION _cp_vector.check_dimensions() RETURNS event_trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
DECLARE lim int; vec oid[]; bad record;
BEGIN
    SELECT s.max_dimensions INTO lim FROM _cp_vector.settings s LIMIT 1;
    vec := ARRAY[pg_catalog.to_regtype('public.vector'), pg_catalog.to_regtype('public.halfvec'),
                 pg_catalog.to_regtype('public.sparsevec')]::oid[];
    IF lim IS NULL OR vec[1] IS NULL THEN
        RETURN;
    END IF;
    WITH RECURSIVE cols AS (
        SELECT c.relname, a.attname, c.relkind, a.atttypid AS t, a.atttypmod AS m, 0 AS depth
          FROM pg_catalog.pg_attribute a
          JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
          JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         WHERE a.attnum > 0 AND NOT a.attisdropped
           AND c.relkind IN ('r', 'p', 'm', 'f', 'c', 'v')
           AND n.nspname NOT IN ('pg_catalog', 'information_schema')
        UNION ALL
        SELECT cols.relname, cols.attname, cols.relkind,
               CASE WHEN ty.typtype = 'd' THEN ty.typbasetype
                    WHEN ty.typtype IN ('r', 'm') THEN rg.rngsubtype
                    ELSE ty.typelem END,
               CASE WHEN ty.typtype = 'd' THEN ty.typtypmod   -- a domain column's own typmod is always -1
                    WHEN ty.typtype IN ('r', 'm') THEN -1      -- a range's bounds have no dimension count
                    ELSE cols.m END,                           -- an array column's typmod is its element's
               cols.depth + 1
          FROM cols
          JOIN pg_catalog.pg_type ty ON ty.oid = cols.t
          LEFT JOIN pg_catalog.pg_range rg ON (ty.typtype = 'r' AND rg.rngtypid = ty.oid)
                                           OR (ty.typtype = 'm' AND rg.rngmultitypid = ty.oid)
         WHERE cols.depth < 32
           AND (ty.typtype IN ('d', 'r', 'm') OR (ty.typcategory = 'A' AND ty.typelem <> 0))
    )
    SELECT cols.relname, cols.attname, cols.m AS dims INTO bad
      FROM cols
     WHERE cols.t = ANY (vec) AND (cols.m > lim OR (cols.m < 0 AND cols.relkind <> 'v'))
     ORDER BY (cols.m > lim) DESC
     LIMIT 1;
    IF FOUND AND bad.dims > lim THEN
        RAISE EXCEPTION 'vector(%) on %.% is more dimensions than this plan allows (%)',
            bad.dims, bad.relname, bad.attname, lim
            USING HINT = 'Use an embedding model with fewer dimensions, or a plan with a higher limit.';
    ELSIF FOUND THEN
        RAISE EXCEPTION 'the vector column %.% has no dimension count; this plan allows up to % dimensions',
            bad.relname, bad.attname, lim
            USING HINT = pg_catalog.format('Declare the column''s dimensions, e.g. vector(%s).', lim);
    END IF;
END $$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA _cp_vector FROM PUBLIC;
""" + f"COMMENT ON SCHEMA _cp_vector IS '{PLATFORM_HARDENING}';\n"
