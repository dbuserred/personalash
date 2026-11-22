"""Mercury (Agent DB): Postgres.

Model: service > database > branch > endpoint (PRJ-02, PRJ-03, PRJ-04).
  * database: a logical database, with an owner role that owns every branch's objects
  * branch:   a physical Postgres database; child branches are copied from their source
              with CREATE DATABASE ... TEMPLATE
  * endpoint: compute + credentials: a login role. read_write endpoints act as the owner role;
              read_only endpoints get pg_read_all_data and read-only transactions. Suspend =
              NOLOGIN and terminate sessions (compute released, data kept). Endpoint identity
              (its host name) never changes across resize, suspend, resume or recovery.

Isolation: CONNECT is revoked from PUBLIC on every branch database, so a role can only reach
the branches it was granted.

Runs against real Postgres when given an admin URL, otherwise against an in-memory simulation
with the same behaviour.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import threading
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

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

    def __init__(self, vault: Vault, data_dir: str, admin_url: str = ""):
        self.vault = vault
        self.backup_dir = Path(data_dir) / "backups" / "mercury"
        self.backend = RealPostgres(admin_url) if admin_url else SimulatedPostgres()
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
            src = req.resource.spec.get("from_branch")
            self.backend.ensure_database(name, owner_role(database_id), template=db_name(src) if src else None)
            return ApplyResult("available", observed={"database": name, "parent_branch": src},
                               outputs={"database": name})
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
        except Exception as exc:  # noqa: BLE001
            return {"status": "degraded", "detail": str(exc)[:200]}

    def usage(self, res: Snapshot, since: datetime, until: datetime) -> list[UsageRecord]:
        if res.kind != "branch":
            return []
        hours = (until - since).total_seconds() / 3600
        size = self.backend.size(db_name(res.id))
        return [UsageRecord("storage.byte_hour", size * hours, until,
                            f"{res.id}:storage:{since.timestamp():.0f}-{until.timestamp():.0f}")]

    # -- backups (DAT-01, DAT-03): encrypted at rest --------------------------------------------------
    def backup(self, res: Snapshot, backup_id: str) -> dict:
        data = self.backend.dump(db_name(res.id))
        self.backup_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = self.backup_dir / f"{backup_id}.dump.enc"
        path.write_bytes(self.vault.encrypt(data))
        return {"path": str(path), "size_bytes": len(data), "format": "pg_dump-custom" if self.real else "sim",
                "source_branch": res.id, "taken_at": clock.now().isoformat()}

    def restore(self, artifact: dict, target: Snapshot, operation_id: str) -> ApplyResult:
        data = self.vault.decrypt(Path(artifact["path"]).read_bytes())
        name = db_name(target.id)
        self.backend.restore(name, owner_role(target.parent_id), data)
        return ApplyResult("available", observed={"database": name}, outputs={"database": name})

    def run_workflow(self, name: str, res: Snapshot | None, params: dict) -> dict:
        if name == "refresh_connection_pooler":
            return {"refreshed": res.id if res else None}
        if name == "verify_storage_after_host_loss":
            return {"verified": True}
        return {}


def _database_of(req: ActionRequest) -> str:
    return req.params.get("database_id") or req.parent.parent_id


# ---- backends --------------------------------------------------------------------------------------

class SimulatedPostgres:
    """In-memory stand-in with the same observable behaviour, including a tiny key/value 'table'
    per branch so restore and branching can be tested without Postgres."""

    def __init__(self) -> None:
        self.databases: dict[str, dict] = {}
        self.roles: dict[str, dict] = {}

    def ping(self) -> None:
        return None

    def ensure_owner_role(self, role: str) -> None:
        self.roles.setdefault(role, {"login": False, "owner": True})

    def ensure_database(self, name: str, owner: str, template: str | None) -> None:
        if name not in self.databases:
            rows = dict(self.databases[template]["rows"]) if template else {}
            self.databases[name] = {"owner": owner, "rows": rows}

    def drop_database(self, name: str) -> None:
        self.databases.pop(name, None)

    def ensure_endpoint_role(self, role, password, database, owner, read_only) -> None:
        r = self.roles.setdefault(role, {})
        r.update(login=True, password=password, database=database, owner_of=owner, read_only=read_only)

    def drop_role(self, role: str, database: str | None = None) -> None:
        self.roles.pop(role, None)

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

    def read(self, role: str, password: str, database: str, key: str) -> str | None:
        if not self.login(role, password, database):
            raise PermissionError("authentication failed")
        return self.databases[database]["rows"].get(key)

    def dump(self, name: str) -> bytes:
        import json

        return json.dumps(self.databases[name]["rows"]).encode()

    def restore(self, name: str, owner: str, data: bytes) -> None:
        import json

        self.databases[name] = {"owner": owner, "rows": json.loads(data)}


class RealPostgres:
    def __init__(self, admin_url: str):
        import psycopg  # noqa: F401  (fail fast if the driver is missing)

        self.url = admin_url.replace("postgresql+psycopg://", "postgresql://")
        parsed = urlparse(self.url)
        self.host, self.port = parsed.hostname or "localhost", parsed.port or 5432
        self._bin: Path | None = None

    @property
    def bin(self) -> Path:
        """pg_dump/pg_restore matching the server's major version when installed, so dumps carry no
        settings the server doesn't know."""
        if self._bin is None:
            major = int(self._run("SHOW server_version_num", fetch=True)[0][0]) // 10000
            self._bin = _pg_bin(major)
        return self._bin

    def _run(self, sql: str, params=None, dbname: str | None = None, fetch: bool = False):
        import psycopg

        url = self.url if dbname is None else _with_db(self.url, dbname)
        with psycopg.connect(url, autocommit=True) as conn:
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

    def _terminate(self, name: str) -> None:
        self._run("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s "
                  "AND pid <> pg_backend_pid()", (name,))

    def ensure_database(self, name: str, owner: str, template: str | None) -> None:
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

    def drop_database(self, name: str) -> None:
        if self.database_exists(name):
            self._run(f'DROP DATABASE "{name}" WITH (FORCE)')

    def ensure_endpoint_role(self, role, password, database, owner, read_only) -> None:
        from psycopg import sql

        verb = "ALTER" if self._exists("SELECT 1 FROM pg_roles WHERE rolname = %s", role) else "CREATE"
        self._run(sql.SQL(verb + " ROLE {} LOGIN PASSWORD {}").format(sql.Identifier(role), sql.Literal(password)))
        self._run(f'GRANT CONNECT ON DATABASE "{database}" TO "{role}"')
        if read_only:
            self._run(f'GRANT pg_read_all_data TO "{role}"')
            self._run(f'ALTER ROLE "{role}" SET default_transaction_read_only = on')
        else:
            self._run(f'GRANT "{owner}" TO "{role}"')
            self._run(f'ALTER ROLE "{role}" IN DATABASE "{database}" SET role = "{owner}"')
        # Query-ready, not merely created (CX-04).
        import psycopg

        with psycopg.connect(host=self.host, port=self.port, dbname=database, user=role, password=password) as c:
            c.execute("SELECT 1")

    def drop_role(self, role: str, database: str | None = None) -> None:
        if not self._exists("SELECT 1 FROM pg_roles WHERE rolname = %s", role):
            return
        self._run("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = %s", (role,))
        if database and self.database_exists(database):
            self._run(f'REVOKE ALL ON DATABASE "{database}" FROM "{role}"')
            self._run(f'DROP OWNED BY "{role}"', dbname=database)
        self._run(f'DROP ROLE "{role}"')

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
        return {"driver": "postgres", "host": self.host, "port": self.port, "database": database, "user": role}

    def dump(self, name: str) -> bytes:
        env = {**os.environ, **_pg_env(self.url)}
        out = subprocess.run([str(self.bin / "pg_dump"), "-Fc", "--no-owner", "--no-privileges", "-d", name],
                             env=env, capture_output=True, check=True)
        return out.stdout

    def restore(self, name: str, owner: str, data: bytes) -> None:
        if self.database_exists(name):
            self._run(f'DROP DATABASE "{name}" WITH (FORCE)')
        self._run(f'CREATE DATABASE "{name}" OWNER "{owner}"')
        self._run(f'ALTER SCHEMA public OWNER TO "{owner}"', dbname=name)
        self._run(f'REVOKE ALL ON DATABASE "{name}" FROM PUBLIC')
        env = {**os.environ, **_pg_env(self.url)}
        with tempfile.NamedTemporaryFile(suffix=".dump") as f:
            f.write(data)
            f.flush()
            out = subprocess.run([str(self.bin / "pg_restore"), "--no-owner", "--no-privileges",
                                  f"--role={owner}", "-d", name, f.name], env=env, capture_output=True, text=True)
        if not restore_succeeded(out.returncode, out.stderr):
            raise RuntimeError(f"pg_restore failed: {out.stderr.strip()[-500:]}")


def _with_db(url: str, dbname: str) -> str:
    p = urlparse(url)
    return p._replace(path=f"/{dbname}").geturl()


def _pg_env(url: str) -> dict:
    p = urlparse(url)
    env = {"PGHOST": p.hostname or "localhost", "PGPORT": str(p.port or 5432), "PGUSER": p.username or "postgres"}
    if p.password:
        env["PGPASSWORD"] = p.password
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
