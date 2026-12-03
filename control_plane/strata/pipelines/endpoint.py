"""A project's direct Postgres connection: "Connect" with psql, a BI tool, an ORM or Fivetran.

Off by default. Turned on, the project gets login roles on the shared engine, each one only for
the project's main database, and the platform's PgBouncer (strata/pipelines/pooler.py) lets them in
from the addresses on the project's allow-list only:

  * `<owner>_direct`   the person's own login. NOINHERIT; a member of the database's owner role
                       and set to it in this database (so it works as the SQL editor does: owns
                       and changes the project's tables, row-level security doesn't apply to it);
  * `<owner>_ft_load`  Fivetran loading data in (strata/fivetran): CREATE and TEMPORARY on the
                       database only, so it can make and fill schemas of its own, nothing else;
  * `<owner>_ft_read`  Fivetran reading chosen tables out: SELECT on those tables, read-only
                       transactions, BYPASSRLS (Fivetran must see every row of a table it copies).

Every one is a member of `cp_pooler_login`, a platform role tenants can't grant: the pooler's
auth_query (pooler.py) answers only for direct members of it that aren't superusers or
replication roles, so no other role on the engine can log in through the public endpoint. Names
are derived from the owner's (`<owner>_...`), so deleting the project drops them with it
(adapters/mercury.py).

Passwords are random (32 characters), set as SCRAM verifiers computed here (the plain password
is never in a statement the server could log), and not kept for the person's login: a new one is
in the secret store only until it is revealed, once (audited); after that only Rotate gives a new
one. (Fivetran's are kept, by reference: Strata must send them to Fivetran again on rotation.)

The allow-list starts empty, which means closed: nothing reaches the database until the owner adds
an address range or a preset (ip_presets.json, e.g. Fivetran's published addresses). 0.0.0.0/0 and
other very wide ranges are refused, as are private and reserved ones (the endpoint is public).

Modes (settings.pg_endpoint_mode): "pooler" in a deployment (PgBouncer behind a network load
balancer; the controller writes the allow-list into the poolers), "direct" locally, on kind and in
tests: the same roles and grants, the client connects to the engine itself, and the allow-list is
rendered to a file only (nothing enforces it there). Unset: the feature is off.

The read-only string (opt-in per deployment: settings.pg_endpoint_read_host, deploy.sh's
CP_PG_READ_POOLER): the same login, the same database, the same allow-list, through a third
PgBouncer whose server connections go to the region's hot standbys (CloudNativePG Pooler of type
ro). Reads there are eventually consistent (typically under a second behind); every write is
refused by the standby ("cannot execute INSERT in a read-only transaction", SQLSTATE 25006). The
other two strings never route there. A login's sessions on the replicas end with it: rotating the
password or turning the endpoint off waits (briefly) for each replica to replay the change, then
ends the login's sessions there too (`on_replicas`).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import time
from functools import lru_cache
from pathlib import Path

from ... import clock, errors

log = logging.getLogger("control_plane.strata.pg_endpoint")

POOLER_GROUP = "cp_pooler_login"     # membership = may log in through the public pooler
POOLER_AUTH_USER = "cp_pooler_auth"  # PgBouncer's auth_query user: EXECUTE on the lookup only
DIRECT_SUFFIX, LOADER_SUFFIX, READER_SUFFIX = "_direct", "_ft_load", "_ft_read"
CONN_LIMITS = {"free": 10, "payg": 60, "committed": 200}   # the person's login, per plan
LOADER_CONN_LIMIT, READER_CONN_LIMIT = 10, 5
MAX_CIDRS = 50
MIN_PREFIX = {4: 16, 6: 32}           # nothing wider than a /16 (IPv4) or a /32 (IPv6)
PASSWORD_CHARS = 32
NAME = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
SERVICE = "strata-pg-endpoint"


# ---- presets ------------------------------------------------------------------------------------------

@lru_cache(maxsize=1)
def presets() -> dict:
    data = json.loads((Path(__file__).with_name("ip_presets.json")).read_text())
    return data["presets"]


def preset_view() -> list[dict]:
    return [{"id": k, "label": v["label"], "cidrs": list(v["cidrs"]), "source": v["source"],
             "checked": v.get("checked"), "verified": bool(v.get("verified")), "provider": v.get("provider")}
            for k, v in sorted(presets().items())]


# ---- validation -----------------------------------------------------------------------------------------

def check_cidr(raw: str) -> str:
    """A normalized CIDR the allow-list may hold, or InvalidRequest saying why not."""
    text = (raw or "").strip()
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        raise errors.InvalidRequest(f"{text[:60]!r} isn't an IP address or range (like 198.51.100.7 or "
                                    "198.51.100.0/24)") from None
    if net.prefixlen < MIN_PREFIX[net.version]:
        raise errors.InvalidRequest(
            f"{net} is too wide: the allow-list takes ranges of /{MIN_PREFIX[net.version]} or narrower",
            next_step="List the addresses that connect (your office, your app's servers, a preset), not the "
                      "whole internet.")
    addr = net.network_address
    if not addr.is_global or addr.is_multicast or (net.version == 6 and addr.ipv4_mapped is not None):
        raise errors.InvalidRequest(f"{net} is a private or reserved range: the endpoint is reached from the "
                                    "internet, so list public addresses")
    return str(net)


def check_allow_list(cidrs: list, chosen_presets: list) -> tuple[list[dict], list[str]]:
    out, seen = [], set()
    for item in cidrs or []:
        cidr = item.get("cidr") if isinstance(item, dict) else item
        label = (item.get("label") if isinstance(item, dict) else None) or ""
        norm = check_cidr(str(cidr or ""))
        if norm in seen:
            continue
        seen.add(norm)
        label = re.sub(r"[\x00-\x1f\x7f]", "", str(label))[:64]
        out.append({"cidr": norm, "label": label})
    if len(out) > MAX_CIDRS:
        raise errors.InvalidRequest(f"at most {MAX_CIDRS} address ranges")
    known = presets()
    ps = []
    for p in chosen_presets or []:
        if p not in known:
            raise errors.InvalidRequest(f"unknown preset {str(p)[:60]!r}",
                                        next_step="Choose one of the presets the Connect dialog lists.")
        if p not in ps:
            ps.append(p)
    return out, ps


def effective_cidrs(row) -> list[str]:
    """Every range the allow-list lets in: the owner's own and the presets' (validated again: a
    preset file edited badly must not open the endpoint wider)."""
    out: list[str] = []
    for c in row.cidrs or []:
        try:
            n = check_cidr(c["cidr"])
        except (errors.ControlPlaneError, KeyError, TypeError):
            continue
        if n not in out:
            out.append(n)
    known = presets()
    for p in row.presets or []:
        for c in (known.get(p) or {}).get("cidrs", []):
            try:
                n = check_cidr(c)
            except errors.ControlPlaneError:
                continue
            if n not in out:
                out.append(n)
    return out


# ---- passwords ------------------------------------------------------------------------------------------

def new_password() -> str:
    return secrets.token_urlsafe(PASSWORD_CHARS)[:PASSWORD_CHARS]


def scram_verifier(password: str, iterations: int = 4096, salt: bytes | None = None) -> str:
    """The SCRAM-SHA-256 verifier Postgres stores for `password` (RFC 5802/7677), computed here, so
    `ALTER ROLE ... PASSWORD` carries no plain password a server log could keep."""
    salt = salt or secrets.token_bytes(16)
    salted = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    client_key = hmac.new(salted, b"Client Key", hashlib.sha256).digest()
    stored_key = hashlib.sha256(client_key).digest()
    server_key = hmac.new(salted, b"Server Key", hashlib.sha256).digest()
    b = lambda x: base64.b64encode(x).decode()  # noqa: E731
    return f"SCRAM-SHA-256${iterations}:{b(salt)}${b(stored_key)}:{b(server_key)}"


# ---- what is on the engine --------------------------------------------------------------------------------

def mode(settings) -> str:
    return settings.pg_endpoint_mode if settings.pg_endpoint_mode in ("pooler", "direct") else ""


def engine(platform):
    mercury = platform.registry.get("mercury")
    if not getattr(mercury, "real", False):
        raise errors.Unavailable("this server's Postgres engine is simulated, so there is no endpoint to connect to",
                                 next_step="Run with a real engine (CP_MERCURY_ADMIN_URL).")
    return mercury.backend


def main_database(db, proj) -> tuple[str, str]:
    """(the project's main database, its owner role)."""
    from ...adapters.mercury import owner_role
    from ...models import Resource
    from ..dataplane import _main_endpoint

    ep = _main_endpoint(db, proj)
    branch = db.get(Resource, ep.parent_id)
    return ep.outputs["database"], owner_role(branch.parent_id)


def role_names(owner: str) -> dict:
    return {"direct": owner + DIRECT_SUFFIX, "loader": owner + LOADER_SUFFIX, "reader": owner + READER_SUFFIX}


def _ident(name: str) -> str:
    if not NAME.match(name or ""):
        raise errors.InvalidRequest("not a valid role or database name")
    return '"' + name + '"'


def ensure_platform_roles(backend, auth_password: str | None = None) -> None:
    """The group pooler logins belong to, and (pooler mode) PgBouncer's auth_query user with its
    lookup function in the `postgres` database. Idempotent; safe to run on every start."""
    from psycopg import sql

    backend._run(f"""DO $$ BEGIN
      IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = '{POOLER_GROUP}') THEN
        CREATE ROLE {POOLER_GROUP} NOLOGIN NOINHERIT;
      END IF; END $$""")
    if auth_password is None:
        return
    exists = backend._run("SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = %s", (POOLER_AUTH_USER,), fetch=True)
    verb = "ALTER" if exists else "CREATE"
    backend._run(sql.SQL(verb + " ROLE {} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION "
                         "NOBYPASSRLS CONNECTION LIMIT 20 PASSWORD {}").format(
        sql.Identifier(POOLER_AUTH_USER), sql.Literal(scram_verifier(auth_password))))
    backend._run(LOOKUP_SQL)
    backend._run(f'GRANT CONNECT ON DATABASE postgres TO "{POOLER_AUTH_USER}"')
    backend._run(f'GRANT USAGE ON SCHEMA _cp_pooler TO "{POOLER_AUTH_USER}"')
    backend._run(f'GRANT EXECUTE ON FUNCTION _cp_pooler.lookup(text) TO "{POOLER_AUTH_USER}"')


# Run as the superuser in `postgres` and in every database a pooler login may open: PgBouncer runs
# its auth_query in the database the client asked for (CloudNativePG's pgbouncer.ini sets no
# auth_dbname, and refuses it as a parameter), so each such database needs the function and the
# auth user's CONNECT there. SECURITY DEFINER, so
# it can read pg_shadow; its search_path is pinned and every name is qualified. It answers only for
# a role that is a direct member of cp_pooler_login, can log in, and is neither a superuser nor a
# replication role: through the public endpoint no other role can even be tried. PUBLIC can't run
# it; the auth user can run nothing else.
LOOKUP_SQL = r"""
CREATE SCHEMA IF NOT EXISTS _cp_pooler;
REVOKE ALL ON SCHEMA _cp_pooler FROM PUBLIC;
CREATE OR REPLACE FUNCTION _cp_pooler.lookup(uname text)
  RETURNS TABLE (usename name, passwd text)
  LANGUAGE sql STABLE SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp AS
$f$
  SELECT s.usename, s.passwd
    FROM pg_catalog.pg_shadow s
    JOIN pg_catalog.pg_roles r ON r.oid OPERATOR(pg_catalog.=) s.usesysid
   WHERE s.usename OPERATOR(pg_catalog.=) uname
     AND r.rolcanlogin AND NOT r.rolsuper AND NOT r.rolreplication
     AND (r.rolvaliduntil IS NULL OR r.rolvaliduntil OPERATOR(pg_catalog.>) pg_catalog.now())
     AND EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m
                   JOIN pg_catalog.pg_roles g ON g.oid OPERATOR(pg_catalog.=) m.roleid
                  WHERE m.member OPERATOR(pg_catalog.=) r.oid AND g.rolname OPERATOR(pg_catalog.=) 'cp_pooler_login')
$f$;
REVOKE ALL ON FUNCTION _cp_pooler.lookup(text) FROM PUBLIC;
"""


def ensure_lookup(backend, database: str) -> None:
    """The auth_query in a project's database (see LOOKUP_SQL). The tenant owns that database and may
    create schemas, so a `_cp_pooler` that isn't the superuser's is moved aside first
    (RESERVED_SCHEMAS_SQL): the function the pooler calls is always the platform's. The auth user
    gets CONNECT on this database, USAGE on the schema and EXECUTE on the function: nothing else."""
    from ...adapters.mercury import RESERVED_SCHEMAS_SQL

    # Only behind a pooler: direct mode (a development server) has no auth user and no auth_query.
    if not backend._run("SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = %s", (POOLER_AUTH_USER,), fetch=True):
        return
    backend._run(RESERVED_SCHEMAS_SQL + LOOKUP_SQL, dbname=database)
    backend._run(f"GRANT CONNECT ON DATABASE {_ident(database)} TO {_ident(POOLER_AUTH_USER)}")
    backend._run(f'GRANT USAGE ON SCHEMA _cp_pooler TO "{POOLER_AUTH_USER}"', dbname=database)
    backend._run(f'GRANT EXECUTE ON FUNCTION _cp_pooler.lookup(text) TO "{POOLER_AUTH_USER}"', dbname=database)


def _set_password(backend, role: str, password: str) -> None:
    from psycopg import sql

    backend._run(sql.SQL("ALTER ROLE {} PASSWORD {}").format(sql.Identifier(role), sql.Literal(scram_verifier(password))))


def _create_login(backend, role: str, password: str, limit: int, extra: str = "") -> None:
    from psycopg import sql

    exists = backend._run("SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = %s", (role,), fetch=True)
    verb = "ALTER" if exists else "CREATE"
    backend._run(sql.SQL(verb + " ROLE {} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION "
                         + extra + " CONNECTION LIMIT {} PASSWORD {}").format(
        sql.Identifier(role), sql.Literal(int(limit)), sql.Literal(scram_verifier(password))))
    backend._run(f'GRANT {POOLER_GROUP} TO {_ident(role)}')


def ensure_direct(backend, database: str, owner: str, password: str | None, limit: int) -> str:
    """The person's login. `password` None keeps the current one (re-applying grants after a
    restore recreated the database, say). Returns the role."""
    role = role_names(owner)["direct"]
    ensure_platform_roles(backend)
    if password is not None:
        _create_login(backend, role, password, limit, "NOBYPASSRLS")
    else:
        backend._run(f"ALTER ROLE {_ident(role)} LOGIN CONNECTION LIMIT {int(limit)}")
    backend._run(f"GRANT CONNECT ON DATABASE {_ident(database)} TO {_ident(role)}")
    ensure_lookup(backend, database)
    backend._run(f"GRANT {_ident(owner)} TO {_ident(role)}")
    backend._run(f"ALTER ROLE {_ident(role)} IN DATABASE {_ident(database)} SET role = {_ident(owner)}")
    return role


def _keep_set_config(backend, database: str, role: str) -> None:
    """set_config isn't PUBLIC's in a Strata project's database (strata/auth_schema.py CLAIMS_SQL);
    the integration's logins keep it, as every login that may connect there does."""
    from ..auth_schema import GRANT_SET_CONFIG

    backend._run(GRANT_SET_CONFIG.format(role=role), dbname=database)


def ensure_loader(backend, database: str, owner: str, password: str | None) -> str:
    """Fivetran's loader: may create schemas (which it then owns) and temporary tables in the
    project's database, which Fivetran's PostgreSQL destination requires, and nothing else: it is
    not a member of the owner, anon or authenticated roles, and reads no table it didn't make."""
    role = role_names(owner)["loader"]
    ensure_platform_roles(backend)
    if password is not None:
        _create_login(backend, role, password, LOADER_CONN_LIMIT, "NOBYPASSRLS")
    backend._run(f"GRANT CONNECT, CREATE, TEMPORARY ON DATABASE {_ident(database)} TO {_ident(role)}")
    ensure_lookup(backend, database)
    _keep_set_config(backend, database, role)
    return role


def ensure_reader(backend, database: str, owner: str, password: str | None, tables: list[tuple[str, str]]) -> str:
    """Fivetran's reader: SELECT on exactly `tables` (and USAGE on their schemas), read-only
    transactions. Grants on tables no longer chosen are revoked."""
    from psycopg import sql

    role = role_names(owner)["reader"]
    ensure_platform_roles(backend)
    if password is not None:
        _create_login(backend, role, password, READER_CONN_LIMIT, "BYPASSRLS")
    backend._run(f"GRANT CONNECT ON DATABASE {_ident(database)} TO {_ident(role)}")
    ensure_lookup(backend, database)
    backend._run(f"ALTER ROLE {_ident(role)} SET default_transaction_read_only = on")
    _keep_set_config(backend, database, role)
    have = backend._run("SELECT table_schema, table_name FROM information_schema.role_table_grants "
                        "WHERE grantee = %s AND privilege_type = 'SELECT'", (role,), dbname=database, fetch=True)
    want = {(s, t) for s, t in tables}
    for s, t in have:
        if (s, t) not in want:
            backend._run(sql.SQL("REVOKE ALL ON {}.{} FROM {}").format(sql.Identifier(s), sql.Identifier(t),
                                                                     sql.Identifier(role)), dbname=database)
    for s, t in sorted(want):
        backend._run(sql.SQL("GRANT USAGE ON SCHEMA {} TO {}").format(sql.Identifier(s), sql.Identifier(role)),
                     dbname=database)
        backend._run(sql.SQL("GRANT SELECT ON {}.{} TO {}").format(sql.Identifier(s), sql.Identifier(t),
                                                                 sql.Identifier(role)), dbname=database)
    return role


def drop_login(backend, role: str, database: str | None, owner: str | None) -> None:
    """Remove a login: its sessions end, what it owns in the database goes to the owner (a loader's
    schemas: the data stays the project's), its grants go, then the role."""
    from psycopg import sql

    found = backend._run("SELECT oid FROM pg_catalog.pg_roles WHERE rolname = %s", (role,), fetch=True)
    if not found:
        return
    oid = found[0][0]
    backend._run("SELECT pg_catalog.pg_terminate_backend(pid) FROM pg_catalog.pg_stat_activity WHERE usename = %s",
                 (role,))
    if database and backend.database_exists(database):
        if owner:
            backend._run(sql.SQL("REASSIGN OWNED BY {} TO {}").format(sql.Identifier(role), sql.Identifier(owner)),
                         dbname=database)
        backend._run(sql.SQL("DROP OWNED BY {}").format(sql.Identifier(role)), dbname=database)
        backend._run(sql.SQL("REVOKE ALL ON DATABASE {} FROM {}").format(sql.Identifier(database), sql.Identifier(role)))
    backend._run(sql.SQL("DROP ROLE {}").format(sql.Identifier(role)))
    on_replicas(backend, role, oid)  # the read pooler's sessions, once the replicas have dropped it too


def terminate(backend, role: str) -> None:
    backend._run("SELECT pg_catalog.pg_terminate_backend(pid) FROM pg_catalog.pg_stat_activity WHERE usename = %s",
                 (role,))
    on_replicas(backend, role)


# ---- the read-only string: the region's replicas -------------------------------------------------------

# Physical standbys streaming from this engine (a logical walsender is connected to a database; a
# physical one isn't). The lag is replay_lag; Postgres shows NULL there once a standby has caught
# up and nothing new was written, which is no lag at all when nothing is left to replay.
REPLICAS_SQL = """
SELECT pg_catalog.host(r.client_addr), r.state, EXTRACT(epoch FROM r.replay_lag)::float8,
       pg_catalog.pg_wal_lsn_diff(CASE WHEN pg_catalog.pg_is_in_recovery() THEN pg_catalog.pg_last_wal_replay_lsn()
                                       ELSE pg_catalog.pg_current_wal_lsn() END, r.replay_lsn)::float8
  FROM pg_catalog.pg_stat_replication r JOIN pg_catalog.pg_stat_activity a ON a.pid OPERATOR(pg_catalog.=) r.pid
 WHERE a.datname IS NULL
"""
WAL_NOW_SQL = ("SELECT (CASE WHEN pg_catalog.pg_is_in_recovery() THEN pg_catalog.pg_last_wal_replay_lsn() "
               "ELSE pg_catalog.pg_current_wal_lsn() END)::text")
REPLICA_STATUS_TTL_S = 15.0
CATCH_UP_S = 5.0
_replica_status: dict = {}


def replicas(backend) -> list[dict]:
    """The engine's streaming standbys, as its primary sees them (pg_stat_replication)."""
    out = []
    for addr, state, lag, behind in backend._run(REPLICAS_SQL, fetch=True) or []:
        lag_s = lag if lag is not None else (0.0 if behind is not None and behind <= 0 else None)
        out.append({"address": addr, "streaming": state == "streaming", "lag_s": lag_s, "behind_bytes": behind})
    return out


def replica_status(backend) -> dict:
    """For the read string: how many replicas stream from the primary and how far behind the
    furthest is, in seconds (None: not known). Cached for a few seconds; never raises."""
    key, now = id(backend), time.monotonic()
    hit = _replica_status.get(key)
    if hit and now - hit[0] < REPLICA_STATUS_TTL_S:
        return dict(hit[1])
    try:
        rs = [r for r in replicas(backend) if r["streaming"]]
        lags = [r["lag_s"] for r in rs if r["lag_s"] is not None]
        st = {"replicas": len(rs), "lag_s": round(max(lags), 3) if lags else None}
    except Exception:  # noqa: BLE001 - the page shows "unknown"; the string itself still works
        log.warning("could not read the engine's replication status", exc_info=True)
        st = {"replicas": None, "lag_s": None}
    _replica_status[key] = (now, st)
    return dict(st)


def replica_port(backend) -> int:
    """Where each replica listens: the engine's own port (every CloudNativePG instance listens on
    the same one), unless CP_PG_ENDPOINT_REPLICA_PORT says otherwise (a local test's standby)."""
    return int(os.environ.get("CP_PG_ENDPOINT_REPLICA_PORT") or getattr(backend, "port", 5432))


def _replica_conn(backend, address: str):
    import psycopg

    # The admin URL's credentials and TLS, at the replica's own address (the control plane may reach
    # every engine instance: k8s/engine-netpol.yaml).
    return psycopg.connect(backend.url, host=address, port=replica_port(backend), autocommit=True, connect_timeout=5)


def on_replicas(backend, role: str, role_oid: int | None = None) -> int:
    """End `role`'s sessions on every streaming replica as well (where the read pooler's server
    connections are). First each replica is given a few seconds to replay what the primary has
    written so far, so the new password (or the role's removal) is in force there before the
    sessions end and a client can't sign straight back in with the old one. Sessions are found by
    the role's OID (`role_oid`, taken before a DROP ROLE: once the drop is replayed their usename
    reads NULL). Best effort: a replica that can't be reached is logged (it isn't serving the read
    pooler either). Returns how many replicas were done."""
    if not hasattr(backend, "url"):
        return 0
    try:
        addrs = [r["address"] for r in replicas(backend) if r["streaming"] and r["address"]]
        if not addrs:
            return 0
        if role_oid is None:
            found = backend._run("SELECT oid FROM pg_catalog.pg_roles WHERE rolname = %s", (role,), fetch=True)
            if not found:
                return 0
            role_oid = found[0][0]
        target = backend._run(WAL_NOW_SQL, fetch=True)[0][0]
    except Exception:  # noqa: BLE001
        log.warning("could not list the engine's replicas to end %s's sessions there", role, exc_info=True)
        return 0
    done = 0
    for addr in addrs:
        try:
            with _replica_conn(backend, addr) as c:
                deadline = time.monotonic() + CATCH_UP_S
                while not c.execute("SELECT COALESCE(pg_catalog.pg_last_wal_replay_lsn() >= %s::pg_lsn, true)",
                                    (target,)).fetchone()[0]:
                    if time.monotonic() > deadline:
                        log.warning("replica %s hasn't replayed %s yet; ending %s's sessions there anyway", addr,
                                    target, role)
                        break
                    time.sleep(0.1)
                c.execute("SELECT pg_catalog.pg_terminate_backend(pid) FROM pg_catalog.pg_stat_activity "
                          "WHERE usesysid = %s::oid", (int(role_oid),))
                done += 1
        except Exception:  # noqa: BLE001
            log.warning("could not end %s's sessions on the replica at %s", role, addr)
    return done


def replica_sessions(backend, roles: list[str]) -> set[str]:
    """Which of `roles` have sessions on any replica (read-only connections are activity too)."""
    busy: set[str] = set()
    if not roles or not hasattr(backend, "url"):
        return busy
    for r in replicas(backend):
        if not (r["streaming"] and r["address"]):
            continue
        try:
            with _replica_conn(backend, r["address"]) as c:
                busy |= {u for (u,) in c.execute("SELECT DISTINCT usename FROM pg_catalog.pg_stat_activity "
                                                  "WHERE usename = ANY(%s)", (list(roles),)).fetchall()}
        except Exception:  # noqa: BLE001
            log.warning("could not sample sessions on the replica at %s", r["address"])
    return busy


# ---- the project's row ------------------------------------------------------------------------------------

def plan_limit(db, proj) -> int:
    from ...metering import project_plan

    return CONN_LIMITS.get(project_plan(db, proj).name, CONN_LIMITS["free"])


def store_reveal(db, platform, proj, row, password: str) -> None:
    """Keep a new password only until it is revealed (or replaced)."""
    from ...crypto import put_secret, secret_ref

    retire_reveal(db, row)
    sec = put_secret(db, platform.vault, tenant_id=proj.tenant_id, project_id=proj.id, region=proj.region,
                     name="pg-endpoint-password", value=password)
    row.reveal_ref, row.password_set_at, row.revealed_at = secret_ref(sec), clock.now(), None


def retire_reveal(db, row) -> None:
    from ...models import Secret

    if row.reveal_ref:
        sec = db.get(Secret, row.reveal_ref.split("/")[-1].split("#")[0])
        if sec is not None and sec.deleted_at is None:
            sec.deleted_at = clock.now()
    row.reveal_ref = None


def addresses(settings, backend) -> dict:
    """Where clients connect: the transaction and session poolers (pooler mode), or the engine; and,
    when the deployment offers it, the read pooler (the region's replicas). The read address is
    only ever added: it never replaces either of the other two."""
    if mode(settings) == "pooler":
        tx = (settings.pg_endpoint_host, settings.pg_endpoint_port)
        se = (settings.pg_endpoint_session_host or settings.pg_endpoint_host, settings.pg_endpoint_session_port)
        out = {"transaction": tx, "session": se, "sslmode": "require", "pooled": True}
    else:
        host = settings.pg_endpoint_host or backend.public_host
        port = settings.pg_endpoint_port if settings.pg_endpoint_host else backend.public_port
        ssl = "require" if backend.sslmode else "prefer"
        out = {"transaction": (host, port), "session": (host, port), "sslmode": ssl, "pooled": False}
    if getattr(settings, "pg_endpoint_read_host", ""):
        out["read"] = (settings.pg_endpoint_read_host, settings.pg_endpoint_read_port)
    return out


READ_NOTE = ("Read-only (replicas, same region): reads from this region's replicas, never the primary. "
             "Eventually consistent: typically less than a second behind, so a row you just wrote may "
             "not be there yet. Writes are refused (cannot execute ... in a read-only transaction). "
             "Unavailable while no replica is healthy; the other two strings keep working.")


def uri(user: str, host: str, port: int, database: str, sslmode: str, password: str = "[YOUR-PASSWORD]") -> str:
    from urllib.parse import quote

    return f"postgresql://{quote(user, safe='')}:{quote(password, safe='[]-')}@{host}:{port}/{quote(database, safe='')}" \
           f"?sslmode={sslmode}"


def view(settings, backend, row, proj) -> dict:
    out = {"available": bool(mode(settings)), "mode": mode(settings) or None, "enabled": bool(row and row.enabled),
           "presets": preset_view(), "allow_list": {"cidrs": [], "presets": []}}
    if row is None:
        return out
    out["allow_list"] = {"cidrs": list(row.cidrs or []), "presets": list(row.presets or [])}
    out.update(status=row.status, status_detail=row.status_detail, connection_limit=row.conn_limit,
               password_available=bool(row.reveal_ref),
               password_set_at=row.password_set_at.isoformat() if row.password_set_at else None,
               revealed_at=row.revealed_at.isoformat() if row.revealed_at else None,
               open=bool(effective_cidrs(row)))
    if row.enabled and backend is not None:
        a = addresses(settings, backend)
        th, tp = a["transaction"]
        sh, sp = a["session"]
        out["connection"] = {
            "user": row.login_role, "database": row.database, "sslmode": a["sslmode"], "pooled": a["pooled"],
            "transaction": {"host": th, "port": tp, "uri": uri(row.login_role, th, tp, row.database, a["sslmode"])},
            "session": {"host": sh, "port": sp, "uri": uri(row.login_role, sh, sp, row.database, a["sslmode"])},
            "psql": f"psql \"{uri(row.login_role, sh, sp, row.database, a['sslmode'])}\""}
        if a.get("read"):
            rh, rp = a["read"]
            out["connection"]["read"] = {
                "host": rh, "port": rp, "uri": uri(row.login_role, rh, rp, row.database, a["sslmode"]),
                "read_only": True, "consistency": "eventual", "note": READ_NOTE, **replica_status(backend)}
    return out


def enable(db, platform, proj, by: str | None):
    """Turn the endpoint on (or re-apply it): the login exists with a new password, waiting to be
    revealed. Returns the row."""
    from ...models import StrataPgEndpoint

    backend = engine(platform)
    database, owner = main_database(db, proj)
    row = db.get(StrataPgEndpoint, proj.id)
    if row is None:
        row = StrataPgEndpoint(project_id=proj.id, tenant_id=proj.tenant_id, login_role=role_names(owner)["direct"],
                               database=database, cidrs=[], presets=[], created_by=by)
        db.add(row)
    limit = plan_limit(db, proj)
    password = new_password()
    db.commit()  # nothing held open on the store while the engine works
    ensure_direct(backend, database, owner, password, limit)
    row = db.get(StrataPgEndpoint, proj.id)
    row.enabled, row.status, row.status_detail = True, "on", None
    row.login_role, row.database, row.conn_limit = role_names(owner)["direct"], database, limit
    store_reveal(db, platform, proj, row, password)
    return row


def disable(db, platform, proj) -> None:
    """Off: the person's login is dropped (sessions end), the allow-list is kept for next time but
    lets nothing in. Fivetran's logins are Fivetran's to remove (strata/fivetran)."""
    from ...models import StrataPgEndpoint

    row = db.get(StrataPgEndpoint, proj.id)
    if row is None:
        return
    backend = engine(platform)
    database, owner = row.database, None
    try:
        database, owner = main_database(db, proj)
    except errors.ControlPlaneError:
        pass
    db.commit()
    drop_login(backend, row.login_role, database, owner)
    row = db.get(StrataPgEndpoint, proj.id)
    row.enabled, row.status, row.status_detail = False, "off", None
    retire_reveal(db, row)


def rotate(db, platform, proj):
    from ...models import StrataPgEndpoint

    row = db.get(StrataPgEndpoint, proj.id)
    if row is None or not row.enabled:
        raise errors.Conflict("the Postgres endpoint is off", next_step="Turn it on in Connect first.")
    backend = engine(platform)
    password = new_password()
    db.commit()
    _set_password(backend, row.login_role, password)
    terminate(backend, row.login_role)  # sessions signed in with the old password end
    row = db.get(StrataPgEndpoint, proj.id)
    store_reveal(db, platform, proj, row, password)
    return row


def reveal(db, platform, proj) -> str:
    """The new password, once: its secret is retired as it is read."""
    from ...crypto import read_secret
    from ...models import StrataPgEndpoint

    row = db.get(StrataPgEndpoint, proj.id)
    if row is None or not row.enabled:
        raise errors.Conflict("the Postgres endpoint is off", next_step="Turn it on in Connect first.")
    if not row.reveal_ref:
        raise errors.Conflict("the password was already shown once and isn't kept",
                              next_step="Rotate it to get a new password (connections using the old one stop).")
    value = read_secret(db, platform.vault, row.reveal_ref, tenant_id=row.tenant_id)
    retire_reveal(db, row)
    row.revealed_at = clock.now()
    return value


def converge(platform, row, db, proj) -> None:
    """Re-apply the login's grants (a restored main database is a new database without them)."""
    backend = engine(platform)
    database, owner = main_database(db, proj)
    ensure_direct(backend, database, owner, None, row.conn_limit)
    row.database = database


def purge(db, platform, project_id: str) -> None:
    """A deleted project's endpoint row (its roles go with the project's database owner)."""
    from ...models import StrataPgEndpoint

    row = db.get(StrataPgEndpoint, project_id)
    if row is None:
        return
    retire_reveal(db, row)
    db.delete(row)
