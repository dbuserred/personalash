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
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
from functools import lru_cache
from pathlib import Path

from ... import clock, errors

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


# Run in the `postgres` database (the pooler's auth_dbname) as the superuser. SECURITY DEFINER, so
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

    if not backend._run("SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = %s", (role,), fetch=True):
        return
    backend._run("SELECT pg_catalog.pg_terminate_backend(pid) FROM pg_catalog.pg_stat_activity WHERE usename = %s",
                 (role,))
    if database and backend.database_exists(database):
        if owner:
            backend._run(sql.SQL("REASSIGN OWNED BY {} TO {}").format(sql.Identifier(role), sql.Identifier(owner)),
                         dbname=database)
        backend._run(sql.SQL("DROP OWNED BY {}").format(sql.Identifier(role)), dbname=database)
        backend._run(sql.SQL("REVOKE ALL ON DATABASE {} FROM {}").format(sql.Identifier(database), sql.Identifier(role)))
    backend._run(sql.SQL("DROP ROLE {}").format(sql.Identifier(role)))


def terminate(backend, role: str) -> None:
    backend._run("SELECT pg_catalog.pg_terminate_backend(pid) FROM pg_catalog.pg_stat_activity WHERE usename = %s",
                 (role,))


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
    """Where clients connect: the transaction and session poolers (pooler mode), or the engine."""
    if mode(settings) == "pooler":
        tx = (settings.pg_endpoint_host, settings.pg_endpoint_port)
        se = (settings.pg_endpoint_session_host or settings.pg_endpoint_host, settings.pg_endpoint_session_port)
        return {"transaction": tx, "session": se, "sslmode": "require", "pooled": True}
    host = settings.pg_endpoint_host or backend.public_host
    port = settings.pg_endpoint_port if settings.pg_endpoint_host else backend.public_port
    ssl = "require" if backend.sslmode else "prefer"
    return {"transaction": (host, port), "session": (host, port), "sslmode": ssl, "pooled": False}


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
