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
# The per-project connection ceiling (TM-ENGINE-11): every login of one project together (the
# person's, Fivetran's loader and reader, dbt's: its threads, at most dbt.runner.MAX_THREADS, + 4)
# may hold at most a quarter of the engine's max_connections (400: 100), so no project can take the
# engine's connections from the others. The person's login gets what the others leave
# (direct_limit_cap: 73 of 100), whatever its plan says; enforced whenever the limit is set.
# The Committed plan keeps its 200 (the owner's decision): its project may hold more than a quarter,
# but always leaves the engine a quarter for everyone else (400: the person's login at most 273).
PROJECT_CONN_SHARE = 4
DBT_CONN_LIMIT_MAX = 8 + 4
PROJECT_LOGINS = LOADER_CONN_LIMIT + READER_CONN_LIMIT + DBT_CONN_LIMIT_MAX  # what the other logins may hold


def direct_limit_cap(max_connections: int, wanted: int | None = None) -> int:
    """The most the person's login may hold. `wanted` is the plan's limit: the Committed plan's
    (CONN_LIMITS["committed"]) leaves the engine a quarter rather than taking at most one."""
    shared = max(1, max_connections // PROJECT_CONN_SHARE - PROJECT_LOGINS)
    if wanted is not None and wanted >= CONN_LIMITS["committed"]:
        return max(shared, max_connections - max_connections // PROJECT_CONN_SHARE - PROJECT_LOGINS)
    return shared


def capped_limit(backend, wanted: int) -> int:
    """`wanted` (the plan's limit for the person's login), within the project's ceiling."""
    mx = int(backend._run("SELECT pg_catalog.current_setting('max_connections')", fetch=True)[0][0])
    return min(int(wanted), direct_limit_cap(mx, int(wanted)))


MAX_CIDRS = 50
MIN_PREFIX = {4: 16, 6: 32}           # nothing wider than a /16 (IPv4) or a /32 (IPv6)
PASSWORD_CHARS = 32
# \Z, not $: Python's $ also matches before a trailing newline, and these names are rendered into
# pg_hba lines (pooler.rules) and quoted identifiers.
NAME = re.compile(r"^[a-z_][a-z0-9_]{0,62}\Z")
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
    if not NAME.fullmatch(name or ""):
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
                         "NOBYPASSRLS PASSWORD {}").format(
        sql.Identifier(POOLER_AUTH_USER), sql.Literal(scram_verifier(auth_password))))
    backend._run(sql.SQL("ALTER ROLE {} RESET ALL").format(sql.Identifier(POOLER_AUTH_USER)))  # only ours
    _install_lookup(backend, None)
    backend._run(f'GRANT CONNECT ON DATABASE postgres TO "{POOLER_AUTH_USER}"')
    size_auth_limit(backend)


# Run as the superuser in `postgres` and in every database a pooler login may open. CloudNativePG
# 1.28+ writes `auth_dbname = postgres` into pgbouncer.ini, so PgBouncer runs its auth_query in
# `postgres`; 1.25 set none (and refuses it as a parameter), and the query ran in the database the
# client asked for, so each such database has the function and the auth user's CONNECT too: Poolers
# still on an older operator's configuration (mid-upgrade) keep working. SECURITY DEFINER, so it
# can read pg_shadow; its search_path is pinned and every name is qualified. It gives a real verifier only for a role that is a direct member of
# cp_pooler_login, can log in, and is neither a superuser nor a replication role: through the public
# endpoint no other role can even be tried. For every other name it answers the same unusable
# verifier (UNUSABLE_VERIFIER: no password matches it), so PgBouncer goes on to pg_hba and refuses
# every name the same way: "no such user" would tell an address on no allow-list which logins exist
# (TM-PGEP-12). PUBLIC can't run it; the auth user can run nothing else.
UNUSABLE_VERIFIER = ("SCRAM-SHA-256$4096:" + "A" * 22 + "==$" + "A" * 43 + "=:" + "A" * 43 + "=")
LOOKUP_SQL = r"""
CREATE SCHEMA IF NOT EXISTS _cp_pooler;
REVOKE ALL ON SCHEMA _cp_pooler FROM PUBLIC;
CREATE OR REPLACE FUNCTION _cp_pooler.lookup(uname text)
  RETURNS TABLE (usename name, passwd text)
  LANGUAGE sql STABLE SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp AS
$f$
  SELECT uname::pg_catalog.name, COALESCE((
  SELECT s.passwd
    FROM pg_catalog.pg_shadow s
    JOIN pg_catalog.pg_roles r ON r.oid OPERATOR(pg_catalog.=) s.usesysid
   WHERE s.usename OPERATOR(pg_catalog.=) uname
     AND r.rolcanlogin AND NOT r.rolsuper AND NOT r.rolreplication
     AND (r.rolvaliduntil IS NULL OR r.rolvaliduntil OPERATOR(pg_catalog.>) pg_catalog.now())
     AND EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m
                   JOIN pg_catalog.pg_roles g ON g.oid OPERATOR(pg_catalog.=) m.roleid
                  WHERE m.member OPERATOR(pg_catalog.=) r.oid AND g.rolname OPERATOR(pg_catalog.=) 'cp_pooler_login')),
  'SCRAM-SHA-256$4096:AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=')
$f$;
REVOKE ALL ON FUNCTION _cp_pooler.lookup(text) FROM PUBLIC;
"""  # a literal: deploy/aws/pg_read_check.py reads it with ast.literal_eval

# The schema and the function, as the pooler must find them: both the superuser's.
LOOKUP_OWNERS_SQL = """
SELECT n.oid IS NOT NULL AND coalesce(ns.rolsuper, false) AND p.oid IS NOT NULL AND coalesce(fs.rolsuper, false)
       AND coalesce(p.prosecdef, false)
  FROM (SELECT 1) one
  LEFT JOIN pg_catalog.pg_namespace n ON n.nspname OPERATOR(pg_catalog.=) '_cp_pooler'
  LEFT JOIN pg_catalog.pg_roles ns ON ns.oid OPERATOR(pg_catalog.=) n.nspowner
  LEFT JOIN pg_catalog.pg_proc p ON p.pronamespace OPERATOR(pg_catalog.=) n.oid
        AND p.proname OPERATOR(pg_catalog.=) 'lookup'
        AND p.proargtypes OPERATOR(pg_catalog.=) '25'::pg_catalog.oidvector
  LEFT JOIN pg_catalog.pg_roles fs ON fs.oid OPERATOR(pg_catalog.=) p.proowner
"""


def _install_lookup(backend, database: str | None) -> None:
    """LOOKUP_SQL in `database` (None: the admin database), then checked: the schema and the
    function must be the superuser's (a platform session that became the tenant would have made
    them the tenant's, TM-PGEP-2). If not, the schema is moved aside and they are made again; still
    not, and nothing is granted."""
    from ...adapters.mercury import RESERVED_SCHEMAS_SQL

    for attempt in range(2):
        backend._run(RESERVED_SCHEMAS_SQL + LOOKUP_SQL, dbname=database)
        if backend._run(LOOKUP_OWNERS_SQL, dbname=database, fetch=True)[0][0]:
            break
        log.warning("the pooler's lookup in %s wasn't the superuser's; making it again", database or "postgres")
        # A superuser's schema holding someone else's function: the function goes (the schema then
        # passes the guard); someone else's schema: moved aside by RESERVED_SCHEMAS_SQL above.
        backend._run("DO $d$ BEGIN IF EXISTS (SELECT 1 FROM pg_catalog.pg_namespace n JOIN pg_catalog.pg_roles r "
                     "ON r.oid OPERATOR(pg_catalog.=) n.nspowner WHERE n.nspname OPERATOR(pg_catalog.=) '_cp_pooler' "
                     "AND r.rolsuper) THEN DROP FUNCTION IF EXISTS _cp_pooler.lookup(text); END IF; END $d$",
                     dbname=database)
    else:
        raise RuntimeError(f"the pooler's lookup in {database or 'postgres'} isn't the superuser's")
    backend._run(f'GRANT USAGE ON SCHEMA _cp_pooler TO "{POOLER_AUTH_USER}"', dbname=database)
    backend._run(f'GRANT EXECUTE ON FUNCTION _cp_pooler.lookup(text) TO "{POOLER_AUTH_USER}"', dbname=database)


def ensure_lookup(backend, database: str) -> None:
    """The auth_query in a project's database (see LOOKUP_SQL). The tenant owns that database and may
    create schemas, so a `_cp_pooler` that isn't the superuser's is moved aside first
    (RESERVED_SCHEMAS_SQL), and the owners are checked after (_install_lookup): the function the
    pooler calls is always the platform's. The auth user gets CONNECT on this database, USAGE on
    the schema and EXECUTE on the function: nothing else."""
    # Only behind a pooler: direct mode (a development server) has no auth user and no auth_query.
    if not backend._run("SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = %s", (POOLER_AUTH_USER,), fetch=True):
        return
    _install_lookup(backend, database)
    new = not backend._run("SELECT pg_catalog.has_database_privilege(%s, %s, 'CONNECT')",
                           (POOLER_AUTH_USER, database), fetch=True)[0][0]
    backend._run(f"GRANT CONNECT ON DATABASE {_ident(database)} TO {_ident(POOLER_AUTH_USER)}")
    if new:
        size_auth_limit(backend)


# cp_pooler_auth's connection limit (TM-PGEP-13). Without auth_dbname (CloudNativePG before 1.28;
# with it, one auth pool per pooler pod, in `postgres`, and this limit is generous) PgBouncer keeps
# an auth pool per (database, pooler pod): each project database where someone signed in recently
# holds an idle `cp_pooler_auth` connection on every pod the attempts reached, until PgBouncer's
# server_idle_timeout (deploy/aws/pg_endpoint.py PARAMETERS: 30 s) closes it. A fixed limit of 20
# was reached by twenty project databases x pods, after which every other project's login failed.
# The limit now follows the databases the auth user may open, for every pod (three Poolers, two
# instances each) with room for two connections each, and is capped at a third of the engine's
# non-reserved connections, so signing-in can never take the engine's connections from the
# projects themselves. Re-sized whenever a database is added (ensure_lookup) and on every
# controller start (ensure_platform_roles).
POOLER_PODS = 6
AUTH_CONNS_PER_POD = 2
AUTH_LIMIT_FLOOR = 20


def auth_limit(databases: int, max_connections: int, reserved: int) -> int:
    want = AUTH_LIMIT_FLOOR + max(databases, 1) * POOLER_PODS * AUTH_CONNS_PER_POD
    cap = max(AUTH_LIMIT_FLOOR, (max_connections - reserved) // 3)
    return min(want, cap)


def size_auth_limit(backend) -> int:
    from psycopg import sql

    (dbs, mx, reserved), = backend._run(
        "SELECT (SELECT count(*) FROM pg_catalog.pg_database d WHERE d.datallowconn "
        "        AND pg_catalog.has_database_privilege(%s, d.oid, 'CONNECT'))::int, "
        "pg_catalog.current_setting('max_connections')::int, "
        "pg_catalog.current_setting('superuser_reserved_connections')::int "
        "+ coalesce(pg_catalog.current_setting('reserved_connections', true), '0')::int",
        (POOLER_AUTH_USER,), fetch=True)
    limit = auth_limit(dbs, mx, reserved)
    backend._run(sql.SQL("ALTER ROLE {} CONNECTION LIMIT {}").format(sql.Identifier(POOLER_AUTH_USER),
                                                                     sql.Literal(limit)))
    return limit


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


def armed(backend, role: str) -> bool:
    """The login exists and can sign in: LOGIN, a password, in the pooler group. drop_login takes
    all three away before anything else (mercury.RealPostgres.disarm_role)."""
    rows = backend._run(
        "SELECT a.rolcanlogin AND a.rolpassword IS NOT NULL AND EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m "
        "JOIN pg_catalog.pg_roles g ON g.oid OPERATOR(pg_catalog.=) m.roleid WHERE m.member OPERATOR(pg_catalog.=) a.oid "
        "AND g.rolname OPERATOR(pg_catalog.=) %s) FROM pg_catalog.pg_authid a WHERE a.rolname OPERATOR(pg_catalog.=) %s",
        (POOLER_GROUP, role), fetch=True)
    return bool(rows and rows[0][0])


def ensure_direct(backend, database: str, owner: str, password: str | None, limit: int) -> str:
    """The person's login. `password` None keeps the current one (re-applying grants after a
    restore recreated the database, say): it never gives LOGIN, a password or a grant back to a
    login that drop_login took them from (a removal that failed half-way, then the controller's
    converge pass), nor makes one that isn't there. Returns the role."""
    role = role_names(owner)["direct"]
    ensure_platform_roles(backend)
    limit = capped_limit(backend, limit)
    if password is not None:
        _create_login(backend, role, password, limit, "NOBYPASSRLS")
    elif not armed(backend, role):
        log.warning("not re-applying %s: the login is gone or being removed", role)
        return role
    else:
        backend._run(f"ALTER ROLE {_ident(role)} CONNECTION LIMIT {int(limit)}")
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


# What the loader may not do with its CREATE on the database (TM-FIVETRAN-1): name a schema after a
# role, or after anything a role of this project could be called. Every session's default
# search_path is `"$user", public`, and "$user" is the CURRENT role: the person's login, the SQL
# editor and Mercury's read-write endpoints run as the owner role, the API as `<owner>_anon` /
# `<owner>_authenticated`. A schema `<owner>` made by the loader would come first in their
# search_path, so its tables would shadow the owner's and its functions would run AS the owner
# whenever the owner's code calls an unqualified name. An event trigger (the superuser's, in a
# `_cp_fivetran` schema the tenant can't touch; RESERVED_SCHEMAS_SQL) refuses, for the loader only,
# a CREATE SCHEMA or ALTER SCHEMA ... RENAME TO such a name, and the extension, publication,
# subscription, server and language commands the dbt sandbox refuses too. Nobody else is affected:
# the owner may still name its schemas as it likes. Loads into any other schema work as before.
def loader_guard_sql(loader: str, owner: str) -> str:
    for n in (loader, owner):
        if not NAME.fullmatch(n):
            raise errors.InvalidRequest("not a valid role name")
    like = owner.replace("_", "\\_") + "\\_%"
    return f"""
CREATE SCHEMA IF NOT EXISTS _cp_fivetran;
REVOKE ALL ON SCHEMA _cp_fivetran FROM PUBLIC;
CREATE OR REPLACE FUNCTION _cp_fivetran.guard() RETURNS event_trigger LANGUAGE plpgsql SECURITY INVOKER
  SET search_path = pg_catalog, pg_temp AS $f$
DECLARE r record; nm text;
BEGIN
  IF current_user OPERATOR(pg_catalog.<>) '{loader}' AND session_user OPERATOR(pg_catalog.<>) '{loader}' THEN
    RETURN;
  END IF;
  FOR r IN SELECT * FROM pg_catalog.pg_event_trigger_ddl_commands() LOOP
    IF r.object_type OPERATOR(pg_catalog.=) 'schema' THEN
      SELECT n.nspname::text INTO nm FROM pg_catalog.pg_namespace n WHERE n.oid OPERATOR(pg_catalog.=) r.objid;
      IF nm IS NULL OR EXISTS (SELECT 1 FROM pg_catalog.pg_roles x WHERE x.rolname::text OPERATOR(pg_catalog.=) nm)
         OR nm OPERATOR(pg_catalog.=) '{owner}' OR nm OPERATOR(pg_catalog.~~) '{like}'
         OR nm OPERATOR(pg_catalog.~) '^(cp|pg)_' THEN
        RAISE EXCEPTION 'Fivetran''s loader may not name a schema %: it is (or could be) a role''s name', nm
          USING ERRCODE = '42501';
      END IF;
    END IF;
    IF r.command_tag OPERATOR(pg_catalog.=) ANY (ARRAY['CREATE EXTENSION', 'ALTER EXTENSION', 'CREATE PUBLICATION',
       'CREATE SUBSCRIPTION', 'CREATE FOREIGN DATA WRAPPER', 'CREATE SERVER', 'CREATE USER MAPPING',
       'CREATE LANGUAGE', 'CREATE EVENT TRIGGER']) THEN
      RAISE EXCEPTION '% is not allowed for Fivetran''s loader', r.command_tag USING ERRCODE = '42501';
    END IF;
  END LOOP;
END $f$;
REVOKE ALL ON FUNCTION _cp_fivetran.guard() FROM PUBLIC;
DO $do$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_event_trigger WHERE evtname OPERATOR(pg_catalog.=) '_cp_fivetran_guard') THEN
    CREATE EVENT TRIGGER _cp_fivetran_guard ON ddl_command_end EXECUTE FUNCTION _cp_fivetran.guard();
  END IF;
END $do$;
"""


def ensure_loader(backend, database: str, owner: str, password: str | None) -> str:
    """Fivetran's loader: may create schemas (which it then owns) and temporary tables in the
    project's database, which Fivetran's PostgreSQL destination requires, and nothing else: it is
    not a member of the owner, anon or authenticated roles, reads no table it didn't make, and may
    not name a schema after a role (loader_guard_sql)."""
    from ...adapters.mercury import RESERVED_SCHEMAS_SQL

    role = role_names(owner)["loader"]
    ensure_platform_roles(backend)
    if password is None and not armed(backend, role):
        raise errors.Conflict("Fivetran's loader login is gone or being removed",
                              next_step="Set Strata up as a destination again.")
    # The guard first: the loader gets CREATE only once it is in force.
    backend._run(RESERVED_SCHEMAS_SQL + loader_guard_sql(role, owner), dbname=database)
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
    elif not armed(backend, role):
        raise errors.Conflict("Fivetran's reader login is gone or being removed",
                              next_step="Remove the replication and set it up again.")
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
    """Remove a login (mercury.RealPostgres.drop_role): first it can no longer be used at all (no
    LOGIN, no password, out of the pooler group and the owner role, no CONNECT, sessions ended);
    then what it owns goes to the owner where the owner owns the database (a loader's schemas: the
    data stays the project's), what it holds in any other database is dropped (another tenant can
    name this role in a grant or a policy of its own: that never keeps it alive), then the role,
    then its sessions on the replicas (on_replicas). If the drop fails after the first step, the
    role stays unusable and mercury.RoleNotDropped is raised: dropping it again finishes."""
    found = backend._run("SELECT oid FROM pg_catalog.pg_roles WHERE rolname = %s", (role,), fetch=True)
    if not found:
        return
    oid = found[0][0]
    try:
        backend.drop_role(role, database, reassign_to=owner)
    except Exception:
        try:
            on_replicas(backend, role, oid)  # disarmed there too, once replayed: end what is left
        except Exception:  # noqa: BLE001 - the first failure is the one to report
            log.warning("could not end %s's sessions on the replicas either", role)
        raise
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
# How long on_replicas keeps a lagging replica pending: as long as it may legitimately hold replay
# back (its max_standby_streaming_delay / max_standby_archive_delay: queries on a standby delay
# replay for up to that long per conflict), plus a margin, never more than CATCH_UP_MAX_S.
CATCH_UP_MARGIN_S = 15.0
CATCH_UP_MAX_S = 300.0
TERMINATE_EVERY_S = 0.2
_replica_status: dict = {}


class ReplicaRevocationIncomplete(errors.Unavailable):
    """A login's change (new password, removal) is in force on the primary, but a replica didn't
    replay it in time (or couldn't be reached), so sessions there signed in with the old password
    may remain. Raised after every replica was tried."""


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
    connections are), and keep ending them until that replica has replayed the primary's WAL as of
    now (the new password, or the role's removal): until then the old password still signs in
    there (PgBouncer's auth_query and the server's own check both run on the standby), and Postgres
    never ends a session because its password changed. So each replica stays pending, its
    sessions of the role ended every TERMINATE_EVERY_S, until it has replayed, then they are ended
    once more; a replica may take as long as its max_standby_*_delay allows (any tenant can hold
    replay back that long with a query on the standby), plus CATCH_UP_MARGIN_S. Sessions are found
    by the role's OID (`role_oid`, taken before a DROP ROLE: once the drop is replayed their usename
    reads NULL). A replica that doesn't catch up in time, or can't be reached, raises
    ReplicaRevocationIncomplete once every replica was tried. Returns how many replicas were done."""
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
    except Exception as exc:  # noqa: BLE001
        log.warning("could not list the engine's replicas to end %s's sessions there", role, exc_info=True)
        raise ReplicaRevocationIncomplete(
            "the change is in force on the primary, but the replicas couldn't be listed to end the login's "
            "sessions there", next_step="Try again in a minute.", retry_after=60) from exc
    pending: dict = {}
    failed: list[str] = []
    for addr in addrs:
        try:
            c = _replica_conn(backend, addr)
            pending[addr] = (c, time.monotonic() + _catch_up_bound(c))
        except Exception:  # noqa: BLE001
            failed.append(f"{addr} (unreachable)")
    done = 0
    try:
        while pending:
            for addr, (c, deadline) in list(pending.items()):
                try:
                    # Replayed first, then the sessions end: once a check says replayed, no session
                    # signed in with the old password can start there any more.
                    replayed = c.execute("SELECT COALESCE(pg_catalog.pg_last_wal_replay_lsn() >= %s::pg_lsn, true)",
                                         (target,)).fetchone()[0]
                    c.execute("SELECT pg_catalog.pg_terminate_backend(pid) FROM pg_catalog.pg_stat_activity "
                              "WHERE usesysid = %s::oid", (int(role_oid),))
                except Exception:  # noqa: BLE001
                    failed.append(f"{addr} (connection lost)")
                    pending.pop(addr)[0].close()
                    continue
                if replayed:
                    done += 1
                    pending.pop(addr)[0].close()
                elif time.monotonic() > deadline:
                    failed.append(f"{addr} (hasn't replayed {target})")
                    pending.pop(addr)[0].close()
            if pending:
                time.sleep(TERMINATE_EVERY_S)
    finally:
        for c, _ in pending.values():
            c.close()
    if failed:
        log.error("ending %s's sessions on the replicas is incomplete: %s", role, ", ".join(failed))
        raise ReplicaRevocationIncomplete(
            f"the change is in force on the primary, but {len(failed)} replica(s) didn't apply it in time, so "
            "read-only sessions using the old password may remain there",
            next_step="Try again once the replicas have caught up (the page shows their lag).", retry_after=60,
            replicas=failed)
    return done


def _catch_up_bound(c) -> float:
    rows = c.execute("SELECT setting::int FROM pg_catalog.pg_settings "
                     "WHERE name IN ('max_standby_streaming_delay', 'max_standby_archive_delay')").fetchall()
    ms = [v for (v,) in rows]
    if any(v < 0 for v in ms):  # -1: a conflicting query may hold replay back for ever
        return CATCH_UP_MAX_S
    return min(CATCH_UP_MAX_S, max(ms, default=30000) / 1000.0 + CATCH_UP_MARGIN_S)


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
        # require unless the operator gave the poolers a publicly verifiable certificate (TM-PGEP-3).
        ssl = getattr(settings, "pg_endpoint_sslmode", "") or "require"
        out = {"transaction": tx, "session": se, "sslmode": ssl if ssl in ("verify-ca", "verify-full") else "require",
               "pooled": True}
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
    limit = capped_limit(backend, plan_limit(db, proj))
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
    lets nothing in. Fivetran's logins are Fivetran's to remove (strata/fivetran).

    The row is off ("disabling") before the engine is touched: the pooler's rules stop naming the
    login and the converge pass never re-grants it. drop_login makes the login unusable first; if
    dropping it then fails, the row says "disable_failed" and the controller's pass tries again
    (retry_disabled). If even that first step failed (the engine unreachable), the error is the
    caller's, and the row stays "disabling" for the controller to finish."""
    from ...adapters.mercury import RoleNotDropped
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
    row.enabled, row.status, row.status_detail = False, "disabling", None
    retire_reveal(db, row)
    db.commit()
    try:
        drop_login(backend, row.login_role, database, owner)
    except RoleNotDropped as exc:
        row = db.get(StrataPgEndpoint, proj.id)
        row.status = "disable_failed"
        row.status_detail = "The login can no longer sign in; removing it from the engine is retried."[:300]
        db.commit()
        log.warning("turning off %s's endpoint: %s", proj.id, exc)
        return
    except ReplicaRevocationIncomplete:
        row = db.get(StrataPgEndpoint, proj.id)
        row.status, row.status_detail = "off", "Removed; ending its sessions on a replica didn't finish."
        db.commit()
        raise
    row = db.get(StrataPgEndpoint, proj.id)
    row.status, row.status_detail = "off", None


def retry_disabled(platform, row, db) -> None:
    """The controller's pass: finish removing the login of an endpoint turned off whose removal
    didn't complete ("disabling", "disable_failed")."""
    from ...models import Project

    backend = engine(platform)
    database, owner = row.database, None
    proj = db.get(Project, row.project_id)
    if proj is not None and proj.deleted_at is None:
        try:
            database, owner = main_database(db, proj)
        except errors.ControlPlaneError:
            pass
    project_id = row.project_id
    db.commit()
    drop_login(backend, row.login_role, database, owner)
    from ...models import StrataPgEndpoint

    row = db.get(StrataPgEndpoint, project_id)
    if row is not None and not row.enabled:
        row.status, row.status_detail = "off", None


def rotate(db, platform, proj):
    """A new password: set, kept for its one reveal, then every session signed in with the old one
    ends, on the primary and on each replica once it has replayed the change (on_replicas). If a
    replica can't be confirmed, the new password is still the one in force and revealable, and
    ReplicaRevocationIncomplete says so."""
    from ...models import StrataPgEndpoint

    row = db.get(StrataPgEndpoint, proj.id)
    if row is None or not row.enabled:
        raise errors.Conflict("the Postgres endpoint is off", next_step="Turn it on in Connect first.")
    backend = engine(platform)
    password = new_password()
    db.commit()
    _set_password(backend, row.login_role, password)
    row = db.get(StrataPgEndpoint, proj.id)
    store_reveal(db, platform, proj, row, password)
    db.commit()
    terminate(backend, row.login_role)  # sessions signed in with the old password end
    return db.get(StrataPgEndpoint, proj.id)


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
    """Re-apply the login's grants (a restored main database is a new database without them). A
    login that is gone or was disarmed (a removal that failed half-way) gets nothing back: the row
    says so, and turning the endpoint off and on again makes a new one."""
    backend = engine(platform)
    database, owner = main_database(db, proj)
    if not armed(backend, row.login_role):
        row.status, row.status_detail = "error", "The login is missing: turn the endpoint off and on again."
        return
    row.conn_limit = capped_limit(backend, row.conn_limit)
    ensure_direct(backend, database, owner, None, row.conn_limit)
    row.database = database
    if row.status == "error":
        row.status, row.status_detail = "on", None


def purge(db, platform, project_id: str) -> None:
    """A deleted project's endpoint row (its roles go with the project's database owner)."""
    from ...models import StrataPgEndpoint

    row = db.get(StrataPgEndpoint, project_id)
    if row is None:
        return
    retire_reveal(db, row)
    db.delete(row)
