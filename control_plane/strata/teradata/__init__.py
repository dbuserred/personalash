"""Elastic Compute on Teradata Database: a project's EC is the Teradata system its owner attaches.

Without an attached system, EC is the simulated compute allocation it always was (Vector search
runs on pgvector either way and never needs Teradata). With one:
  * the connection (host, port, user, default database, logon mechanism and TLS mode) is kept in
    `strata_teradata_connections`; the password only in the regional secret store, by reference.
    It is write-only: no response, log or audit entry carries it, and it is never in a process's
    arguments (the driver is a library in this process).
  * attaching, and enabling EC, run a readiness check that signs in and runs `SELECT 1`.
  * the `teradata_*` tools (ported from tdsql-mcp: query, statement, explain, describe, list tables
    and databases, syntax help) are offered on the project's MCP server and to the assistant, and
    the dashboard has a small SQL runner.

Every query:
  * is read-only unless it comes through `teradata_execute_statement` (read-write agents and
    editors only): one statement, a SELECT / WITH / HELP / SHOW / EXPLAIN that doesn't name a
    writing keyword, a table operator's OUT TABLE or WRITE_NOS, run with auto-commit off and
    rolled back afterwards;
  * goes to the address that was checked just before connecting, after the host name resolved
    only to public addresses (CP_ALLOW_PRIVATE_WEBHOOKS allows private ones, as for every other
    tenant-chosen target), with COP discovery and certificate revocation fetches off so the driver
    makes no other lookups or requests;
  * is bounded: a per-project and a process-wide cap on queries at once, a logon and a request
    timeout, a wall-clock deadline that cancels it from here, and results capped like Postgres's
    (rows, 4 MB in all, 64 KB a value, with `truncated`);
  * is logged to the project's logs as service `strata-ec`, with its SQL redacted (literals
    replaced, cut short) and hashed, and Teradata's own error text reduced to its code.

The driver (`teradatasql`) is imported only when a query runs, so the app runs without it.

A system can also be reached through its Teradata Query Service (HTTPS REST, `qs.py`) instead of the
driver: the same tools, checks, caps, timeouts and logs. And a project's owner can connect a
Teradata cloud account (ClearScape Analytics Experience, `cloud.py`) to list, start, stop, create and
attach its environments (docs/teradata-apis.md says which of Teradata's APIs these use).
"""
from __future__ import annotations

import hashlib
import importlib
import ipaddress
import re
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from ... import errors, shared

SYNTAX_DIR = Path(__file__).with_name("syntax")
DEFAULT_PORT = 1025
QUERY_TIMEOUT_S = 30         # the driver's request_timeout: Teradata stops the request
DEADLINE_S = 40.0            # then this process cancels it, if the driver's timeout didn't fire
LOGON_TIMEOUT_S = 15
CONNECT_TIMEOUT_MS = 10_000
PER_PROJECT = 2              # queries of one project at once (per region with Valkey, else per API process) ...
MAX_AT_ONCE = 16             # ... and of every project together, in this API process
SLOT_WAIT_S = 5.0            # how long a query waits for a slot before it is refused (retryable)
SLOT_TTL_S = 120.0           # a slot a dead process held is free again after this (> DEADLINE_S + SLOT_WAIT_S)
MAX_ROWS = 1000              # the dashboard's runner
TOOL_ROWS = 200              # what a tool returns to a model
MAX_SQL = 100_000
LOGMECHS = ("TD2", "LDAP")   # password logons; BROWSER, KRB5, JWT and the rest would act as this server
SSLMODES = ("DISABLE", "ALLOW", "PREFER", "REQUIRE", "VERIFY-CA", "VERIFY-FULL")
HOSTNAME = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(?:\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$")
# Cloud metadata services, refused even where private addresses are allowed.
METADATA = frozenset(ipaddress.ip_address(a) for a in ("169.254.169.254", "fd00:ec2::254", "100.100.100.200"))


class TeradataUnavailable(errors.ControlPlaneError):
    """The Teradata system couldn't be reached or signed in to. The message is safe to show."""
    status_code, code = 502, "teradata_unavailable"


# ---- the connection ------------------------------------------------------------------------------

METHODS = ("native", "query_service")


@dataclass(frozen=True)
class Config:
    host: str
    port: int = DEFAULT_PORT
    user: str = ""
    database: str | None = None
    logmech: str = "TD2"
    sslmode: str = "PREFER"
    encryptdata: bool = True
    # How it is reached: the native driver, or its Query Service (qs.py) at
    # https://host:port{path}/systems/{system}, signed in with `auth` (basic | bearer | lake).
    method: str = "native"
    path: str = ""
    system: str = "local"
    auth: str = "basic"
    tls: str = "verify"              # verify | ca (ca_pem) | unverified
    ca_pem: str | None = None
    org_id: str | None = None        # VantageCloud Lake JWT: the site's organization ID ...
    key_id: str | None = None        # ... and the key's name (the JWT's kid)
    cloud_env: str | None = None     # the cloud account's environment this system is (cloud.py)

    @classmethod
    def of(cls, row) -> "Config":
        p = row.params or {}
        return cls(host=row.host, port=row.port, user=row.username, database=row.database,
                   logmech=p.get("logmech", "TD2"), sslmode=p.get("sslmode", "PREFER"),
                   encryptdata=bool(p.get("encryptdata", True)), method=p.get("method", "native"),
                   path=p.get("path", ""), system=p.get("system", "local"), auth=p.get("auth", "basic"),
                   tls=p.get("tls", "verify"), ca_pem=p.get("ca_pem"), org_id=p.get("org_id"),
                   key_id=p.get("key_id"), cloud_env=p.get("cloud_env"))

    def validated(self) -> "Config":
        if self.method == "query_service":
            return self._validated_qs()
        if self.method != "native":
            raise errors.InvalidRequest(f"method must be one of {', '.join(METHODS)}")
        host = (self.host or "").strip()
        if host.startswith("[") and host.endswith("]"):
            host = host[1:-1]
        try:
            host = str(ipaddress.ip_address(host))
        except ValueError:
            if not HOSTNAME.match(host):
                raise errors.InvalidRequest("host must be a host name (like myenv.clearscape.teradata.com) or an IP "
                                            "address, without a scheme, port or path") from None
            host = host.rstrip(".").lower()
        if not 1 <= int(self.port) <= 65535:
            raise errors.InvalidRequest("port must be between 1 and 65535 (Teradata's default is 1025)")
        user = (self.user or "").strip()
        if not user or len(user) > 128 or any(ord(c) < 32 for c in user):
            raise errors.InvalidRequest("user is required (up to 128 characters)")
        db = (self.database or "").strip() or None
        if db is not None and (len(db) > 128 or any(ord(c) < 32 for c in db)):
            raise errors.InvalidRequest("database must be up to 128 characters")
        logmech, sslmode = (self.logmech or "TD2").upper(), (self.sslmode or "PREFER").upper()
        if logmech not in LOGMECHS:
            raise errors.InvalidRequest(f"logmech must be one of {', '.join(LOGMECHS)}",
                                        next_step="Other logon mechanisms would sign in as this server.")
        if sslmode not in SSLMODES:
            raise errors.InvalidRequest(f"sslmode must be one of {', '.join(SSLMODES)}")
        return Config(host=host, port=int(self.port), user=user, database=db, logmech=logmech, sslmode=sslmode,
                      encryptdata=bool(self.encryptdata), cloud_env=self.cloud_env)

    def _validated_qs(self) -> "Config":
        """`host` is the Query Service's base URL here (https://host[:port][/path])."""
        from . import qs

        ep = qs.parse_base_url(self.host, self.system)
        auth = (self.auth or "basic").lower()
        if auth not in qs.AUTHS:
            raise errors.InvalidRequest(f"auth must be one of {', '.join(qs.AUTHS)}")
        tls = (self.tls or "verify").lower()
        if tls not in qs.TLS_MODES:
            raise errors.InvalidRequest(f"tls must be one of {', '.join(qs.TLS_MODES)}")
        ca = (self.ca_pem or "").strip() or None
        if tls == "ca":
            if not ca or len(ca) > qs.MAX_CA_PEM or "-----BEGIN CERTIFICATE-----" not in ca:
                raise errors.InvalidRequest("tls ca needs the CA certificate, PEM (-----BEGIN CERTIFICATE-----...)")
            qs.tls_context("ca", ca)
        else:
            ca = None
        user = (self.user or "").strip()
        if auth == "bearer" and not user:
            user = "token"
        if not user or len(user) > 128 or any(ord(c) < 32 for c in user):
            raise errors.InvalidRequest("user is required (up to 128 characters)")
        db = (self.database or "").strip() or None
        if db is not None and (len(db) > 128 or any(ord(c) < 32 for c in db)):
            raise errors.InvalidRequest("database must be up to 128 characters")
        logmech = (self.logmech or "TD2").upper()
        if auth == "basic" and logmech not in LOGMECHS:
            raise errors.InvalidRequest(f"logmech must be one of {', '.join(LOGMECHS)}")
        org_id = key_id = None
        if auth == "lake":
            org_id, key_id = (self.org_id or "").strip(), (self.key_id or "").strip()
            if not re.fullmatch(r"[A-Za-z0-9-]{1,64}", org_id):
                raise errors.InvalidRequest("org_id must be the VantageCloud Lake organization ID (letters, digits, -)")
            if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", key_id):
                raise errors.InvalidRequest("key_id must be the name of the key pair in the VantageCloud Lake Console")
        return Config(host=ep.host, port=ep.port, user=user, database=db, logmech=logmech if auth == "basic" else "JWT",
                      method="query_service", path=ep.path, system=ep.system, auth=auth, tls=tls, ca_pem=ca,
                      org_id=org_id, key_id=key_id, cloud_env=self.cloud_env)

    @property
    def base_url(self) -> str | None:
        if self.method != "query_service":
            return None
        from . import qs

        return qs.Endpoint(self.host, self.port, self.path or "", self.system).base_url

    def params(self) -> dict:
        out = {"logmech": self.logmech, "sslmode": self.sslmode, "encryptdata": self.encryptdata}
        if self.method == "query_service":
            out.update(method="query_service", path=self.path, system=self.system, auth=self.auth, tls=self.tls)
            for k in ("ca_pem", "org_id", "key_id"):
                if getattr(self, k):
                    out[k] = getattr(self, k)
        if self.cloud_env:
            out["cloud_env"] = self.cloud_env
        return out


def vet(host: str, port: int, *, allow_private: bool) -> str:
    """The address to connect to: `host` must resolve, and only to public addresses (unless
    private ones are allowed, for local development). Raises InvalidRequest saying why not."""
    from ...outbound import OutboundRefused, resolve

    try:
        literal = ipaddress.ip_address(host)
        url_host = f"[{literal}]" if literal.version == 6 else str(literal)
    except ValueError:
        url_host = host
    try:
        _, ip = resolve(f"https://{url_host}:{port}/", allow_private=allow_private)
    except OutboundRefused as exc:
        raise errors.InvalidRequest(f"this Teradata host can't be used: {exc}",
                                    next_step="Use the host name of a Teradata system on the internet.") from None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip in METADATA:
        raise errors.InvalidRequest("this Teradata host can't be used: the address is not public")
    return str(ip)


def driver():
    """The teradatasql module, imported on first use."""
    try:
        return importlib.import_module("teradatasql")
    except ImportError:
        raise errors.Unavailable("the Teradata driver isn't installed on this server",
                                 next_step="An operator installs the teradatasql package.") from None


_ADDR = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b|\[[0-9A-Fa-f:]+\](?::\d+)?")
_PREFIX = re.compile(r"^(?:\s*\[[^\]]*\])+\s*")
_CODE = re.compile(r"\[Error (\d+)\]")


def _scrub(text: str, secrets: tuple[str, ...]) -> str:
    for s in secrets:
        if s and len(s) >= 3:
            text = text.replace(s, "[redacted]")
    return text


def describe_error(exc: Exception, secrets: tuple[str, ...] = ()) -> tuple[str, str | None]:
    """(a message safe to show the caller, Teradata's error code if it is the database's error).
    Only the first line is kept (the driver adds a Go stack trace), with the driver's version,
    session, error and SQLState prefixes, network addresses and any secret removed. The driver
    numbers its own errors too ("[Teradata SQL Driver] [Error 444] Failed to connect"): only the
    database's ("[Teradata Database] [Error 3706] ...") count as a code."""
    raw = str(exc) or type(exc).__name__
    raw = _scrub(raw, secrets)
    line = raw.strip().splitlines()[0] if raw.strip() else type(exc).__name__
    m = _CODE.search(line)
    code = m.group(1) if m and "[Teradata Database]" in line else None
    line = _PREFIX.sub("", line).strip()
    line = _ADDR.sub("[address]", line)
    return (line or "the request failed")[:300], code


def _connect_error(exc: Exception, cfg: Config, password: str, client=None) -> errors.ControlPlaneError:
    msg, code = describe_error(exc, (password,) + (client.secrets() if client is not None else ()))
    if code in ("8017", "8018", "3004", "3032"):
        return TeradataUnavailable(f"Teradata refused the sign-in (error {code}): {msg}", td_code=code,
                                   next_step="Check the user and password on the Engines page.")
    return TeradataUnavailable(f"could not connect to the Teradata system at {cfg.host}:{cfg.port}: {msg}",
                               td_code=code, next_step="Check the host, port and TLS mode, and that the system is "
                                                       "running.")


def connect(cfg: Config, password: str, *, allow_private: bool):
    """A live connection, to the address checked just now. Raises TeradataUnavailable."""
    ip = vet(cfg.host, cfg.port, allow_private=allow_private)
    td = driver()
    # VERIFY-FULL checks the certificate against the host name, so it connects by name (and the
    # driver resolves it again: the DNS-rebinding residual in threat-model.md). Otherwise the
    # driver gets the address that was checked.
    kw = {"host": cfg.host if cfg.sslmode == "VERIFY-FULL" else ip, "dbs_port": str(cfg.port), "user": cfg.user,
          "password": password, "logmech": cfg.logmech, "sslmode": cfg.sslmode,
          "encryptdata": "true" if cfg.encryptdata else "false",
          "cop": "false", "coplast": "false",   # no COP discovery: no lookups of other host names
          "sslcrc": "DISABLE",                  # no fetches of URLs the server's certificate names
          "runstartup": "false", "logon_timeout": str(LOGON_TIMEOUT_S),
          "connect_timeout": str(CONNECT_TIMEOUT_MS), "request_timeout": str(QUERY_TIMEOUT_S)}
    if cfg.database:
        kw["database"] = cfg.database
    try:
        return td.connect(**kw)
    except Exception as exc:  # noqa: BLE001 - the driver raises its own error classes
        raise _connect_error(exc, cfg, password) from None


def check(cfg: Config, password: str, *, allow_private: bool) -> None:
    """The readiness check: sign in and run SELECT 1. Raises with a clear reason."""
    if cfg.method == "query_service":
        return _qs_check(cfg, password, allow_private=allow_private)
    conn = connect(cfg, password, allow_private=allow_private)
    try:
        cur = conn.cursor()
        try:
            cur.execute("SELECT 1")
            row = cur.fetchone()
        finally:
            cur.close()
        if not row or str(row[0]) != "1":
            raise TeradataUnavailable("the Teradata system answered SELECT 1 unexpectedly")
    except errors.ControlPlaneError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise _connect_error(exc, cfg, password) from None
    finally:
        _close(conn)


def _qs_check(cfg: Config, secret: str, *, allow_private: bool) -> None:
    from . import qs

    c = qs.Client(cfg, secret, allow_private=allow_private, deadline=time.monotonic() + LOGON_TIMEOUT_S + 10)
    try:
        c.check()
    except errors.ControlPlaneError:
        raise
    except Exception as exc:  # noqa: BLE001 - Teradata's own error, worded as the driver's path words it
        raise _connect_error(exc, cfg, secret, c) from None
    finally:
        c.close()


def _close(conn) -> None:
    try:
        conn.close()
    except Exception:  # noqa: BLE001
        pass


# ---- concurrency -----------------------------------------------------------------------------------

# The project's slots are the region's with CP_VALKEY_URL (every replica counts the same queries;
# control_plane/shared.py), else this process's. MAX_AT_ONCE stays per process: it guards this
# process's own threads and connections.
_slots = shared.Semaphore("td.query")
_all = threading.BoundedSemaphore(MAX_AT_ONCE)


@contextmanager
def slot(project_id: str):
    """One of the project's PER_PROJECT query slots, and one of the process's MAX_AT_ONCE."""
    mine = _slots.acquire(project_id, PER_PROJECT, SLOT_TTL_S, wait_s=SLOT_WAIT_S)
    if mine is None:
        raise errors.Throttled(f"this project already has {PER_PROJECT} Teradata queries running", retry_after=5,
                               next_step="Wait for one to finish, then retry.")
    try:
        if not _all.acquire(timeout=SLOT_WAIT_S):
            raise errors.Throttled("this server is running as many Teradata queries as it can", retry_after=5,
                                   next_step="Retry in a few seconds.")
        try:
            yield
        finally:
            _all.release()
    finally:
        mine.release()


# ---- statements ------------------------------------------------------------------------------------

READ_FIRST = {"SELECT", "SEL", "WITH", "HELP", "SHOW", "EXPLAIN"}
# Words that make a statement more than a read, wherever they appear in a SELECT or WITH.
WRITING = {"INSERT", "INS", "UPDATE", "UPD", "DELETE", "DEL", "MERGE", "UPSERT", "CREATE", "DROP", "ALTER",
           "RENAME", "REPLACE", "MODIFY", "GRANT", "REVOKE", "GIVE", "CALL", "EXEC", "EXECUTE", "COLLECT",
           "COMMIT", "ROLLBACK", "ABORT", "BT", "ET", "CHECKPOINT", "DUMP", "RESTORE", "WRITE_NOS"}
_LOCKING = re.compile(r"^LOCK(?:ING)?\s+(?:(?:ROW|TABLE|DATABASE|VIEW)\s+)?(?:[\w$#.\"]+\s+)?(?:FOR|IN)\s+(\w+)"
                      r"(?:\s+MODE)?(?:\s+NOWAIT)?\s+", re.IGNORECASE)
_OUT_TABLE = re.compile(r"\bOUT\s+(?:(?:PERMANENT|VOLATILE)\s+)?TABLE\b", re.IGNORECASE)


def _strip(sql: str) -> str:
    """The SQL with comments removed and literals and quoted names blanked, so what is left is
    keywords and plain names."""
    out, i, n = [], 0, len(sql)
    while i < n:
        if sql.startswith("--", i):
            j = sql.find("\n", i)
            i = n if j < 0 else j
            out.append(" ")
        elif sql.startswith("/*", i):
            j = sql.find("*/", i + 2)
            if j < 0:
                raise errors.InvalidRequest("the SQL has an unterminated /* comment")
            i = j + 2
            out.append(" ")
        elif sql[i] in "'\"":
            q, j = sql[i], i + 1
            while True:
                k = sql.find(q, j)
                if k < 0:
                    raise errors.InvalidRequest("the SQL has an unterminated quoted string or name")
                if sql.startswith(q + q, k):
                    j = k + 2
                    continue
                break
            out.append("''" if q == "'" else '"_"')
            i = k + 1
        else:
            out.append(sql[i])
            i += 1
    return "".join(out)


def single(sql: str) -> str:
    """The statement's text without comments and literals; refuses more than one statement."""
    if not isinstance(sql, str) or not sql.strip():
        raise errors.InvalidRequest("sql is empty")
    if len(sql) > MAX_SQL:
        raise errors.InvalidRequest("sql is too long")
    body = _strip(sql).strip().rstrip(";").strip()
    if not body:
        raise errors.InvalidRequest("sql is empty")
    if ";" in body:
        raise errors.InvalidRequest("send one statement at a time", next_step="Split the request into separate calls.")
    return body


def require_read_only(sql: str) -> None:
    """Refuse anything but a read (TM-EC-2): writes go through teradata_execute_statement."""
    body = single(sql)
    while True:  # LOCKING ... FOR ACCESS modifiers before a SELECT
        m = _LOCKING.match(body)
        if not m:
            break
        if m.group(1).upper() not in ("ACCESS", "READ", "SHARE"):
            raise errors.InvalidRequest(f"a read can't take a {m.group(1).upper()} lock",
                                        next_step="Use LOCKING ... FOR ACCESS, or teradata_execute_statement.")
        body = body[m.end():]
    words = re.findall(r"[A-Za-z_][A-Za-z0-9_$#]*", body)
    first = words[0].upper() if words else ""
    refusal = ("this is read-only: only SELECT, WITH, HELP, SHOW and EXPLAIN run here",
               "Send it as a statement: teradata_execute_statement (read-write agents), or Allow changes in "
               "the dashboard's Teradata SQL (editors).")
    if first not in READ_FIRST:
        raise errors.InvalidRequest(refusal[0], next_step=refusal[1])
    if first == "EXPLAIN":
        return  # EXPLAIN shows a plan; it runs nothing
    if first in ("HELP", "SHOW"):
        return
    bad = sorted({w.upper() for w in words} & WRITING)
    if bad:
        raise errors.InvalidRequest(f"{refusal[0]} ({bad[0]} isn't)", next_step=refusal[1])
    if _OUT_TABLE.search(body):
        raise errors.InvalidRequest(f"{refusal[0]} (a table operator's OUT TABLE writes a table)", next_step=refusal[1])


def redact_sql(sql: str) -> str:
    """What the logs keep of a statement: literals and numbers replaced by ?, comments dropped,
    whitespace folded, at most 200 characters, then redacted like every other log."""
    from ...observability import redact

    try:
        s = _strip(sql)
    except errors.ControlPlaneError:
        s = "(unparseable)"
    s = s.replace("''", "?")
    s = re.sub(r"(?<![\w$#])[-+]?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?\b", "?", s)
    s = re.sub(r"\s+", " ", s).strip()
    return redact(s[:200])


# ---- running ----------------------------------------------------------------------------------------

def _value(v):
    from ..dataplane import _cell

    return _cell(v)


def _size(v) -> int:
    if v is None:
        return 0
    if isinstance(v, (bytes, bytearray, memoryview)):
        return len(v)
    return len(str(v).encode("utf-8", "replace"))


def _cut(v, limit: int):
    if isinstance(v, (bytes, bytearray, memoryview)):
        return "\\x" + bytes(v[:limit]).hex()
    return str(v).encode("utf-8", "replace")[:limit].decode("utf-8", "ignore")


def _type_name(t) -> str | None:
    if t is None:
        return None
    return getattr(t, "__name__", None) or str(t)


def read_set(cur, max_rows: int, budget: dict) -> dict:
    """One result set, bounded: at most `max_rows` rows, and the shared `budget` of MAX_RESULT_BYTES
    for the whole call; a value over MAX_CELL_BYTES is cut (`cells_truncated`), and reading goes on.
    `truncated` says rows were left out or a value was cut, as in the Postgres runner."""
    return _read_set(cur, max_rows, budget)[0]


def _read_set(cur, max_rows: int, budget: dict) -> tuple[dict, bool]:
    """read_set, and whether rows were left out (a cap was reached: read no further sets)."""
    from ..dataplane import MAX_CELL_BYTES, MAX_RESULT_BYTES

    desc = cur.description or []
    out = {"columns": [d[0] for d in desc], "types": [_type_name(d[1]) if len(d) > 1 else None for d in desc],
           "rows": [], "truncated": False, "cells_truncated": False}
    more = False
    while not more:
        if len(out["rows"]) >= max_rows or budget["bytes"] >= MAX_RESULT_BYTES:
            more = cur.fetchone() is not None  # one more row exists: say so, and read no further
            break
        batch = cur.fetchmany(min(100, max_rows - len(out["rows"])))
        if not batch:
            break
        for raw in batch:
            if len(out["rows"]) >= max_rows or budget["bytes"] >= MAX_RESULT_BYTES:
                more = True
                break
            row = []
            for v in raw:
                n = _size(v)
                if n > MAX_CELL_BYTES:
                    row.append(_cut(v, MAX_CELL_BYTES))  # only this value is cut; reading goes on
                    out["cells_truncated"] = True
                    n = MAX_CELL_BYTES
                else:
                    row.append(_value(v))
                budget["bytes"] += n
            out["rows"].append(row)
    out["truncated"] = more or out["cells_truncated"]
    return out, more


def execute(conn, sql: str, params: list | None, *, read_only: bool, max_rows: int, all_sets: bool) -> dict:
    """Run one request on `conn` under the wall-clock deadline. Read-only requests run with
    auto-commit off and are rolled back, whatever they did."""
    from ..dataplane import _watchdog

    entry = _watchdog.add(time.monotonic() + DEADLINE_S, lambda: conn.cancel())
    try:
        if read_only:
            try:
                conn.autocommit = False
            except Exception:  # noqa: BLE001 - a driver without the attribute still has the checks
                pass
        cur = conn.cursor()
        try:
            if params:
                cur.execute(sql, params)
            else:
                cur.execute(sql)
            budget = {"bytes": 0}
            sets = []
            while True:
                if cur.description:
                    s, more = _read_set(cur, max_rows, budget)
                    sets.append(s)
                    if not all_sets or more:
                        break
                nxt = getattr(cur, "nextset", None)
                if nxt is None or not nxt():
                    break
            rowcount = getattr(cur, "rowcount", -1)
        finally:
            try:
                cur.close()
            except Exception:  # noqa: BLE001
                pass
        if read_only:
            try:
                conn.rollback()
            except Exception:  # noqa: BLE001
                pass
    finally:
        _watchdog.cancel(entry)
    out: dict = {"rowcount": rowcount if isinstance(rowcount, int) else -1}
    if sets:
        out.update(sets[0])
        if len(sets) > 1:
            out["additional_result_sets"] = sets[1:]
    return out


# ---- where a project's connection lives ---------------------------------------------------------------

SECRET_NAME = "strata-teradata-password"


def load(db, platform, project_id: str):
    """(row, password) for the project's attached system, or (None, None)."""
    from ...crypto import read_secret
    from ...models import Project, StrataTeradataConnection

    from ...keys import require_key

    row = db.get(StrataTeradataConnection, project_id)
    if row is None:
        return None, None
    proj = db.get(Project, project_id)
    require_key(db, proj.tenant_id)  # CMP-02: nothing is served while the tenant's key is unavailable
    return row, read_secret(db, platform.vault, row.secret_ref, tenant_id=proj.tenant_id)


def view(row) -> dict | None:
    """What the dashboard and the API show of a connection: never the password or its reference."""
    if row is None:
        return None
    p = row.params or {}
    cfg = Config.of(row)
    qs_ = cfg.method == "query_service"
    return {"host": row.host, "port": row.port, "user": row.username, "database": row.database,
            "logmech": p.get("logmech", "TD2"), "sslmode": p.get("sslmode", "PREFER"),
            "encryptdata": bool(p.get("encryptdata", True)), "status": row.status, "status_detail": row.status_detail,
            "checked_at": row.checked_at.isoformat() if row.checked_at else None,
            "updated_at": row.updated_at.isoformat() if row.updated_at else None, "password_set": True,
            "method": cfg.method, "base_url": cfg.base_url, "system": cfg.system if qs_ else None,
            "auth": cfg.auth if qs_ else None, "tls": cfg.tls if qs_ else None, "ca_set": bool(cfg.ca_pem),
            "org_id": cfg.org_id, "key_id": cfg.key_id, "cloud_environment": cfg.cloud_env}


def record_check(row, err: str | None) -> None:
    from ... import clock

    row.status, row.status_detail, row.checked_at = ("error", err[:300], clock.now()) if err else ("ok", None, clock.now())


def save(db, platform, proj, cfg: Config, password: str | None, by: str | None):
    """Create or update the project's connection. `password` None keeps the stored one."""
    from ...crypto import put_secret, rotate_secret, secret_ref
    from ...models import Secret, StrataTeradataConnection

    row = db.get(StrataTeradataConnection, proj.id)
    if row is None:
        if not password:
            raise errors.InvalidRequest("password is required")
        sec = put_secret(db, platform.vault, tenant_id=proj.tenant_id, project_id=proj.id, region=proj.region,
                         name=SECRET_NAME, value=password)
        row = StrataTeradataConnection(project_id=proj.id, tenant_id=proj.tenant_id, secret_ref=secret_ref(sec),
                                       host=cfg.host, port=cfg.port, username=cfg.user, created_by=by)
        db.add(row)
    elif password:
        sec = db.get(Secret, row.secret_ref.split("/")[-1].split("#")[0])
        row.secret_ref = secret_ref(rotate_secret(db, platform.vault, sec, password))
    row.host, row.port, row.username, row.database, row.params = cfg.host, cfg.port, cfg.user, cfg.database, cfg.params()
    db.flush()
    return row


def remove(db, project_id: str) -> bool:
    """Forget the project's connection: the row goes and the password's secret is retired."""
    from ... import clock
    from ...models import Secret, StrataTeradataConnection

    row = db.get(StrataTeradataConnection, project_id)
    if row is None:
        return False
    sec = db.get(Secret, row.secret_ref.split("/")[-1].split("#")[0])
    if sec is not None and sec.deleted_at is None:
        sec.deleted_at = clock.now()
    db.delete(row)
    return True


def ec_service(db, project_id: str):
    from sqlalchemy import select

    from ...models import Resource

    return db.scalars(select(Resource).where(Resource.project_id == project_id, Resource.service == "ec",
                                             Resource.kind == "service", Resource.deleted_at.is_(None))).first()


def availability(db, project_id: str) -> str:
    """Which teradata_* tools a project's AI clients get: "off" (EC isn't enabled), "syntax" (EC is
    enabled with no Teradata attached: the syntax library only) or "on" (all of them)."""
    from ...models import StrataTeradataConnection

    ec = ec_service(db, project_id)
    if ec is None or ec.state in ("deleting", "deleted"):
        return "off"
    if ec.state in ("ready", "degraded", "updating") and db.get(StrataTeradataConnection, project_id) is not None:
        return "on"
    return "syntax"


def readiness_check(db, platform, res) -> str | None:
    """EC's extra readiness check (platform.engine_checks["ec"]): with a Teradata system attached,
    sign in and SELECT 1; None when it passes or nothing is attached."""
    if not res.project_id:
        return None
    try:
        row, password = load(db, platform, res.project_id)
    except errors.ControlPlaneError as exc:
        return f"the Teradata connection can't be read: {exc.message}"
    if row is None:
        return None
    err = None
    try:
        check(Config.of(row), password, allow_private=platform.settings.allow_private_webhooks)
    except errors.ControlPlaneError as exc:
        err = f"Teradata readiness check failed: {exc.message}"
    record_check(row, err)
    return err


# ---- the syntax library ---------------------------------------------------------------------------------

def topics() -> list[str]:
    return sorted(p.stem for p in SYNTAX_DIR.glob("*.md"))


def read_topic(topic: str) -> str | None:
    if not isinstance(topic, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", topic):
        return None
    path = SYNTAX_DIR / f"{topic}.md"
    return path.read_text(encoding="utf-8") if path.is_file() else None


def syntax_help(topic: str = "index") -> str:
    text = read_topic(topic or "index")
    if text is not None:
        return text
    return f"Topic '{str(topic)[:64]}' not found.\n\nAvailable topics:\n" + "\n".join(f"  - {t}" for t in topics())


# ---- the tools ---------------------------------------------------------------------------------------------

READ_TOOLS = [
    ("teradata_execute_query",
     "Run one read-only Teradata SQL request (SELECT, WITH, HELP, SHOW, EXPLAIN) on the project's Elastic Compute "
     "(Teradata Database) and get up to 200 rows. Writes, CALL, table operators' OUT TABLE and WRITE_NOS are refused. "
     "Prefer Teradata's native table operators; load their syntax with teradata_get_syntax_help first.",
     {"sql": {"type": "string", "description": "One Teradata SQL statement."},
      "max_rows": {"type": "integer", "minimum": 1, "maximum": TOOL_ROWS}}, ["sql"]),
    ("teradata_explain_query",
     "Run EXPLAIN on a Teradata SQL statement to check its syntax and see the plan, without running it.",
     {"sql": {"type": "string", "description": "The statement, without the EXPLAIN keyword."}}, ["sql"]),
    ("teradata_describe_table", "The columns of a Teradata table or view (from DBC.ColumnsV).",
     {"table_name": {"type": "string"},
      "database": {"type": "string", "description": "Defaults to the connection's default database."}},
     ["table_name"]),
    ("teradata_list_tables", "Tables and views in a Teradata database (TableKind T=table, V=view, O=NoPI table...).",
     {"database": {"type": "string"}}, ["database"]),
    ("teradata_list_databases", "Databases the Teradata user can see.", {}, []),
]
SYNTAX_TOOL = (
    "teradata_get_syntax_help",
    "Teradata Database SQL reference, In-Database Analytics (formerly ClearScape Analytics) functions included: call "
    "it BEFORE writing any native table operator (TD_XGBoost, nPath, TD_HNSW, "
    "UAF and AI_* functions...) instead of writing their syntax from memory. Start with topic 'guidelines' (which "
    "native function fits), then 'index' (all topics), then the topic itself. Where a topic says get_syntax_help, "
    "call this tool. The same pages are resources at teradata://syntax/{topic}.",
    {"topic": {"type": "string", "description": "e.g. sql-basics, guidelines, index, ml-functions, vector-search"}}, [])
WRITE_TOOL = (
    "teradata_execute_statement",
    "Run one Teradata DDL or DML statement (INSERT, UPDATE, DELETE, MERGE, CREATE, DROP, CALL...) on the project's "
    "Elastic Compute and commit it. Result sets a procedure returns are included.",
    {"sql": {"type": "string", "description": "One Teradata SQL statement."}}, ["sql"])
TOOL_NAMES = frozenset(t[0] for t in READ_TOOLS + [SYNTAX_TOOL, WRITE_TOOL])


def specs(availability_: str, *, write: bool) -> list[tuple]:
    if availability_ == "off":
        return []
    if availability_ == "syntax":
        return [SYNTAX_TOOL]
    return [SYNTAX_TOOL] + READ_TOOLS + ([WRITE_TOOL] if write else [])


def call(request, db, proj, name: str, args: dict, *, write: bool, role: str) -> dict:
    """Run one teradata_* tool for the project (MCP, the assistant). `write`: the caller may
    change data (a read-write agent). `role` is logged (agent, assistant, dashboard)."""
    if name == "teradata_get_syntax_help":
        topic = str(args.get("topic") or "index")
        return {"topic": topic, "text": syntax_help(topic)}
    if name not in TOOL_NAMES or (name == "teradata_execute_statement" and not write):
        raise errors.NotFound(f"unknown tool {name}")
    if availability(db, proj.id) != "on":
        raise errors.Conflict("no Teradata system is attached to this project's Elastic Compute",
                              next_step="An owner connects one on the Engines page.")
    row, password = load(db, request.app.state.platform, proj.id)
    db.commit()  # release the metadata store's transaction while Teradata works
    t = Target(request, proj, Config.of(row), password, role)
    try:
        return _call(t, name, args)
    finally:
        t.close()  # the Query Service's session, if this system is reached through one


def _call(t: "Target", name: str, args: dict) -> dict:
    if name == "teradata_execute_query":
        n = max(1, min(int(args.get("max_rows") or 100), TOOL_ROWS))
        return t.run(name, str(args.get("sql") or ""), read_only=True, max_rows=n)
    if name == "teradata_execute_statement":
        return t.run(name, str(args.get("sql") or ""), read_only=False, max_rows=100)
    if name == "teradata_explain_query":
        sql = str(args.get("sql") or "")
        single(sql)
        if re.match(r"(?i)^\s*explain\b", _strip(sql)):
            sql = re.sub(r"(?i)^\s*explain\s+", "", sql, count=1)
        try:
            out = t.run(name, "EXPLAIN " + sql, read_only=True, max_rows=MAX_ROWS, checked=True)
        except errors.InvalidRequest as exc:
            return {"valid": False, "error": exc.message}
        return {"valid": True, "plan": [str(r[0]) for r in out.get("rows", []) if r], "truncated": out.get("truncated")}
    if name == "teradata_describe_table":
        db_ = str(args.get("database") or "") or (t.cfg.database or "")
        if not db_:
            raise errors.InvalidRequest("database is required: this connection has no default database")
        return t.run(name, "SELECT ColumnName, ColumnType, Nullable, ColumnLength, DecimalTotalDigits, "
                           "DecimalFractionalDigits, ColumnFormat, CommentString FROM DBC.ColumnsV "
                           "WHERE DatabaseName = ? AND TableName = ? ORDER BY ColumnId",
                     read_only=True, max_rows=MAX_ROWS, params=[db_, str(args.get("table_name") or "")], checked=True)
    if name == "teradata_list_tables":
        return t.run(name, "SELECT TableName, TableKind, CommentString FROM DBC.TablesV WHERE DatabaseName = ? "
                           "ORDER BY TableKind, TableName", read_only=True, max_rows=MAX_ROWS,
                     params=[str(args.get("database") or "")], checked=True)
    return t.run(name, "SELECT DatabaseName, CommentString FROM DBC.DatabasesV ORDER BY DatabaseName",
                 read_only=True, max_rows=MAX_ROWS, checked=True)


class Target:
    """One project's Teradata system, for the calls of one request."""

    def __init__(self, request, proj, cfg: Config, password: str, role: str):
        self.request, self.proj, self.cfg, self.password, self.role = request, proj, cfg, password, role
        self.platform = request.app.state.platform
        self._qs = None  # the Query Service client: its sessions are reused by this request's calls

    def close(self) -> None:
        if self._qs is not None:
            self._qs.close()
            self._qs = None

    def _once(self, sql: str, params: list | None, read_only: bool, max_rows: int, started: float) -> dict:
        allow = self.platform.settings.allow_private_webhooks
        if self.cfg.method == "query_service":
            from . import qs

            if self._qs is None:
                self._qs = qs.Client(self.cfg, self.password, allow_private=allow)
            self._qs.deadline = time.monotonic() + DEADLINE_S
            try:
                return self._qs.run(sql, params, read_only=read_only, max_rows=max_rows, all_sets=not read_only)
            except errors.ControlPlaneError:
                raise
            except Exception as exc:  # noqa: BLE001 - Teradata's own error (qs.QsDatabaseError)
                raise self._sql_error(exc, 0.0, self._qs.secrets()) from None
        conn = connect(self.cfg, self.password, allow_private=allow)
        try:
            return execute(conn, sql, params, read_only=read_only, max_rows=max_rows, all_sets=not read_only)
        except Exception as exc:  # noqa: BLE001 - the driver's errors
            raise self._sql_error(exc, time.perf_counter() - started) from None
        finally:
            _close(conn)

    def run(self, tool: str, sql: str, *, read_only: bool, max_rows: int, params: list | None = None,
            checked: bool = False) -> dict:
        """Check, connect, run, log. `checked`: SQL this module wrote (it needs no read-only check)."""
        started = time.perf_counter()
        status, logged, out = 200, None, None
        try:
            if read_only and not checked:
                require_read_only(sql)
            else:
                single(sql)
            with slot(self.proj.id):
                try:
                    out = self._once(sql, params, read_only, max_rows, started)
                except TeradataUnavailable as exc:
                    if not self.cfg.cloud_env:
                        raise
                    # A cloud environment that doesn't answer may be stopped: say so (or, with the
                    # owner's auto-start on, start it and wait up to the deadline), then try once more.
                    from . import cloud

                    cloud.wake(self.request, self.proj, self.cfg.cloud_env, exc, started=started)
                    out = self._once(sql, params, read_only, max_rows, started)
            out["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 1)
            return out
        except errors.ControlPlaneError as exc:
            status = exc.status_code
            code = exc.details.get("td_code")
            # Teradata's own message can quote the SQL (a syntax error names the text around it):
            # the log keeps its code only.
            logged = f"Teradata error {code}" if code and not isinstance(exc, TeradataUnavailable) else exc.message
            raise
        finally:
            self._log(tool, sql, read_only, status, (time.perf_counter() - started) * 1000, logged, out)

    def _sql_error(self, exc: Exception, elapsed: float, secrets: tuple = ()) -> errors.ControlPlaneError:
        msg, code = describe_error(exc, (self.password,) + tuple(secrets))
        if elapsed >= QUERY_TIMEOUT_S - 1:
            return errors.InvalidRequest(f"the request took longer than {QUERY_TIMEOUT_S} s and was cancelled",
                                         td_code=code, next_step="Narrow the query, or summarize in-database.")
        if code is None:
            return TeradataUnavailable(f"the Teradata request failed: {msg}")
        if code in ("3523", "3524", "5315"):  # no access rights
            return errors.Forbidden(f"Teradata error {code}: {msg}", td_code=code,
                                    next_step="Grant the attached user the rights it needs.")
        if code in ("3807", "3802"):  # object or database does not exist
            return errors.NotFound(f"Teradata error {code}: {msg}", td_code=code)
        return errors.InvalidRequest(f"Teradata error {code}: {msg}", td_code=code)

    def _log(self, tool, sql, read_only, status, latency_ms, error, out) -> None:
        recorder = getattr(self.request.app.state, "strata_obs", None)
        if recorder is None:
            return
        extra = {"sql": redact_sql(sql), "sql_sha256": hashlib.sha256(sql.encode("utf-8", "replace")).hexdigest(),
                 "mode": "read" if read_only else "write", "method": self.cfg.method}
        if out is not None:
            extra.update(rows=len(out.get("rows") or []), truncated=bool(out.get("truncated")))
        try:
            recorder.observe(self.proj.id, "ec", "SQL" if read_only else "STATEMENT", tool, status, latency_ms,
                             {"role": self.role, "tool": tool, "error": error}, extra=extra)
        except Exception:  # noqa: BLE001 - logging never breaks a query
            pass
