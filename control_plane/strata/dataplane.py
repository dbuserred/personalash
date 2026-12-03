"""Each Strata project's backend, on the project's own Postgres (its Mercury `main` branch).

Served under /p/{project_id}:
  * /rest/v1      a REST API generated from the tables and functions in schema `public`
  * /auth/v1      end-user sign-up and sign-in (users live in the project's `auth.users`)
  * /storage/v1   buckets and files (metadata in `storage.*`, bytes on the platform's disk)
  * /pg/v1        tables and SQL, for the dashboard (service key only)

Keys. Every request carries an API key (`apikey` header, or `Authorization: Bearer`). Keys are
JWTs signed with the project's secret: `anon` (safe in a browser) and `service_role` (a server's,
bypasses row-level security). A signed-in end user also sends their access token as
`Authorization: Bearer`, and acts as `authenticated` with `auth.uid()` = their ID. So does an
access token the project's OAuth server issued to another app for that user (ES256, checked by
strata/oauth_server/verify.py; it needs no API key).

Roles. Requests run on the project's read-write endpoint login, as one of three database roles:
  * service_role  -> the database owner role (owns the tables; row-level security doesn't apply)
  * authenticated -> `<owner>_authenticated`
  * anon          -> `<owner>_anon`
Tables created in `public` grant reads and writes to anon and authenticated by default, so
row-level security policies are what protect them, as the dashboard reminds you; `auth.uid()`,
`auth.role()` and `auth.jwt()` read the caller's claims inside a policy.

The engine must be real Postgres (CP_MERCURY_ADMIN_URL); on the in-memory simulation every
route answers 503.
"""
from __future__ import annotations

from starlette.concurrency import run_in_threadpool
import hashlib
import json
import math
import re
import secrets
import threading
import time
from datetime import timedelta
from decimal import Decimal
from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, Header, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy import select

from .. import clock, errors
from ..api.deps import CTX, DB
from ..models import Project, Resource, StrataProjectKey
from . import obs, tokens

router = APIRouter(prefix="/p/{ref}", tags=["strata data plane"])
manage = APIRouter(prefix="/strata/v1", tags=["strata"])

KEY_TTL_S = 10 * 365 * 86400
ACCESS_TTL_S = 3600
STATEMENT_TIMEOUT = "15s"
# A wall-clock limit on one request's SQL, enforced from here by cancelling the query: unlike
# statement_timeout (per statement, and the session can SET it away), the SQL can't lift it
# (TM-DATAPLANE-6). Above statement_timeout, which normally fires first.
DEADLINE_S = 20.0
MAX_ROWS = 1000
MAX_RESULT_BYTES = 4 * 1024 ** 2   # of row data one SQL result may hold in this process (TM-AI-1)
MAX_CELL_BYTES = 64 * 1024         # a longer value is cut, and the result says so
REFRESH_TTL_S = 30 * 86400         # a refresh token not used within 30 days stops working
SIGN_IN_FAILURES = 10              # failed passwords for one email ...
SIGN_IN_WINDOW = "15 minutes"      # ... within this long lock it for as long again
MAX_OBJECT_BYTES = 50 * 1024 ** 2
STORAGE_QUOTA = {"free": 1024 ** 3, "payg": 100 * 1024 ** 3, "committed": 1024 ** 4}
# The storage quota counts the bytes the platform stored for a project (its files under
# data_dir/strata/<project>), never storage.objects, a table the project's owner can rewrite
# (TM-STORAGE-1). The count is kept in data_dir/strata-usage/<project>.json, outside the project's
# own directory, under the project's storage lock; it is recounted from the disk when missing (a
# project from before it) and at least this often, so a write that died half-way can't drift it.
STORAGE_RECOUNT_S = 24 * 3600
IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
WAKE_EVERY_S = 30  # how often a busy project's activity is reported to the control plane


# ---- the project's database --------------------------------------------------------------------------

# When the user last signed out everywhere, in microseconds since the epoch (exact: numeric, not float).
SIGNED_OUT_US = "SELECT (extract(epoch FROM signed_out_at) * 1000000)::bigint FROM auth.users WHERE id = %s"


def signed_out_since(claims: dict, signed_out_us) -> bool:
    """Whether a user's access token was issued at or before their latest sign-out everywhere
    (`signed_out_us`, from SIGNED_OUT_US). Tokens carry their issue time to the microsecond in
    `iat_us`, read from the database's clock (the clock signed_out_at is set by), so a token issued
    in the same second as the sign-out ends too. `iat` stays whole seconds, as JWTs have it; a token
    without `iat_us` (issued before it existed) is compared by the second, as before."""
    if signed_out_us is None:
        return False
    us = claims.get("iat_us")
    if isinstance(us, int) and not isinstance(us, bool):
        return us <= int(signed_out_us)
    return int(claims.get("iat") or 0) < int(signed_out_us) // 1_000_000


class ProjectDB:
    """How to reach one project's database, and as whom."""

    def __init__(self, project: Project, dsn: str, owner: str, endpoint: Resource, secret: str, plan: str,
                 data_dir: Path):
        self.project, self.dsn, self.owner, self.endpoint = project, dsn, owner, endpoint
        self.anon, self.authenticated = f"{owner}_anon", f"{owner}_authenticated"
        self.readonly = f"{owner}_readonly"  # what the read-only AI tools run as (TM-AI-3)
        self.secret, self.plan, self.files = secret, plan, data_dir / "strata" / project.id

    backend = vault = database = None  # set by reach(): what connect_isolated needs to (re)make its logins

    def connect(self, role: str, claims: dict):
        """A connection in a transaction, acting as `role` with `claims` visible to policies. The
        read-only tools' role always comes through its own login (connect_isolated)."""
        import psycopg

        if role == "readonly":
            return self.connect_isolated(role, claims)
        conn = psycopg.connect(self.dsn, autocommit=False, connect_timeout=10)
        try:
            # nosemgrep: sqlalchemy-execute-raw-query, formatted-sql-query -- STATEMENT_TIMEOUT is a module constant
            conn.execute(f"SET LOCAL statement_timeout = '{STATEMENT_TIMEOUT}'")
            db_role = self.db_role(role)
            if role == "authenticated":
                # The user must still exist and not have signed out since the token was issued:
                # an access token doesn't outlive a deletion or a logout (TM-DATAPLANE-7).
                # nosemgrep: sqlalchemy-execute-raw-query, formatted-sql-query -- the project's owner role, a name the platform generated
                conn.execute(f'SET LOCAL ROLE "{self.owner}"')
                row = conn.execute(SIGNED_OUT_US,
                                   (str(claims.get("sub") or "00000000-0000-0000-0000-000000000000"),)).fetchone()
                if row is None or signed_out_since(claims, row[0]):
                    raise errors.Unauthorized("this session has ended", next_step="Sign in again.")
                if claims.get("client_id"):  # an app's OAuth token: its grant must still be live
                    from .oauth_server.verify import check_session

                    check_session(conn, claims)
            if role in ("anon", "authenticated"):
                # Timeouts set on the Database page's Settings (strata/dbadmin), at most the caps.
                for name, value in self.role_settings(conn).get(db_role, ()):
                    conn.execute("SELECT set_config(%s, %s, true)", (name, value))
            # The claims are set before the role changes: anon, authenticated and readonly may not
            # call set_config (auth_schema.CLAIMS_SQL), so the caller's SQL can't rewrite them or
            # SET its way to another role (TM-DATAPLANE-11).
            conn.execute("SELECT set_config('request.jwt.claims', %s, true)", (json.dumps(claims),))
            # nosemgrep: sqlalchemy-execute-raw-query, formatted-sql-query -- db_role maps the caller's role onto one of the project's four platform-made role names
            conn.execute(f'SET LOCAL ROLE "{db_role}"')
        except Exception:
            conn.close()
            raise
        return conn

    def connect_isolated(self, role: str, claims: dict):
        """A READ ONLY transaction acting as `role` ("readonly" or "authenticated"), for SQL someone
        else wrote, on a login that can't become anything more (TM-DATAPLANE-13).

        The endpoint login `connect` uses is a member of the owner, and Postgres checks SET ROLE,
        RESET ROLE and set_config('role') against the session's login, not the current role: SQL
        running as `readonly` or `authenticated` there could switch itself back to the owner (a DO
        block's SET LOCAL ROLE, a function of the project's that runs SQL it is given) and read
        everything, password hashes included. So these paths connect as `<owner>_<role>_login`
        (ISOLATED_LOGINS): NOINHERIT, a member of that one role and nothing else, no set_config;
        RESET ROLE leaves it with PUBLIC's rights, and no SET can reach the owner. Its password is
        derived from the platform's master key, never stored. The platform sets the timeouts, the
        claims and the role with SET LOCAL before the caller's SQL runs. For `authenticated`, the
        user and the app's grant are checked first, as the owner, on the endpoint login."""
        from psycopg import sql

        db_role = self.db_role(role)
        if role == "authenticated":
            self.connect(role, claims).close()  # still signed in, the grant still live; the role's timeouts read
        conn = self._isolated_login(role)
        try:
            conn.execute("SET TRANSACTION READ ONLY")
            # nosemgrep: sqlalchemy-execute-raw-query, formatted-sql-query -- STATEMENT_TIMEOUT is a module constant
            conn.execute(f"SET LOCAL statement_timeout = '{STATEMENT_TIMEOUT}'")
            if role == "authenticated":
                for name, value in (self.role_settings_cache or {}).get(db_role, ()):
                    # nosemgrep: sqlalchemy-execute-raw-query -- psycopg sql.SQL with sql.Identifier and sql.Literal
                    conn.execute(sql.SQL("SET LOCAL {} = {}").format(sql.Identifier(name), sql.Literal(value)))
            # nosemgrep: sqlalchemy-execute-raw-query -- psycopg sql.SQL with sql.Literal
            conn.execute(sql.SQL("SET LOCAL request.jwt.claims = {}").format(sql.Literal(json.dumps(claims))))
            # nosemgrep: sqlalchemy-execute-raw-query -- psycopg sql.SQL with sql.Identifier
            conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(db_role)))
            if conn.execute("SELECT current_user").fetchone()[0] != db_role:  # a snapshot taken: READ ONLY holds
                raise errors.Unavailable("the project's database refused the read-only role", retry_after=2)
        except Exception:
            conn.close()
            raise
        return conn

    def _isolated_login(self, role: str):
        import psycopg
        from psycopg.conninfo import conninfo_to_dict, make_conninfo

        if self.vault is None:
            raise errors.Unavailable("the project's database can't be reached", retry_after=2)
        login = isolated_login(self.owner, role)
        dsn = make_conninfo(**{**conninfo_to_dict(self.dsn), "user": login,
                               "password": isolated_password(self.vault, login)})
        try:
            return psycopg.connect(dsn, autocommit=False, connect_timeout=10)
        except psycopg.OperationalError as exc:
            # Made by another process's bootstrap, or its database restored (CONNECT goes with it):
            # (re)made once, then tried again.
            if self.backend is None or not any(m in str(exc) for m in LOGIN_REFUSED):
                raise
        with _remaking:  # one at a time in this process; another request may have just done it
            try:
                ensure_isolated_logins(self.backend, self.database, self.owner, self.vault)
            except psycopg.Error:  # another process remaking them at the same moment: try the login anyway
                pass
        return psycopg.connect(dsn, autocommit=False, connect_timeout=10)

    role_settings_cache = None

    def role_settings(self, conn) -> dict:
        """The anon and authenticated roles' timeouts (ALTER ROLE ... IN DATABASE ... SET, made by the
        Database page's Settings, strata/dbadmin/settings.py), read once per cached ProjectDB.
        SET ROLE doesn't apply a role's settings, so they are applied here, with SET LOCAL."""
        if self.role_settings_cache is None:
            from .dbadmin.settings import api_role_settings

            self.role_settings_cache = api_role_settings(conn, (self.anon, self.authenticated))
        return self.role_settings_cache

    def db_role(self, role: str) -> str:
        return {"service_role": self.owner, "authenticated": self.authenticated, "anon": self.anon,
                "readonly": self.readonly}[role]


class _Watchdog:
    """One thread for every request's deadline (a timer thread per request would be churn)."""

    def __init__(self):
        import threading

        self.cv = threading.Condition()
        self.heap: list = []
        self.seq = 0
        self.thread = None

    def add(self, at: float, fire) -> list:
        import heapq
        import threading

        entry = [at, 0, fire]
        with self.cv:
            self.seq += 1
            entry[1] = self.seq
            heapq.heappush(self.heap, entry)
            if self.thread is None or not self.thread.is_alive():
                self.thread = threading.Thread(target=self._loop, name="strata-deadlines", daemon=True)
                self.thread.start()
            self.cv.notify()
        return entry

    @staticmethod
    def cancel(entry: list) -> None:
        entry[2] = None  # left in the heap; skipped when its time comes

    def _loop(self):
        import heapq

        while True:
            with self.cv:
                while not self.heap or self.heap[0][0] > time.monotonic():
                    self.cv.wait(None if not self.heap else self.heap[0][0] - time.monotonic())
                fire = heapq.heappop(self.heap)[2]
            if fire is not None:
                try:
                    fire()
                except Exception:  # noqa: BLE001 - the query may have finished, or the connection closed
                    pass


_watchdog = _Watchdog()


class deadline:
    """Cancel whatever `conn` is running once DEADLINE_S have passed: a wall-clock limit on the
    whole request's SQL that the SQL can't lift with SET (or a function's SET clause), unlike
    statement_timeout (TM-DATAPLANE-6)."""

    def __init__(self, conn, seconds: float | None = None):
        self.conn, self.seconds = conn, DEADLINE_S if seconds is None else seconds

    def __enter__(self):
        self.entry = _watchdog.add(time.monotonic() + self.seconds, lambda: self.conn.cancel_safe(timeout=5))
        return self

    def __exit__(self, *exc):
        _watchdog.cancel(self.entry)
        return False


def stream_result(conn, query: str, *, single: bool, max_rows: int, stop_early: bool = False,
                  max_bytes: int | None = None, params: list | None = None) -> dict:
    """Run `query` and keep the last statement's rows, bounded: rows arrive one at a time
    (libpq single-row mode), so this process never holds more than one row beyond what it keeps;
    it keeps at most `max_rows` rows and MAX_RESULT_BYTES of values, and cuts any value longer than
    MAX_CELL_BYTES (TM-AI-1). `single`: one statement only (the extended protocol refuses a
    `; COMMIT; ...` tail). `stop_early`: once the budget is spent, cancel the rest (read-only
    callers, which have nothing to lose); otherwise the remaining rows are read and dropped, so
    earlier statements in the same request still commit. `max_bytes`: a smaller byte budget than
    MAX_RESULT_BYTES (a dashboard widget keeps at most 1 MB). `params`: values for $1, $2, ...,
    sent as text parameters of untyped (unknown) type, never spliced into the SQL; one statement
    only, like `single` (a notebook's {{name}} placeholders, strata/notebooks.py)."""
    import psycopg
    from psycopg import pq
    from psycopg.adapt import Transformer
    from psycopg.generators import fetch, send

    S = pq.ExecStatus
    pgconn = conn.pgconn
    enc = conn.info.encoding
    tx = Transformer(conn)
    budget = MAX_RESULT_BYTES if max_bytes is None else min(max_bytes, MAX_RESULT_BYTES)
    last: dict[str, Any] | None = None
    cur: dict[str, Any] | None = None
    error, budget_cancel, copy = None, False, False

    def start(res) -> dict:
        cols = [(res.fname(i).decode(enc, "replace"), res.ftype(i), res.fformat(i)) for i in range(res.nfields)]
        reg = conn.adapters.types
        return {"columns": [c[0] for c in cols], "types": [getattr(reg.get(c[1]), "name", None) for c in cols],
                "loaders": [tx.get_loader(_LOAD_AS_TEXT.get(c[1], c[1]) if c[2] == 0 else c[1], c[2])
                            for c in cols],
                "cells": [json_safe if c[1] in _JSON_OIDS else _cell for c in cols], "rows": [], "bytes": 0,
                "truncated": False, "cells_truncated": False}

    def load(loader, val, fmt):
        """A value as its Python type; one Python can't hold (a date before year 1 or 'infinity',
        a timestamp beyond year 9999) as Postgres's own text, rather than failing the whole result."""
        try:
            return loader.load(val)
        except (psycopg.DataError, ValueError, OverflowError):
            raw = bytes(val)
            return raw.decode(enc, "replace") if fmt == 0 else "\\x" + raw.hex()

    try:
        with conn.lock:
            if params is not None:
                pgconn.send_query_params(query.encode(enc), [None if v is None else str(v).encode(enc)
                                                             for v in params])
            elif single:
                pgconn.send_query_params(query.encode(enc), None)
            else:
                pgconn.send_query(query.encode(enc))
            pgconn.set_single_row_mode()
            conn.wait(send(pgconn))
            while True:
                res = conn.wait(fetch(pgconn))
                if res is None:
                    break
                st = res.status
                if st == S.SINGLE_TUPLE:
                    if cur is None:
                        cur = start(res)
                    if len(cur["rows"]) >= max_rows or cur["bytes"] >= budget:
                        cur["truncated"] = True
                        if stop_early and not budget_cancel:
                            budget_cancel = True
                            conn.cancel_safe(timeout=5)
                    else:
                        row = []
                        for i, (loader, cell) in enumerate(zip(cur["loaders"], cur["cells"])):
                            val = res.get_value(0, i)
                            if val is None:
                                row.append(None)
                                continue
                            n = len(val)
                            if n > MAX_CELL_BYTES:
                                raw = bytes(val[:MAX_CELL_BYTES])
                                row.append(raw.decode(enc, "ignore") if res.fformat(i) == 0 else "\\x" + raw.hex())
                                cur["cells_truncated"] = cur["truncated"] = True
                                n = MAX_CELL_BYTES
                            else:
                                row.append(cell(load(loader, val, res.fformat(i))))
                            cur["bytes"] += n
                        cur["rows"].append(row)
                elif st in (S.TUPLES_OK, S.COMMAND_OK, S.EMPTY_QUERY):
                    if st == S.TUPLES_OK and cur is None:
                        cur = start(res)  # a statement that returned no rows still has columns
                    stmt = cur or {}
                    stmt["command"] = (res.command_status or b"").decode(enc, "replace") or None
                    stmt["rowcount"] = res.command_tuples if res.command_tuples is not None else -1
                    last, cur = stmt, None
                elif st == S.FATAL_ERROR:
                    err = psycopg.errors.error_from_result(res, encoding=enc)
                    if budget_cancel and getattr(err, "sqlstate", None) == "57014" and cur is not None:
                        cur["command"], cur["rowcount"] = "SELECT", len(cur["rows"])
                        last, cur = cur, None  # we stopped it: what was kept is the (truncated) answer
                    else:
                        error = error or err
                elif st in (S.COPY_IN, S.COPY_OUT, S.COPY_BOTH):
                    copy = True
                    break
                else:
                    error = error or psycopg.errors.InternalError(f"unexpected result {S(st).name}")
    except BaseException:
        if pgconn.transaction_status == pq.TransactionStatus.ACTIVE:
            conn.close()  # mid-result: the connection can't be used again
        raise
    if copy:
        conn.close()  # the server rolls the transaction back
        raise errors.InvalidRequest("COPY to or from the client isn't supported here",
                                    next_step="Use INSERT, or the table editor's import.")
    if error is not None:
        raise error
    last = last or {"command": None, "rowcount": -1}
    out: dict[str, Any] = {"command": last.get("command"), "rowcount": last.get("rowcount", -1)}
    if "columns" in last:
        out.update(columns=last["columns"], types=last["types"], rows=last["rows"], truncated=last["truncated"],
                   cells_truncated=last["cells_truncated"])
    return out


def _engine(request: Request):
    mercury = request.app.state.platform.registry.get("mercury")
    if not getattr(mercury, "real", False):
        raise errors.Unavailable("this server's Postgres engine is simulated, so project databases can't be "
                                 "queried", next_step="Run with a real engine (CP_MERCURY_ADMIN_URL).")
    return mercury.backend


def _cache(request: Request) -> dict:
    st = request.app.state
    if not hasattr(st, "strata_cache"):
        st.strata_cache, st.strata_ready = {}, set()
    return st.strata_cache


def project_secret(db, platform, proj: Project, *, create: bool = True) -> tuple[StrataProjectKey | None, str | None]:
    from ..crypto import put_secret, read_secret, secret_ref

    row = db.get(StrataProjectKey, proj.id)
    if row is None:
        if not create:
            return None, None
        value = secrets.token_urlsafe(48)
        sec = put_secret(db, platform.vault, tenant_id=proj.tenant_id, project_id=proj.id, region=proj.region,
                         name="strata-jwt-secret", value=value)
        row = StrataProjectKey(project_id=proj.id, tenant_id=proj.tenant_id, secret_ref=secret_ref(sec))
        db.add(row)
        db.flush()
        return row, value
    return row, read_secret(db, platform.vault, row.secret_ref, tenant_id=proj.tenant_id)


def api_keys(proj: Project, secret: str, generation: int) -> dict:
    now = int(time.time())
    base = {"iss": "strata", "ref": proj.id, "gen": generation, "iat": now, "exp": now + KEY_TTL_S}
    return {"anon": tokens.sign({**base, "role": "anon"}, secret),
            "service_role": tokens.sign({**base, "role": "service_role"}, secret)}


def _main_endpoint(db, proj: Project, branch: str | None = None) -> Resource:
    """The read-write endpoint of the project's `main` branch, or of another branch by name
    (branches made in the dashboard, or by a restore)."""
    q = select(Resource).where(Resource.project_id == proj.id, Resource.service == "mercury",
                               Resource.kind == "endpoint", Resource.deleted_at.is_(None))
    if branch in (None, "", "main"):
        # Endpoint names are unique per branch only: a customer's own `main-rw` on another branch
        # must never stand in for the main branch's (of the main database).
        from ..mainbranch import main_endpoint

        ep = main_endpoint(db, proj.id)
    else:
        br = db.scalars(select(Resource).where(Resource.project_id == proj.id, Resource.service == "mercury",
                                               Resource.kind == "branch", Resource.name == branch,
                                               Resource.deleted_at.is_(None))).first()
        if br is None:
            raise errors.NotFound(f"branch {branch[:63]!r} not found")
        ep = next((e for e in db.scalars(q.where(Resource.parent_id == br.id))
                   if e.spec.get("mode", "read_write") == "read_write"), None)
        if ep is None:
            raise errors.Conflict(f"branch {branch!r} has no read-write endpoint",
                                  next_step="Add one from the Branches page.")
    if ep is None or ep.state in ("creating", "failed", "deleting"):
        raise errors.Unavailable("the database isn't ready yet", retry_after=5,
                                 next_step="Wait for it to finish setting up.")
    return ep


def _wake(request: Request, db, ep: Resource) -> None:
    """Report activity, and resume a suspended database on the way in (scale to zero)."""
    from ..states import ACTIVE_COMPUTE

    recent = ep.last_activity_at and (clock.now() - ep.last_activity_at).total_seconds() < WAKE_EVERY_S
    if ep.state in ACTIVE_COMPUTE and recent:
        return
    from ..api.projects import ConnectIn, connect
    from ..crypto import read_secret

    pw = read_secret(db, request.app.state.platform.vault, ep.outputs["secret_refs"]["password"],
                     tenant_id=ep.tenant_id)
    state = getattr(request, "state", None)  # internal callers pass a request-like object without one
    if state is not None:
        state.strata_wake = True  # the caller isn't authenticated yet: not activity (strata/inactivity.py)
    out = connect(ConnectIn(endpoint_id=ep.id, user=ep.outputs["user"], password=pw), request, db)
    if isinstance(out, JSONResponse):  # resuming, or not available yet
        # Logged as a wake wait (not an error), under the caller's real role: the key or token is
        # checked here because the handler that would check it never runs (strata/obs.py).
        obs.note(outcome=obs.WAKING)
        if not obs.noted().get("role"):
            obs.note(role=_peek_role(request, db, ep))
        raise errors.Unavailable("the project's database is waking up", retry_after=2,
                                 next_step="Retry in a couple of seconds.")


def _peek_role(request: Request, db, ep: Resource) -> str | None:
    """The role the request's API key (and user token) would be served as, for its log entry;
    None when it carries none, or none that is valid. Never raises."""
    from types import SimpleNamespace

    try:
        if not (request.headers.get("apikey") or request.headers.get("authorization")):
            return None
        proj = db.get(Project, ep.project_id)
        row, secret = project_secret(db, request.app.state.platform, proj, create=False)
        if row is None or not secret:
            return None
        who = _caller(SimpleNamespace(secret=secret, project=proj, generation=row.generation),
                      request.headers.get("apikey"), request.headers.get("authorization"), False)
        return who.role
    except Exception:  # noqa: BLE001 - only for the log entry: an invalid key is simply not a role
        return None


_sleep = time.sleep  # tests replace it to run the controller while a client waits


def project_db_waiting(request: Request, db, ref: str, branch: str | None = None, wait_s: float = 30) -> ProjectDB:
    """project_db for clients that can't retry (MCP agents, the assistant): while the database
    wakes from scale-to-zero, wait for it instead of answering 503."""
    deadline = time.monotonic() + wait_s
    while True:
        try:
            return project_db(request, db, ref, branch)
        except errors.Unavailable as exc:
            if exc.retry_after is None or time.monotonic() + exc.retry_after > deadline:
                raise
            db.rollback()
            _sleep(min(exc.retry_after, 2))


def live_project(db, ref: str) -> Project:
    """The project, if its data may be served now (not deleted, not being set up, its tenant's key
    available). A suspended project is fine: the next connection resumes it."""
    from ..keys import require_key

    proj = db.get(Project, ref)
    if proj is None or proj.deleted_at is not None:
        raise errors.NotFound("project not found")
    from .inactivity import refuse_data_plane

    refuse_data_plane(db, proj.id)  # paused for inactivity: refused, never woken (only a restore)
    # A suspended project (scaled to zero) is resumed by the next connection, like a database client's.
    if proj.state not in ("ready", "updating", "degraded", "suspended", "suspending", "resuming"):
        raise errors.Unavailable(f"the project is {proj.state}", retry_after=5,
                                 next_step="Wait for it to be ready, or resume it from the dashboard.")
    require_key(db, proj.tenant_id)  # CMP-02: no data served while the tenant's key is unavailable
    return proj


def project_db(request: Request, db, ref: str, branch: str | None = None) -> ProjectDB:
    from .inactivity import refuse_data_plane

    refuse_data_plane(db, ref)  # before anything else: a paused project says so, on any engine
    backend = _engine(request)
    proj = live_project(db, ref)
    ep = _main_endpoint(db, proj, branch)
    _wake(request, db, ep)
    _cache(request)
    st = request.app.state
    return reach(st.platform, backend, db, proj, ep, branch, st.strata_cache, st.strata_ready)


def reach(platform, backend, db, proj: Project, ep: Resource, branch: str | None, cache: dict,
          ready: set) -> ProjectDB:
    """How to reach `ep` (a project's endpoint, already awake): the login, the roles, bootstrapped
    once per process. Used by the API (after _wake) and by the controller's dashboard refreshes,
    which never wake a database (strata/dashboards.py)."""
    from ..crypto import read_secret

    ckey = (proj.id, branch or "main")
    hit = cache.get(ckey)
    # The same endpoint: a branch deleted and made again under its name (a GitHub preview branch
    # reset for a new push) is another database. And the same password and tenant: the endpoint's
    # credentials rotated (credentials:rotate, a transfer to another tenant) change its secret
    # reference, so the cached login with the old password is never used again.
    # And the same keys: the generation is read from the control plane's store on every request (one
    # primary-key lookup), so keys rotated through another API process stop working here at once
    # too, not when this cache entry expires (TM-DATAPLANE-12).
    if hit and hit[0] > time.monotonic() and getattr(hit[1], "endpoint_id", None) == ep.id \
            and getattr(hit[1], "password_ref", None) == ep.outputs.get("secret_refs", {}).get("password") \
            and getattr(hit[1], "tenant_id", None) == proj.tenant_id \
            and hit[1].generation == db.scalar(select(StrataProjectKey.generation)
                                               .where(StrataProjectKey.project_id == proj.id)):
        return hit[1]
    branch = db.get(Resource, ep.parent_id)
    from ..adapters.mercury import owner_role

    owner = owner_role(branch.parent_id)
    pw = read_secret(db, platform.vault, ep.outputs["secret_refs"]["password"], tenant_id=proj.tenant_id)
    from psycopg.conninfo import make_conninfo

    dsn = make_conninfo(host=backend.host, port=backend.port, dbname=ep.outputs["database"],
                        user=ep.outputs["user"], password=pw, **backend._tls())
    row, secret = project_secret(db, platform, proj)
    db.commit()
    from ..metering import tenant_plan
    from ..models import Tenant

    pdb = ProjectDB(proj, dsn, owner, ep, secret, tenant_plan(db.get(Tenant, proj.tenant_id)).name,
                    Path(platform.settings.data_dir))
    pdb.generation = row.generation
    pdb.platform = platform  # the OAuth server's keys and clients (strata/oauth_server/verify.py)
    pdb.endpoint_id = ep.id  # plain: the cached object outlives the session that loaded `ep`
    pdb.password_ref = ep.outputs.get("secret_refs", {}).get("password")
    pdb.tenant_id = proj.tenant_id
    pdb.backend, pdb.vault, pdb.database = backend, platform.vault, ep.outputs["database"]
    key = (ep.outputs["database"], ep.outputs["user"], owner)
    if key not in ready:
        bootstrap(backend, ep.outputs["database"], owner, ep.outputs["user"], platform.vault)
        ready.add(key)
    cache[ckey] = (time.monotonic() + 60, pdb)
    return pdb


# The logins that SQL someone else wrote runs through, one per role below the owner it may run as
# (ProjectDB.connect_isolated, TM-DATAPLANE-13): `<owner>_<role>_login`, a member of that role only.
ISOLATED_LOGINS = ("readonly", "authenticated")
# What a refused login says (no SQLSTATE comes back from a failed connection attempt).
LOGIN_REFUSED = ("password authentication failed", "permission denied for database", "not permitted to log in",
                 "does not exist")


_remaking = threading.Lock()


def isolated_login(owner: str, role: str) -> str:
    return f"{owner}_{role}_login"


def isolated_password(vault, login: str) -> str:
    """Derived from the platform's master key, the same on every API process, never stored."""
    return vault.derive(f"strata-isolated-login:{login}")


def ensure_isolated_logins(backend, database: str, owner: str, vault) -> None:
    """The isolated logins, as connect_isolated needs them, in `database`. Idempotent (each
    bootstrap, and whenever one is refused): LOGIN NOINHERIT with no other attribute, a member of
    its role and of nothing else, CONNECT on the database, READ ONLY by default. set_config is
    never theirs (auth_schema.CLAIMS_SQL leaves them out)."""
    import psycopg
    from psycopg import sql

    for role in ISOLATED_LOGINS:
        login, target = isolated_login(owner, role), f"{owner}_{role}"
        attrs = sql.SQL(" ROLE {} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS "
                        "PASSWORD {}").format(sql.Identifier(login), sql.Literal(isolated_password(vault, login)))
        try:
            backend._run(sql.SQL("CREATE") + attrs)
        except psycopg.errors.DuplicateObject:  # made before (or by another process just now)
            backend._run(sql.SQL("ALTER") + attrs)
        for (other,) in backend._run(
                "SELECT g.rolname FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles g ON g.oid = m.roleid "
                "JOIN pg_catalog.pg_roles u ON u.oid = m.member WHERE u.rolname = %s AND g.rolname <> %s",
                (login, target), fetch=True):
            backend._run(sql.SQL("REVOKE {} FROM {} CASCADE").format(sql.Identifier(other), sql.Identifier(login)))
        backend._run(sql.SQL("GRANT {} TO {}").format(sql.Identifier(target), sql.Identifier(login)))
        backend._run(sql.SQL("ALTER ROLE {} SET default_transaction_read_only = on").format(sql.Identifier(login)))
        backend._run(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(database),
                                                                       sql.Identifier(login)))
        backend._run(sql.SQL("REVOKE EXECUTE ON FUNCTION pg_catalog.set_config(text, text, boolean) FROM {}").format(
            sql.Identifier(login)), dbname=database)


def bootstrap(backend, database: str, owner: str, login: str, vault=None) -> None:
    """Prepare a project database once: the anon and authenticated roles, and the auth and
    storage schemas; with `vault`, the isolated logins. Idempotent."""
    anon, authn, ro = f"{owner}_anon", f"{owner}_authenticated", f"{owner}_readonly"
    for role in (anon, authn, ro):
        backend._run(f"""DO $$ BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = '{role}') THEN
              CREATE ROLE "{role}" NOLOGIN NOINHERIT;
            END IF; END $$""")
        backend._run(f'GRANT "{role}" TO "{login}"')
    # The read-only tools' role reads every row, like the owner, but can't write, lock beyond
    # ACCESS SHARE, or own anything (TM-AI-3). Set on every bootstrap, so existing projects get it.
    backend._run(f'ALTER ROLE "{ro}" NOLOGIN NOINHERIT BYPASSRLS')
    backend._run(BOOTSTRAP_SQL.format(owner=owner, anon=anon, authn=authn, ro=ro), dbname=database)
    from .oauth.flow import bootstrap as oauth_bootstrap

    oauth_bootstrap(backend, database, owner)  # identities, PKCE codes, email one-time codes (strata/oauth)
    from .oauth_server.schema import bootstrap as oauth_server_bootstrap

    oauth_server_bootstrap(backend, database, owner)  # the OAuth server's grants and codes (strata/oauth_server)

    from .auth_schema import CLAIMS_SQL, SQL as AUTH_METHODS_SQL  # passkeys, phone, SAML (strata/auth_schema.py)

    backend._run(AUTH_METHODS_SQL.format(owner=owner, ro=ro), dbname=database)
    if vault is not None:  # before CLAIMS_SQL, which leaves them without set_config
        ensure_isolated_logins(backend, database, owner, vault)
    # Claims only the platform sets: run on every bootstrap, so existing projects get it too.
    backend._run(CLAIMS_SQL.format(owner=owner, anon=anon, authn=authn, ro=ro,
                                   ro_login=isolated_login(owner, "readonly"),
                                   authn_login=isolated_login(owner, "authenticated")), dbname=database)


BOOTSTRAP_SQL = r"""
SET ROLE "{owner}";
CREATE SCHEMA IF NOT EXISTS auth;
CREATE SCHEMA IF NOT EXISTS storage;
GRANT USAGE ON SCHEMA public, auth, storage TO "{anon}", "{authn}";

CREATE TABLE IF NOT EXISTS auth.users (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  email text UNIQUE NOT NULL,
  encrypted_password text NOT NULL,
  raw_user_meta_data jsonb NOT NULL DEFAULT '{{}}',
  created_at timestamptz NOT NULL DEFAULT now(),
  last_sign_in_at timestamptz
);
CREATE TABLE IF NOT EXISTS auth.refresh_tokens (
  token_hash text PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES auth.users ON DELETE CASCADE,
  created_at timestamptz NOT NULL DEFAULT now(),
  revoked boolean NOT NULL DEFAULT false
);
CREATE OR REPLACE FUNCTION auth.jwt() RETURNS jsonb LANGUAGE sql STABLE AS
  $f$ SELECT coalesce(nullif(current_setting('request.jwt.claims', true), ''), '{{}}')::jsonb $f$;
CREATE OR REPLACE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql STABLE AS
  $f$ SELECT nullif(auth.jwt() ->> 'sub', '')::uuid $f$;
CREATE OR REPLACE FUNCTION auth.role() RETURNS text LANGUAGE sql STABLE AS
  $f$ SELECT auth.jwt() ->> 'role' $f$;
GRANT EXECUTE ON FUNCTION auth.jwt(), auth.uid(), auth.role() TO "{anon}", "{authn}";

CREATE TABLE IF NOT EXISTS storage.buckets (
  id text PRIMARY KEY,
  public boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS storage.objects (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  bucket_id text NOT NULL REFERENCES storage.buckets ON DELETE CASCADE,
  name text NOT NULL,
  owner uuid DEFAULT auth.uid(),
  size bigint NOT NULL,
  content_type text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (bucket_id, name)
);
ALTER TABLE storage.buckets ENABLE ROW LEVEL SECURITY;
ALTER TABLE storage.objects ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON storage.buckets, storage.objects TO "{anon}", "{authn}";

-- Columns and tables added after a project was first set up (checked first, so an existing
-- table isn't locked on every bootstrap).
DO $do$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid = 'auth.users'::pg_catalog.regclass
                 AND attname = 'signed_out_at' AND NOT attisdropped) THEN
    ALTER TABLE auth.users ADD COLUMN signed_out_at timestamptz;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid = 'auth.refresh_tokens'::pg_catalog.regclass
                 AND attname = 'generation' AND NOT attisdropped) THEN
    ALTER TABLE auth.refresh_tokens ADD COLUMN generation int;
  END IF;
END $do$;
CREATE TABLE IF NOT EXISTS auth.sign_in_attempts (
  email text PRIMARY KEY,
  failures int NOT NULL DEFAULT 0,
  first_failure_at timestamptz NOT NULL DEFAULT now(),
  locked_until timestamptz
);
CREATE INDEX IF NOT EXISTS refresh_tokens_user_id ON auth.refresh_tokens (user_id);

-- Confirmation emails and second factors (strata/endusers.py). Users from before confirmation
-- existed count as confirmed when they were created.
DO $do$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid = 'auth.users'::pg_catalog.regclass
                 AND attname = 'email_confirmed_at' AND NOT attisdropped) THEN
    ALTER TABLE auth.users ADD COLUMN email_confirmed_at timestamptz;
    UPDATE auth.users SET email_confirmed_at = created_at;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid = 'auth.refresh_tokens'::pg_catalog.regclass
                 AND attname = 'aal' AND NOT attisdropped) THEN
    ALTER TABLE auth.refresh_tokens ADD COLUMN aal text, ADD COLUMN amr jsonb;
  END IF;
END $do$;
CREATE TABLE IF NOT EXISTS auth.email_tokens (
  token_hash text PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES auth.users ON DELETE CASCADE,
  purpose text NOT NULL DEFAULT 'signup',
  redirect_to text,
  password_hash text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  used_at timestamptz
);
CREATE INDEX IF NOT EXISTS email_tokens_user_id ON auth.email_tokens (user_id, created_at);
CREATE TABLE IF NOT EXISTS auth.mfa_factors (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES auth.users ON DELETE CASCADE,
  friendly_name text,
  factor_type text NOT NULL DEFAULT 'totp',
  status text NOT NULL DEFAULT 'unverified',
  secret_enc text NOT NULL,
  last_step bigint,
  failures int NOT NULL DEFAULT 0,
  locked_until timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS mfa_factors_user_id ON auth.mfa_factors (user_id);
CREATE TABLE IF NOT EXISTS auth.mfa_challenges (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  factor_id uuid NOT NULL REFERENCES auth.mfa_factors ON DELETE CASCADE,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  verified_at timestamptz
);
-- The caller's assurance level ('aal1' or 'aal2'; NULL for anon), for policies that require a
-- second factor. Like auth.uid(): SECURITY INVOKER, so it runs with the caller's own rights; its
-- search_path is pinned besides, and every name in it is qualified.
CREATE OR REPLACE FUNCTION auth.aal() RETURNS text LANGUAGE sql STABLE SECURITY INVOKER
  SET search_path = pg_catalog, pg_temp AS
  $f$ SELECT NULLIF(auth.jwt() OPERATOR(pg_catalog.->>) 'aal', '') $f$;
GRANT EXECUTE ON FUNCTION auth.aal() TO "{anon}", "{authn}";

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO "{anon}", "{authn}";
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO "{anon}", "{authn}";
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO "{anon}", "{authn}";
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO "{anon}", "{authn}";
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO "{anon}", "{authn}";
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT EXECUTE ON FUNCTIONS TO "{anon}", "{authn}";

-- The read-only tools' role: USAGE and SELECT on the project's schemas, now and later; not
-- password hashes, refresh tokens or sign-in counters.
DO $do$ DECLARE s name; BEGIN
  FOR s IN SELECT n.nspname FROM pg_catalog.pg_namespace n
           WHERE n.nspname = 'public' OR n.nspowner = (SELECT r.oid FROM pg_catalog.pg_roles r WHERE r.rolname = current_user)
  LOOP
    EXECUTE pg_catalog.format('GRANT USAGE ON SCHEMA %I TO %I', s, '{ro}');
    EXECUTE pg_catalog.format('GRANT SELECT ON ALL TABLES IN SCHEMA %I TO %I', s, '{ro}');
    EXECUTE pg_catalog.format('GRANT SELECT ON ALL SEQUENCES IN SCHEMA %I TO %I', s, '{ro}');
  END LOOP;
END $do$;
REVOKE ALL ON auth.users, auth.refresh_tokens, auth.sign_in_attempts, auth.email_tokens, auth.mfa_factors,
  auth.mfa_challenges FROM "{ro}";
GRANT SELECT (id, email, raw_user_meta_data, created_at, last_sign_in_at, signed_out_at, email_confirmed_at)
  ON auth.users TO "{ro}";
ALTER DEFAULT PRIVILEGES GRANT SELECT ON TABLES TO "{ro}";
ALTER DEFAULT PRIVILEGES GRANT SELECT ON SEQUENCES TO "{ro}";
ALTER DEFAULT PRIVILEGES GRANT USAGE ON SCHEMAS TO "{ro}";
RESET ROLE;
"""


# ---- who is calling ------------------------------------------------------------------------------------

class Caller:
    def __init__(self, role: str, claims: dict, user_id: str | None = None):
        self.role, self.claims, self.user_id = role, claims, user_id


def caller(pdb: ProjectDB, apikey: str | None, authorization: str | None, *, allow_keyless: bool = False) -> Caller:
    """The API key decides the project and the base role; a user's access token (Bearer) makes
    the caller `authenticated`."""
    who = _caller(pdb, apikey, authorization, allow_keyless)
    obs.note(role=who.role)  # for the request's log entry (strata/obs.py)
    return who


def _caller(pdb: ProjectDB, apikey: str | None, authorization: str | None, allow_keyless: bool) -> Caller:
    bearer = authorization[7:].strip() if (authorization or "").lower().startswith("bearer ") else None
    from .oauth_server.verify import caller as oauth_caller

    oauth = oauth_caller(pdb, apikey, bearer)  # an access token from the project's OAuth server
    if oauth is not None:
        return oauth
    key = apikey or bearer
    if not key:
        if allow_keyless:
            return Caller("anon", {"role": "anon"})
        raise errors.Unauthorized("no API key", next_step="Send your project's anon key in the apikey header.")
    claims = tokens.verify(key, pdb.secret)
    if not claims or claims.get("ref") != pdb.project.id or claims.get("role") not in ("anon", "service_role") \
            or claims.get("gen") != pdb.generation:
        raise errors.Unauthorized("invalid API key", next_step="Use a current key from the project's API page.")
    if claims["role"] == "service_role":
        return Caller("service_role", {"role": "service_role"})
    if bearer and bearer != key:
        user = tokens.verify(bearer, pdb.secret)
        if not user or user.get("ref") != pdb.project.id or user.get("role") != "authenticated" \
                or user.get("gen") != pdb.generation:
            raise errors.Unauthorized("invalid or expired access token", next_step="Sign in again.")
        return Caller("authenticated", user, user_id=user["sub"])
    return Caller("anon", {"role": "anon"})


Key = Annotated[str | None, Header(alias="apikey")]
Auth = Annotated[str | None, Header()]


class NotAcceptable(errors.ControlPlaneError):
    """Accept: application/vnd.pgrst.object+json, but the result isn't exactly one row: PostgREST's
    PGRST116, which supabase-js's .single() and .maybeSingle() look for."""
    status_code, code = 406, "PGRST116"


def _one_row(request: Request, rows):
    """`rows`, or its only row when the client asked for a single object (Accept:
    application/vnd.pgrst.object+json). Raised inside the transaction, a write is rolled back."""
    if rows is None or not request.headers.get("accept", "").startswith("application/vnd.pgrst.object"):
        return rows
    if len(rows) != 1:
        raise NotAcceptable("JSON object requested, multiple (or no) rows returned",
                            detail=f"The result contains {len(rows)} rows")
    return rows[0]


class UndefinedTable(errors.ControlPlaneError):
    """SQLSTATE 42P01 (relation does not exist)."""
    status_code, code = 400, "undefined_table"


def _pg_error(exc) -> errors.ControlPlaneError:
    import psycopg

    code = getattr(getattr(exc, "diag", None), "sqlstate", None) or ""
    msg = (getattr(getattr(exc, "diag", None), "message_primary", None) or str(exc)).strip()
    if isinstance(exc, psycopg.errors.InsufficientPrivilege) or code == "42501":
        return errors.Forbidden(msg, next_step="Check the table's row-level security policies and grants.",
                                pg_code=code)
    if code == "57014":
        return errors.InvalidRequest(f"the statement took longer than {STATEMENT_TIMEOUT} and was cancelled",
                                     pg_code=code)
    if code == "42P01":
        # A missing relation in a submitted query is a bad request, not a missing endpoint.
        return UndefinedTable(msg, next_step="Check the table's name and schema.", pg_code=code)
    if code == "42883":
        return errors.NotFound(msg, pg_code=code)
    if code.startswith("23"):
        return errors.Conflict(msg, pg_code=code)
    return errors.InvalidRequest(msg, pg_code=code)


def _run(pdb: ProjectDB, who: Caller, fn):
    """Run `fn(conn)` in one transaction as the caller; database errors become API errors."""
    import psycopg

    try:
        conn = pdb.connect(who.role, who.claims)
    except psycopg.OperationalError as exc:
        raise errors.Unavailable("the project's database can't be reached", retry_after=2) from exc
    try:
        with deadline(conn), conn:
            return fn(conn)
    except psycopg.Error as exc:
        raise _pg_error(exc) from None
    finally:
        conn.close()


# ---- REST: /rest/v1 --------------------------------------------------------------------------------------

def _q(name: str) -> str:
    """A name for something new (an imported table, its columns): letters, digits and underscores."""
    if not IDENT.match(name):
        raise errors.InvalidRequest(f"invalid name {name[:80]!r}", next_step="Use letters, digits and underscores.")
    return '"' + name + '"'


def _qi(name: str) -> str:
    """An existing table's, column's or function's name, as quote_ident quotes it: any name Postgres
    allows ("order items", café), a double quote in it doubled so it can't end the identifier. The
    REST handlers only quote names they found in the catalog first (_columns, the function lookup)."""
    if not isinstance(name, str) or not name or "\x00" in name or len(name.encode()) > 63:
        raise errors.InvalidRequest(f"invalid name {str(name)[:80]!r}")
    return '"' + name.replace('"', '""') + '"'


def _columns(conn, table: str) -> dict[str, str]:
    rows = conn.execute("""SELECT a.attname, format_type(a.atttypid, a.atttypmod)
        FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relname = %s AND c.relkind IN ('r','v','m','p','f')
          AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum""", (table,)).fetchall()
    if not rows:
        raise errors.NotFound(f"table public.{table} not found",
                              next_step="Create it in the table editor, or check the name.")
    return dict(rows)


OPS = {"eq": "=", "neq": "<>", "gt": ">", "gte": ">=", "lt": "<", "lte": "<=", "like": "LIKE", "ilike": "ILIKE"}
RESERVED = {"select", "order", "limit", "offset", "on_conflict", "columns"}


def _where(params, cols: dict[str, str]) -> tuple[str, list]:
    parts, args = [], []
    for col, raw in params.multi_items():
        if col in RESERVED:
            continue
        if col not in cols:
            raise errors.InvalidRequest(f"unknown column {col!r}", next_step=f"Columns: {', '.join(cols)}.")
        neg = raw.startswith("not.")
        op, _, val = (raw[4:] if neg else raw).partition(".")
        c = _qi(col)
        if op in OPS:
            v = val.replace("*", "%") if op in ("like", "ilike") else val
            expr, a = f"{c} {OPS[op]} %s", [v]
        elif op == "is":
            lit = {"null": "NULL", "true": "TRUE", "false": "FALSE"}.get(val.lower())
            if lit is None:
                raise errors.InvalidRequest("is. takes null, true or false")
            expr, a = f"{c} IS {lit}", []
        elif op == "in":
            items = _in_list(val)
            if not items:
                expr, a = "FALSE", []
            else:
                expr, a = f"{c} IN ({', '.join(['%s'] * len(items))})", items
        else:
            raise errors.InvalidRequest(f"unknown filter {op!r} on {col}",
                                        next_step="Use eq, neq, gt, gte, lt, lte, like, ilike, is or in.")
        parts.append(f"NOT ({expr})" if neg else expr)
        args += a
    return (" WHERE " + " AND ".join(parts)) if parts else "", args


def _in_list(val: str) -> list[str]:
    """The values of an in.(...) filter, as PostgREST reads them: separated by commas; a value in
    double quotes may hold commas, parentheses and spaces, and a backslash in it escapes the next
    character (postgrest-js quotes any value with one of ,()" in it)."""
    s = val.strip()
    if s.startswith("(") and s.endswith(")"):
        s = s[1:-1]
    items, i, n = [], 0, len(s)
    while i < n:
        while i < n and s[i] == " ":
            i += 1
        if i < n and s[i] == '"':
            i, buf = i + 1, []
            while i < n and s[i] != '"':
                if s[i] == "\\" and i + 1 < n:
                    i += 1
                buf.append(s[i])
                i += 1
            items.append("".join(buf))
            j = s.find(",", i)
            i = n if j < 0 else j
        else:
            j = s.find(",", i)
            j = n if j < 0 else j
            if s[i:j].strip():
                items.append(s[i:j].strip())
            i = j
        i += 1
    return items


def _select_list(params, cols) -> str:
    sel = params.get("select", "*").strip()
    if sel in ("", "*"):
        return "*"
    names = [s.strip() for s in sel.split(",") if s.strip()]
    for n in names:
        if n not in cols:
            raise errors.InvalidRequest(f"unknown column {n!r} in select")
    return ", ".join(_qi(n) for n in names)


def _order(params, cols) -> str:
    out = []
    for item in [x for x in params.get("order", "").split(",") if x]:
        col, *mods = item.split(".")
        if col not in cols:
            raise errors.InvalidRequest(f"unknown column {col!r} in order")
        d = " DESC" if "desc" in mods else " ASC"
        n = " NULLS FIRST" if "nullsfirst" in mods else (" NULLS LAST" if "nullslast" in mods else "")
        out.append(_qi(col) + d + n)
    return (" ORDER BY " + ", ".join(out)) if out else ""


def _int(params, name, default, hi=None):
    try:
        v = int(params.get(name, default))
    except ValueError:
        raise errors.InvalidRequest(f"{name} must be a number") from None
    if v < 0:
        raise errors.InvalidRequest(f"{name} can't be negative")
    return min(v, hi) if hi else v


def _prefer(request: Request) -> dict:
    out = {}
    for part in request.headers.get("prefer", "").split(","):
        k, _, v = part.strip().partition("=")
        if k:
            out[k] = v
    return out


def _json(data, status=200, headers=None) -> Response:
    return Response(json.dumps(data, default=str), status_code=status, media_type="application/json",
                    headers=headers)


@router.get("/rest/v1/")
def rest_schema(ref: str, request: Request, db: DB, apikey: Key = None, authorization: Auth = None):
    """The tables and functions the REST API serves, with their columns."""
    pdb = project_db(request, db, ref)
    who = caller(pdb, apikey, authorization)
    return _run(pdb, who, lambda conn: {"tables": _tables(conn), "functions": _functions(conn)})


@router.head("/rest/v1/{table}")  # registered separately so each method has its own OpenAPI operationId
@router.get("/rest/v1/{table}")
def rest_read(ref: str, table: str, request: Request, db: DB, apikey: Key = None, authorization: Auth = None):
    pdb = project_db(request, db, ref)
    who = caller(pdb, apikey, authorization)
    params, prefer = request.query_params, _prefer(request)

    def go(conn):
        cols = _columns(conn, table)
        where, args = _where(params, cols)
        limit, offset = _int(params, "limit", MAX_ROWS, MAX_ROWS), _int(params, "offset", 0)
        sql_ = (f"SELECT {_select_list(params, cols)} FROM public.{_qi(table)}{where}{_order(params, cols)}"
                f" LIMIT {limit} OFFSET {offset}")
        # nosemgrep: sqlalchemy-execute-raw-query -- REST query builder: identifiers found in the catalog and quoted by _qi, values bound as parameters, limit and offset integers
        rows = conn.execute(f"SELECT coalesce(json_agg(r), '[]'::json) FROM ({sql_}) r", args).fetchone()[0]
        headers = {}
        if prefer.get("count") == "exact":
            # nosemgrep: sqlalchemy-execute-raw-query -- REST query builder: identifiers found in the catalog and quoted by _qi, values bound as parameters
            total = conn.execute(f"SELECT count(*) FROM public.{_qi(table)}{where}", args).fetchone()[0]
            end = offset + len(rows) - 1
            headers["Content-Range"] = f"{offset}-{end}/{total}" if rows else f"*/{total}"
        return _one_row(request, rows), headers

    out, headers = _run(pdb, who, go)
    if request.method == "HEAD":
        # supabase-js's select(..., {head: true}): the same answer's headers (Content-Range), no rows.
        return Response(status_code=200, media_type="application/json", headers=headers)
    return _json(out, headers=headers)


@router.post("/rest/v1/{table}")
async def rest_insert(ref: str, table: str, request: Request, db: DB, apikey: Key = None,
                      authorization: Auth = None):
    pdb = project_db(request, db, ref)
    who = caller(pdb, apikey, authorization)
    body = await _body_json(request)
    rows = body if isinstance(body, list) else [body]
    if not rows or not all(isinstance(r, dict) and r for r in rows):
        raise errors.InvalidRequest("send a JSON object, or an array of objects, with column values")
    prefer, params = _prefer(request), request.query_params

    def insert(conn, cols, batch, target):
        names = sorted({k for r in batch for k in r})
        ql = ", ".join(_qi(n) for n in names)
        conflict = ""
        if target is not None:
            if prefer["resolution"] == "ignore-duplicates":
                conflict = f" ON CONFLICT ({', '.join(_qi(c) for c in target)}) DO NOTHING"
            else:
                sets = ", ".join(f"{_qi(n)} = EXCLUDED.{_qi(n)}" for n in names if n not in target)
                conflict = (f" ON CONFLICT ({', '.join(_qi(c) for c in target)}) "
                            + (f"DO UPDATE SET {sets}" if sets else "DO NOTHING"))
        sql_ = (f"INSERT INTO public.{_qi(table)} ({ql}) SELECT {ql} FROM "
                f"json_populate_recordset(NULL::public.{_qi(table)}, %s){conflict}")
        if prefer.get("return") == "representation":
            return conn.execute(f"WITH ins AS ({sql_} RETURNING {_select_list(params, cols)}) "
                                "SELECT coalesce(json_agg(ins), '[]'::json) FROM ins",
                                (json.dumps(batch),)).fetchone()[0]
        conn.execute(sql_, (json.dumps(batch),))
        return None

    def go(conn):
        cols = _columns(conn, table)
        for n in sorted({k for r in rows for k in r}):
            if n not in cols:
                raise errors.InvalidRequest(f"unknown column {n!r}", next_step=f"Columns: {', '.join(cols)}.")
        _select_list(params, cols)  # an unknown column in ?select= is refused before anything is written
        target = None
        if prefer.get("resolution") in ("merge-duplicates", "ignore-duplicates"):
            target = [c.strip() for c in params.get("on_conflict", "").split(",") if c.strip()] or \
                _primary_key(conn, table)
            for c in target:
                if c not in cols:
                    raise errors.InvalidRequest(f"unknown column {c!r} in on_conflict")
        batches = [rows]
        if prefer.get("missing") == "default":
            # A key a row leaves out gets the column's default, not NULL: each run of consecutive
            # rows with the same keys is one statement naming only those columns (rows keep their order).
            batches = []
            for r in rows:
                if batches and set(batches[-1][0]) == set(r):
                    batches[-1].append(r)
                else:
                    batches.append([r])
        out = [insert(conn, cols, b, target) for b in batches]
        if out[0] is None:
            return None
        return _one_row(request, [row for part in out for row in part])

    out = _run(pdb, who, go)
    return _json(out, 201) if out is not None else Response(status_code=201)


@router.patch("/rest/v1/{table}")
async def rest_update(ref: str, table: str, request: Request, db: DB, apikey: Key = None,
                      authorization: Auth = None):
    pdb = project_db(request, db, ref)
    who = caller(pdb, apikey, authorization)
    body = await _body_json(request)
    if not isinstance(body, dict) or not body:
        raise errors.InvalidRequest("send a JSON object with the columns to change")
    params, prefer = request.query_params, _prefer(request)

    def go(conn):
        cols = _columns(conn, table)
        for n in body:
            if n not in cols:
                raise errors.InvalidRequest(f"unknown column {n!r}")
        where, args = _where(params, cols)
        if not where:
            raise errors.InvalidRequest("an update needs a filter", next_step="Add one, e.g. ?id=eq.1.")
        names = list(body)
        ql = ", ".join(_qi(n) for n in names)
        sql_ = (f"UPDATE public.{_qi(table)} SET ({ql}) = (SELECT {ql} FROM "
                f"json_populate_record(NULL::public.{_qi(table)}, %s)){where}")
        a = [json.dumps(body), *args]
        if prefer.get("return") == "representation":
            return _one_row(request, conn.execute(
                f"WITH u AS ({sql_} RETURNING {_select_list(params, cols)}) "
                "SELECT coalesce(json_agg(u), '[]'::json) FROM u", a).fetchone()[0])
        conn.execute(sql_, a)
        return None

    out = _run(pdb, who, go)
    return _json(out) if out is not None else Response(status_code=204)


@router.delete("/rest/v1/{table}")
def rest_delete(ref: str, table: str, request: Request, db: DB, apikey: Key = None, authorization: Auth = None):
    pdb = project_db(request, db, ref)
    who = caller(pdb, apikey, authorization)
    params, prefer = request.query_params, _prefer(request)

    def go(conn):
        cols = _columns(conn, table)
        where, args = _where(params, cols)
        if not where:
            raise errors.InvalidRequest("a delete needs a filter", next_step="Add one, e.g. ?id=eq.1.")
        sql_ = f"DELETE FROM public.{_qi(table)}{where}"
        if prefer.get("return") == "representation":
            return _one_row(request, conn.execute(
                f"WITH d AS ({sql_} RETURNING {_select_list(params, cols)}) "
                "SELECT coalesce(json_agg(d), '[]'::json) FROM d", args).fetchone()[0])
        # nosemgrep: sqlalchemy-execute-raw-query -- REST query builder: identifiers found in the catalog and quoted by _qi, values bound as parameters
        conn.execute(sql_, args)
        return None

    out = _run(pdb, who, go)
    return _json(out) if out is not None else Response(status_code=204)


@router.post("/rest/v1/rpc/{fn}")
async def rest_rpc(ref: str, fn: str, request: Request, db: DB, apikey: Key = None, authorization: Auth = None):
    """Call a function in schema public with named arguments."""
    pdb = project_db(request, db, ref)
    who = caller(pdb, apikey, authorization)
    body = await _body_json(request, default={})
    if not isinstance(body, dict):
        raise errors.InvalidRequest("send the arguments as a JSON object")

    def go(conn):
        rows = conn.execute("""SELECT p.proargnames, array(SELECT format_type(t, NULL) FROM unnest(p.proargtypes) t),
                   p.proretset, t.typtype
            FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace JOIN pg_type t ON t.oid = p.prorettype
            WHERE n.nspname = 'public' AND p.proname = %s
              AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e')""", (fn,)).fetchall()
        match = [r for r in rows if set(body) <= set((r[0] or [])[:len(r[1])])]
        if not match:
            raise errors.NotFound(f"function public.{fn} with arguments {sorted(body)} not found")
        names, types, setof, typtype = match[0]
        names = names or []  # a function without arguments has no argument names (NULL)
        args = ", ".join(f"{_qi(n)} => %s::{t}" for n, t in zip(names, types) if n in body)
        vals = [_rpc_arg(body[n], t) for n, t in zip(names, types) if n in body]
        if setof or typtype == "c":
            sql_ = f"SELECT coalesce(json_agg(x), '[]'::json) FROM public.{_qi(fn)}({args}) x"
            # nosemgrep: sqlalchemy-execute-raw-query -- RPC: the function and argument names found in the catalog and quoted by _qi, types from the catalog, values bound
            out = conn.execute(sql_, vals).fetchone()[0]
            return out if setof else (out[0] if out else None)
        # nosemgrep: sqlalchemy-execute-raw-query -- RPC: the function and argument names found in the catalog and quoted by _qi, types from the catalog, values bound
        return conn.execute(f"SELECT to_json(public.{_qi(fn)}({args}))", vals).fetchone()[0]

    return _json(_run(pdb, who, go))


def _rpc_arg(value, pg_type: str):
    """An RPC argument as its parameter's type takes it: JSON text for json/jsonb (a string or a
    number too), a list for an array (psycopg sends it as an array), else the value itself."""
    if value is None:
        return None
    if pg_type in ("json", "jsonb"):
        return json.dumps(value)
    if pg_type.endswith("[]") and isinstance(value, list):
        if pg_type in ("json[]", "jsonb[]"):
            return [None if v is None else json.dumps(v) for v in value]
        return [json.dumps(v) if isinstance(v, dict) else v for v in value]
    return json.dumps(value) if isinstance(value, (dict, list)) else value


async def _body_json(request: Request, default=None):
    raw = await request.body()
    if not raw:
        if default is not None:
            return default
        raise errors.InvalidRequest("send a JSON body")
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        raise errors.InvalidRequest("the body isn't valid JSON") from None


def _primary_key(conn, table: str) -> list[str]:
    return [r[0] for r in conn.execute("""SELECT a.attname FROM pg_index i
        JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
        WHERE i.indrelid = ('public.' || quote_ident(%s))::regclass AND i.indisprimary""", (table,)).fetchall()]


def _tables(conn) -> list[dict]:
    # reltuples is only refreshed by ANALYZE (and is -1 before the first one), so a freshly loaded
    # table reads 0; n_live_tup follows inserts and deletes as they commit. Take the larger.
    rows = conn.execute("""SELECT c.relname, c.relrowsecurity,
          greatest(c.reltuples, coalesce((SELECT s.n_live_tup FROM pg_stat_user_tables s WHERE s.relid = c.oid), 0))::bigint,
          coalesce(json_agg(json_build_object('name', a.attname, 'type', format_type(a.atttypid, a.atttypmod),
            'nullable', NOT a.attnotnull, 'identity', a.attidentity <> '',
            'default', CASE a.attidentity WHEN 'a' THEN 'generated always as identity'
                                          WHEN 'd' THEN 'generated by default as identity'
                                          ELSE pg_get_expr(d.adbin, d.adrelid) END,
            'primary_key', coalesce(a.attnum = ANY(i.indkey), false)) ORDER BY a.attnum)
            FILTER (WHERE a.attnum > 0), '[]'::json),
          (SELECT count(*) FROM pg_policy pol WHERE pol.polrelid = c.oid)
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        LEFT JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
        LEFT JOIN pg_attrdef d ON d.adrelid = c.oid AND d.adnum = a.attnum
        LEFT JOIN pg_index i ON i.indrelid = c.oid AND i.indisprimary
        WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm')
        GROUP BY c.oid, c.relname, c.relrowsecurity, c.reltuples ORDER BY c.relname""").fetchall()
    return [{"name": n, "rls_enabled": rls, "policies": pol, "rows_estimate": max(int(est), 0), "columns": cols}
            for n, rls, est, cols, pol in rows]


def _functions(conn) -> list[dict]:
    rows = conn.execute("""SELECT p.proname, pg_get_function_arguments(p.oid), pg_get_function_result(p.oid)
        FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'public' AND p.prokind = 'f'
          AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e')  -- an extension's own functions (pgvector's) aren't the project's API
        ORDER BY 1""").fetchall()
    return [{"name": n, "arguments": a, "returns": r} for n, a, r in rows]


# ---- Auth: /auth/v1 --------------------------------------------------------------------------------------

def _owner(pdb: ProjectDB) -> Caller:
    return Caller("service_role", {"role": "service_role"})


def _session(pdb: ProjectDB, conn, user: dict, *, aal: str = "aal1", amr: list | None = None) -> dict:
    """A new access token and refresh token. `aal`/`amr` (assurance level, and how the user
    authenticated) go into the access token and are kept with the refresh token, so a refresh
    doesn't raise them (strata/endusers.py)."""
    now = int(time.time())
    amr = amr if amr is not None else [{"method": "password", "timestamp": now}]
    refresh = secrets.token_urlsafe(32)
    # The issue time to the microsecond, on the database's clock (signed_out_since): clock_timestamp(),
    # not now(), so a session issued in the same transaction that set signed_out_at comes after it.
    iat_us = conn.execute("INSERT INTO auth.refresh_tokens (token_hash, user_id, generation, aal, amr) "
                          "VALUES (%s, %s, %s, %s, %s) "
                          "RETURNING (extract(epoch FROM clock_timestamp()) * 1000000)::bigint",
                          (hashlib.sha256(refresh.encode()).hexdigest(), user["id"], pdb.generation, aal,
                           json.dumps(amr))).fetchone()[0]
    access = tokens.sign({"iss": "strata", "ref": pdb.project.id, "gen": pdb.generation, "role": "authenticated",
                          "sub": str(user["id"]), "email": user["email"], "phone": user.get("phone") or "",
                          "aal": aal, "amr": amr,
                          "iat": now, "iat_us": int(iat_us), "exp": now + ACCESS_TTL_S}, pdb.secret)
    return {"access_token": access, "token_type": "bearer", "expires_in": ACCESS_TTL_S, "expires_at": now + ACCESS_TTL_S,
            "refresh_token": refresh, "user": _user_view(user)}


def _user_view(u: dict) -> dict:
    confirmed = u.get("email_confirmed_at")
    return {"id": str(u["id"]), "email": u["email"], "user_metadata": u.get("raw_user_meta_data") or {},
            "created_at": u["created_at"].isoformat(),
            "last_sign_in_at": u["last_sign_in_at"].isoformat() if u.get("last_sign_in_at") else None,
            "email_confirmed_at": confirmed.isoformat() if confirmed else None,
            "phone": u.get("phone") or "",
            "phone_confirmed_at": u["phone_confirmed_at"].isoformat() if u.get("phone_confirmed_at") else None}


USER_COLS = "id, email, encrypted_password, raw_user_meta_data, created_at, last_sign_in_at, email_confirmed_at, " \
            "phone, phone_confirmed_at"


def _fetch_user(conn, where: str, arg) -> dict | None:
    # nosemgrep: sqlalchemy-execute-raw-query -- USER_COLS is a constant and every caller passes a constant condition; the value is bound
    cur = conn.execute(f"SELECT {USER_COLS} FROM auth.users WHERE {where}", (arg,))
    row = cur.fetchone()
    return dict(zip([c.name for c in cur.description], row)) if row else None


# The per-address bucket across every project is this many times looser than one project's: it
# stops one address flooding the region, while a shared egress address (a serverless platform, a
# NAT) used by one tenant's end users can't use up another project's allowance (TM-DATAPLANE-4).
ANON_GLOBAL_FACTOR = 10


def _anon_limiters(request: Request):
    from ..limits import AnonymousLimiter

    st = request.app.state
    s = st.platform.settings
    if getattr(st, "strata_anon", None) is None:
        st.strata_anon = AnonymousLimiter(s.anon_burst, s.anon_refill, name="strata.anon")
    if getattr(st, "strata_anon_address", None) is None:
        st.strata_anon_address = AnonymousLimiter(s.anon_burst * ANON_GLOBAL_FACTOR, s.anon_refill * ANON_GLOBAL_FACTOR,
                                                  name="strata.anon.address")
    return st.strata_anon, st.strata_anon_address


def _anon_keys(request: Request) -> tuple[str, str]:
    """(project and address, address): the project's end users from one address have their own
    bucket, whatever other projects' traffic from that address did."""
    from ..clientip import request_address_key

    addr = request_address_key(request)  # an IPv6 client by its /64
    ref = str(request.path_params.get("ref") or "-")[:64]
    return f"{ref}|{addr}", addr


def _anon_throttled() -> errors.Throttled:
    return errors.Throttled("too many requests from this address", retry_after=10, next_step="Retry later.")


def _anon_limit(request: Request) -> None:
    """Sign-up and token requests carry no credential to charge, so they draw on a bucket per
    project and address, and on a looser one per address across every project (the same limits
    as the control plane's own sign-in, SR-13; TM-DATAPLANE-4). Blocking (a Valkey round trip):
    for sync endpoints, which run in a worker thread. Async code uses `_anon_limit_async`
    (TM-VALKEY-6)."""
    per_project, per_address = _anon_limiters(request)
    key, addr = _anon_keys(request)
    if not per_project.allow(key) or not per_address.allow(addr):
        raise _anon_throttled()


async def _anon_limit_async(request: Request) -> None:
    """`_anon_limit` for async endpoints: the Valkey round trip stays off the event loop."""
    per_project, per_address = _anon_limiters(request)
    key, addr = _anon_keys(request)
    if not await per_project.allow_async(key) or not await per_address.allow_async(addr):
        raise _anon_throttled()


@router.post("/auth/v1/signup")
async def auth_signup(ref: str, request: Request, db: DB, apikey: Key = None, authorization: Auth = None):
    """Sign up an end user. With the project's "Confirm email" on (the default for new projects),
    the user must open an emailed link before signing in, and the reply is the same for every
    address (strata/endusers.py). With it off, the user is signed in at once, and an address that
    already has an account answers 409."""
    from .endusers import check_redirect, settings_for, signup_confirming

    await _anon_limit_async(request)
    pdb = project_db(request, db, ref)
    caller(pdb, apikey, authorization)
    body = await _body_json(request)
    email, password = _credentials(body)
    meta = body.get("data") or {}
    st = settings_for(db, pdb.project)
    if st.confirm_email:
        opts = body.get("options") if isinstance(body.get("options"), dict) else {}
        redirect_to = check_redirect(st, request.query_params.get("redirect_to") or body.get("redirect_to")
                                     or opts.get("email_redirect_to"))
        # The password hash is slow on purpose (tokens.hash_password): never on the event loop.
        return await run_in_threadpool(signup_confirming, request, pdb, st, email, password, meta if isinstance(meta, dict) else {}, redirect_to)

    def go(conn):
        if _fetch_user(conn, "email = %s", email):
            # This says the email has an account: the contract with confirmation off. Turning on
            # "Confirm email" gives a reply that doesn't (TM-ACCOUNTS-14); the per-address limit
            # above slows harvesting (TM-DATAPLANE-4).
            raise errors.Conflict("a user with this email already exists", next_step="Sign in instead.")
        conn.execute("INSERT INTO auth.users (email, encrypted_password, raw_user_meta_data, last_sign_in_at, "
                     "email_confirmed_at) VALUES (%s, %s, %s, now(), now())",
                     (email, tokens.hash_password(password), json.dumps(meta)))
        return _session(pdb, conn, _fetch_user(conn, "email = %s", email))

    return await run_in_threadpool(_run, pdb, _owner(pdb), go)


def _credentials(body) -> tuple[str, str]:
    if not isinstance(body, dict):
        raise errors.InvalidRequest("send email and password")
    email, password = str(body.get("email") or "").strip().lower(), str(body.get("password") or "")
    if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email) or len(email) > 320:
        raise errors.InvalidRequest("a valid email is required")
    if len(password) < 6 or len(password) > 200:
        raise errors.InvalidRequest("the password must be 6 to 200 characters")
    return email, password


def password_user(conn, email: str, password: str, *, confirm_email: bool = True):
    """The user with this email and password, or the error to answer (committed first: a failure is
    counted). Failed passwords are counted per email, known or not (so the lockout says nothing about
    who has an account), in the project's own auth.sign_in_attempts: every API process shares the
    count, and a restart doesn't reset it (TM-DATAPLANE-4). Also the OAuth server's hosted sign-in.

    A user still waiting for confirmation is refused (EmailNotConfirmed) only while the project's
    "Confirm email" (`confirm_email`) is on. With it off, nothing would ever confirm them (no
    links are sent, and signing up again finds the address taken): the right password confirms
    them now, as signing up with confirmation off does."""
    from .endusers import EmailNotConfirmed

    email = email.strip().lower()[:320]
    locked = errors.Throttled("too many failed sign-ins for this email", retry_after=900,
                              next_step="Wait 15 minutes, then try again.")
    row = conn.execute("SELECT locked_until > now() FROM auth.sign_in_attempts WHERE email = %s",
                       (email,)).fetchone()
    if row and row[0]:
        return locked
    user = _fetch_user(conn, "email = %s", email)
    if not tokens.check_password(password, user["encrypted_password"] if user else None):
        # nosemgrep: sqlalchemy-execute-raw-query -- SIGN_IN_WINDOW is a module constant; the email is bound
        conn.execute(f"""INSERT INTO auth.sign_in_attempts AS a (email, failures) VALUES (%s, 1)
            ON CONFLICT (email) DO UPDATE SET
              failures = CASE WHEN a.first_failure_at < now() - interval '{SIGN_IN_WINDOW}' THEN 1 ELSE a.failures + 1 END,
              first_failure_at = CASE WHEN a.first_failure_at < now() - interval '{SIGN_IN_WINDOW}' THEN now()
                                      ELSE a.first_failure_at END,
              locked_until = CASE WHEN a.first_failure_at >= now() - interval '{SIGN_IN_WINDOW}'
                                   AND a.failures + 1 >= {SIGN_IN_FAILURES}
                                  THEN now() + interval '{SIGN_IN_WINDOW}' END""", (email,))
        conn.execute("DELETE FROM auth.sign_in_attempts WHERE first_failure_at < now() - interval '1 day' "
                     "AND (locked_until IS NULL OR locked_until < now())")
        return errors.Unauthorized("invalid email or password")
    conn.execute("DELETE FROM auth.sign_in_attempts WHERE email = %s", (email,))
    if tokens.needs_rehash(user["encrypted_password"]):
        # Made with an older scrypt cost: the password just matched, so store it at today's.
        conn.execute("UPDATE auth.users SET encrypted_password = %s WHERE id = %s AND encrypted_password = %s",
                     (tokens.hash_password(password), user["id"], user["encrypted_password"]))
    if user.get("email_confirmed_at") is None:
        if confirm_email:
            # Said only after the right password, so it tells nothing to someone who lacks it.
            return EmailNotConfirmed("confirm your email first",
                                     next_step="Open the link we emailed you, or ask for another with "
                                               "POST /auth/v1/resend.")
        conn.execute("UPDATE auth.users SET email_confirmed_at = now() WHERE id = %s AND email_confirmed_at IS NULL",
                     (user["id"],))
        # Links still out for other pending sign-ups of the address mustn't set another password now.
        conn.execute("UPDATE auth.email_tokens SET used_at = now() WHERE user_id = %s AND used_at IS NULL",
                     (user["id"],))
        user = _fetch_user(conn, "id = %s", user["id"])
    conn.execute("UPDATE auth.users SET last_sign_in_at = now() WHERE id = %s", (user["id"],))
    return user


@router.post("/auth/v1/token")
async def auth_token(ref: str, request: Request, db: DB, grant_type: str = "password", apikey: Key = None,
                     authorization: Auth = None):
    await _anon_limit_async(request)
    pdb = project_db(request, db, ref)
    caller(pdb, apikey, authorization)
    body = await _body_json(request)

    from .endusers import settings_for

    confirm = bool(settings_for(db, pdb.project).confirm_email)

    def password_grant(conn):
        user = password_user(conn, str(body.get("email") or ""), str(body.get("password") or ""),
                             confirm_email=confirm)
        if isinstance(user, errors.ControlPlaneError):
            return user  # committed (the failure is counted), then raised
        return _session(pdb, conn, user)

    def refresh_grant(conn):
        # A refresh token works once, for REFRESH_TTL_S, and only under the keys it was issued
        # with (rotating the keys signs everyone out). Tokens from before generations were
        # recorded count as the first generation. Presenting a spent token again means it was
        # copied: every session of that user ends (TM-DATAPLANE-7).
        h = hashlib.sha256(str(body.get("refresh_token") or "").encode()).hexdigest()
        row = conn.execute("UPDATE auth.refresh_tokens SET revoked = true WHERE token_hash = %s AND NOT revoked "
                           "RETURNING user_id, coalesce(generation, 1) = %s, "
                           f"created_at > now() - interval '{REFRESH_TTL_S} seconds', aal, amr",
                           (h, pdb.generation)).fetchone()
        bad = errors.Unauthorized("invalid refresh token", next_step="Sign in again.")
        if row is None:
            spent = conn.execute("SELECT user_id FROM auth.refresh_tokens WHERE token_hash = %s", (h,)).fetchone()
            if spent:
                conn.execute("UPDATE auth.refresh_tokens SET revoked = true WHERE user_id = %s AND NOT revoked",
                             (spent[0],))
            return bad  # committed, then raised
        if not (row[1] and row[2]):
            return bad
        user = _fetch_user(conn, "id = %s", row[0])
        if not user:
            return bad
        # The level the session reached is kept, never raised: a refresh token issued at aal1
        # stays aal1. It drops to aal1 once the user has no verified factor left.
        aal = row[3] if row[3] in ("aal1", "aal2") else "aal1"
        if aal == "aal2" and not has_verified_factor(conn, user["id"]):
            aal = "aal1"
        amr = row[4] if isinstance(row[4], list) else None
        if aal == "aal1" and amr:
            amr = [m for m in amr if isinstance(m, dict) and m.get("method") != "totp"] or None
        return _session(pdb, conn, user, aal=aal, amr=amr)

    from .endusers import has_verified_factor

    from .oauth.flow import pkce_grant

    grants = {"password": password_grant, "refresh_token": refresh_grant,
              "pkce": lambda conn: pkce_grant(pdb, conn, body)}  # a provider or magic-link sign-in (strata/oauth)
    if grant_type not in grants or not isinstance(body, dict):
        raise errors.InvalidRequest("grant_type must be password, refresh_token or pkce")
    # A password grant hashes (slow on purpose): the database work runs off the event loop.
    out = await run_in_threadpool(_run, pdb, _owner(pdb), grants[grant_type])
    if isinstance(out, errors.ControlPlaneError):
        raise out
    return out


def _signed_in(pdb, apikey, authorization) -> Caller:
    who = caller(pdb, apikey, authorization)
    if who.role != "authenticated":
        raise errors.Unauthorized("sign in first", next_step="Send the user's access token as Authorization: Bearer.")
    if who.claims.get("client_id"):
        # An app's OAuth token acts on the user's data, never on the account itself (factors,
        # sign-out, grants): TM-OAUTHSRV-13.
        raise errors.Forbidden("this needs the user's own session, not an app's OAuth token",
                               next_step="Sign in to the project's own app.")
    return who


@router.get("/auth/v1/user")
def auth_user(ref: str, request: Request, db: DB, apikey: Key = None, authorization: Auth = None):
    from .endusers import _factor_view, factors_of

    pdb = project_db(request, db, ref)
    who = _signed_in(pdb, apikey, authorization)
    def go(conn):
        user = _fetch_user(conn, "id = %s", who.user_id)
        ended = conn.execute(SIGNED_OUT_US, (who.user_id,)).fetchone()
        return user, ended[0] if ended else None

    from .oauth.flow import identities_of

    def more(conn):
        idents = identities_of(conn, who.user_id)
        return factors_of(conn, who.user_id), idents, _sign_in_kinds(conn, who.user_id, idents)

    user, ended, factors, idents, kinds = _run(pdb, _owner(pdb), lambda conn: go(conn) + more(conn))
    if user is None:
        raise errors.Unauthorized("this user no longer exists")
    if signed_out_since(who.claims, ended):
        raise errors.Unauthorized("this session has ended", next_step="Sign in again.")
    return {**_user_view(user), "aal": who.claims.get("aal") or "aal1", "amr": who.claims.get("amr") or [],
            "factors": [_factor_view(f) for f in factors], "identities": idents,
            "app_metadata": app_metadata(user, idents, **kinds)}


def _sign_in_kinds(conn, user_id, idents: list[dict]) -> dict:
    """What app_metadata needs beyond the user row and its identities: the SAML identity providers
    the user signs in through (oldest link first), and whether the user has signed in with an
    emailed link or code (strata/oauth/otp.py)."""
    sso: list[str] = []
    if conn.execute("SELECT to_regclass('auth.saml_identities')").fetchone()[0] is not None:
        sso = [r[0] for r in conn.execute("SELECT provider_id FROM auth.saml_identities WHERE user_id = %s "
                                          "ORDER BY created_at, provider_id", (user_id,)).fetchall()]
    emailed = False
    if idents and conn.execute("SELECT to_regclass('auth.otp_tokens')").fetchone()[0] is not None:
        emailed = conn.execute("SELECT 1 FROM auth.otp_tokens t JOIN auth.users u ON u.email = t.email "
                               "WHERE u.id = %s AND t.used_at IS NOT NULL LIMIT 1", (user_id,)).fetchone() is not None
    return {"sso": sso, "emailed": emailed}


def app_metadata(user: dict, idents: list[dict], *, sso: list[str], emailed: bool) -> dict:
    """`provider` and `providers`, from how the user can actually sign in:

    * "email": a real password, or a confirmed email signed in with by an emailed link or code (a
      passwordless user with no other way in is one, as are those `emailed` says used one);
    * "phone": a user made by phone sign-in (a phone number, and the phone$ password marker);
    * "sso:<provider id>": each SAML identity provider (auth.saml_identities);
    * the social providers of the user's identities (auth.identities), in name order.

    `provider` is the one the user was made with, where the password marker or the oldest identity
    tells it (phone$, sso$, oauth$), else the first of `providers`."""
    from .oauth.flow import UNUSABLE_PASSWORD
    from .phone import NO_PASSWORD as PHONE_ONLY
    from .saml.routes import NO_PASSWORD as SSO_ONLY

    pw = user.get("encrypted_password") or ""
    real_password = pw.startswith("scrypt$")
    social = sorted({i["provider"] for i in idents})
    sso_ids = [f"sso:{x}" for x in dict.fromkeys(sso)]
    phone = bool(user.get("phone")) and pw == PHONE_ONLY
    email = real_password or (bool(user.get("email")) and user.get("email_confirmed_at") is not None
                              and pw not in (PHONE_ONLY, SSO_ONLY) and (emailed or not social))
    providers = (["email"] if email else []) + (["phone"] if phone else []) + sso_ids + social
    first = None
    if pw == PHONE_ONLY and phone:
        first = "phone"
    elif pw == SSO_ONLY and sso_ids:
        first = sso_ids[0]
    elif pw == UNUSABLE_PASSWORD and idents:
        first = idents[0]["provider"]  # identities_of: oldest first, the one the user was made with
    first = first or (providers[0] if providers else "email")
    return {"provider": first, "providers": providers or [first]}


@router.post("/auth/v1/logout", status_code=204)
def auth_logout(ref: str, request: Request, db: DB, apikey: Key = None, authorization: Auth = None):
    pdb = project_db(request, db, ref)
    who = _signed_in(pdb, apikey, authorization)
    # Every session of the user ends: refresh tokens are revoked, and access tokens issued before
    # now stop working (connect() checks signed_out_at).
    def go(conn):
        conn.execute("UPDATE auth.refresh_tokens SET revoked = true WHERE user_id = %s", (who.user_id,))
        conn.execute("UPDATE auth.users SET signed_out_at = now() WHERE id = %s", (who.user_id,))

    _run(pdb, _owner(pdb), go)
    return Response(status_code=204)


def _service(pdb, apikey, authorization) -> Caller:
    who = caller(pdb, apikey, authorization)
    if who.role != "service_role":
        raise errors.Forbidden("this needs the service_role key", next_step="Call it from your server, never a browser.")
    return who


@router.get("/auth/v1/admin/users")
def admin_users(ref: str, request: Request, db: DB, page: int = 1, per_page: int = 50, apikey: Key = None,
                authorization: Auth = None):
    pdb = project_db(request, db, ref)
    _service(pdb, apikey, authorization)
    per_page = max(1, min(per_page, 200))

    def go(conn):
        cur = conn.execute(f"SELECT {USER_COLS}, (SELECT count(*) FROM auth.mfa_factors f WHERE f.user_id = u.id "
                           "AND f.status = 'verified') AS verified_factors, "
                           "(SELECT coalesce(json_agg(json_build_object('provider', i.provider, 'email', i.email, "
                           "'last_sign_in_at', i.last_sign_in_at) ORDER BY i.created_at), '[]'::json) "
                           "FROM auth.identities i WHERE i.user_id = u.id) AS identities FROM auth.users u "
                           "ORDER BY created_at DESC LIMIT %s OFFSET %s", (per_page, (max(page, 1) - 1) * per_page))
        users = []
        for r in cur.fetchall():
            u = dict(zip([c.name for c in cur.description], r))
            users.append({**_user_view(u), "mfa_enabled": u["verified_factors"] > 0,
                          "factors": int(u["verified_factors"]), "identities": u["identities"] or []})
        total = conn.execute("SELECT count(*) FROM auth.users").fetchone()[0]
        return {"users": users, "total": total}

    return _run(pdb, _owner(pdb), go)


@router.post("/auth/v1/admin/users", status_code=201)
async def admin_create_user(ref: str, request: Request, db: DB, apikey: Key = None, authorization: Auth = None):
    pdb = project_db(request, db, ref)
    _service(pdb, apikey, authorization)
    body = await _body_json(request)
    email, password = _credentials(body)

    def go(conn):
        if _fetch_user(conn, "email = %s", email):
            raise errors.Conflict("a user with this email already exists")
        # A user an admin adds is confirmed, unless `email_confirm` is false.
        conn.execute("INSERT INTO auth.users (email, encrypted_password, raw_user_meta_data, email_confirmed_at) "
                     "VALUES (%s, %s, %s, CASE WHEN %s THEN now() END)",
                     (email, tokens.hash_password(password), json.dumps(body.get("user_metadata") or {}),
                      body.get("email_confirm") is not False))
        return _user_view(_fetch_user(conn, "email = %s", email))

    return await run_in_threadpool(_run, pdb, _owner(pdb), go)


@router.delete("/auth/v1/admin/users/{user_id}", status_code=204)
def admin_delete_user(ref: str, user_id: str, request: Request, db: DB, apikey: Key = None,
                      authorization: Auth = None):
    pdb = project_db(request, db, ref)
    _service(pdb, apikey, authorization)
    if not re.match(r"^[0-9a-f-]{36}$", user_id):
        raise errors.NotFound("user not found")
    n = _run(pdb, _owner(pdb), lambda conn: conn.execute("DELETE FROM auth.users WHERE id = %s", (user_id,)).rowcount)
    if not n:
        raise errors.NotFound("user not found")
    return Response(status_code=204)


# ---- Storage: /storage/v1 --------------------------------------------------------------------------------

BUCKET = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")


def _bucket_name(name: str) -> str:
    if not BUCKET.match(name or "") or name in ("list", "public"):
        raise errors.InvalidRequest("bucket names are 1-63 lowercase letters, digits, - and _")
    return name


def _object_name(path: str) -> str:
    if not path or len(path) > 1024 or path.startswith("/") or ".." in path.split("/") or "\x00" in path:
        raise errors.InvalidRequest("invalid object path")
    return path


def _blob(pdb: ProjectDB, bucket: str, name: str) -> Path:
    """Where an object's bytes live: always under the project's own directory (TM-DATAPLANE-5)."""
    f = pdb.files / _bucket_name(bucket) / hashlib.sha256(name.encode()).hexdigest()
    root = pdb.files.resolve()
    if not f.resolve().is_relative_to(root):
        raise errors.InvalidRequest("invalid object path")
    return f


# ---- the storage quota (TM-STORAGE-1) -----------------------------------------------------------------

def _usage_file(pdb: ProjectDB) -> Path:
    return pdb.files.parent.parent / "strata-usage" / f"{pdb.project.id}.json"


def _disk_bytes(root: Path) -> int:
    total = 0
    for f in (root.rglob("*") if root.exists() else ()):
        try:
            if f.is_file() and not f.is_symlink():
                total += f.stat().st_size
        except OSError:  # removed while counting
            pass
    return total


def _stored_bytes(pdb: ProjectDB) -> int:
    """The bytes this project has on the platform's disk. Call under _storage_lock."""
    f = _usage_file(pdb)
    try:
        d = json.loads(f.read_text())
        if time.time() - float(d["at"]) < STORAGE_RECOUNT_S and int(d["bytes"]) >= 0:
            return int(d["bytes"])
    except (OSError, ValueError, KeyError, TypeError):
        pass
    n = _disk_bytes(pdb.files)
    _set_stored_bytes(pdb, n, recounted=True)
    return n


def _set_stored_bytes(pdb: ProjectDB, n: int, recounted: bool = False) -> None:
    f = _usage_file(pdb)
    f.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    at = time.time()
    if not recounted:  # keep the time of the last count from the disk
        try:
            at = float(json.loads(f.read_text())["at"])
        except (OSError, ValueError, KeyError, TypeError):
            at = 0.0  # unknown: recounted next time
    tmp = f.with_name(f"{f.name}.{secrets.token_hex(4)}.part")
    tmp.write_text(json.dumps({"bytes": max(0, int(n)), "at": at}))
    tmp.replace(f)


def _storage_lock(conn, pdb: ProjectDB, who: "Caller") -> None:
    """One upload or deletion at a time per project, to commit (TM-DATAPLANE-3): as the owner, then
    back to the caller's role, whose policies decide what it may read, write and delete."""
    # nosemgrep: sqlalchemy-execute-raw-query, formatted-sql-query -- the project's owner role, a name the platform generated
    conn.execute(f'SET LOCAL ROLE "{pdb.owner}"')
    conn.execute("SELECT pg_advisory_xact_lock(hashtext('strata.storage.quota'))")
    # nosemgrep: sqlalchemy-execute-raw-query, formatted-sql-query -- db_role maps the caller's role onto one of the project's four platform-made role names
    conn.execute(f'SET LOCAL ROLE "{pdb.db_role(who.role)}"')


def _remove_blob(pdb: ProjectDB, f: Path) -> int:
    """Delete a stored file; the bytes it gave back. Call under _storage_lock."""
    try:
        size = f.stat().st_size
        f.unlink()
    except FileNotFoundError:
        return 0
    _set_stored_bytes(pdb, _stored_bytes(pdb) - size)
    return size


@router.get("/storage/v1/bucket")
def list_buckets(ref: str, request: Request, db: DB, apikey: Key = None, authorization: Auth = None):
    pdb = project_db(request, db, ref)
    who = caller(pdb, apikey, authorization)
    return _run(pdb, who, lambda conn: conn.execute(
        """SELECT coalesce(json_agg(json_build_object('id', b.id, 'name', b.id, 'public', b.public,
             'created_at', b.created_at, 'objects', (SELECT count(*) FROM storage.objects o WHERE o.bucket_id = b.id),
             'size', (SELECT coalesce(sum(size), 0) FROM storage.objects o WHERE o.bucket_id = b.id))
           ORDER BY b.id), '[]'::json) FROM storage.buckets b""").fetchone()[0])


@router.post("/storage/v1/bucket", status_code=201)
async def create_bucket(ref: str, request: Request, db: DB, apikey: Key = None, authorization: Auth = None):
    pdb = project_db(request, db, ref)
    who = caller(pdb, apikey, authorization)
    body = await _body_json(request)
    name = _bucket_name(str(body.get("name") or body.get("id") or "") if isinstance(body, dict) else "")
    _run(pdb, who, lambda conn: conn.execute("INSERT INTO storage.buckets (id, public) VALUES (%s, %s)",
                                             (name, bool(body.get("public")))))
    return {"name": name}


@router.delete("/storage/v1/bucket/{bucket}")
def delete_bucket(ref: str, bucket: str, request: Request, db: DB, apikey: Key = None, authorization: Auth = None):
    pdb = project_db(request, db, ref)
    who = caller(pdb, apikey, authorization)

    def go(conn):
        # Empty means no file at all, not none the caller's policies show it: deleting the bucket
        # would cascade to every file in it and leave their bytes on disk (TM-STORAGE-1). Checked
        # as the owner (row-level security doesn't hide rows from it), under the lock every upload
        # holds to commit, so no file arrives between the check and the delete. Then the delete
        # itself as the caller, under its policies.
        # nosemgrep: sqlalchemy-execute-raw-query, formatted-sql-query -- the project's owner role, a name the platform generated
        conn.execute(f'SET LOCAL ROLE "{pdb.owner}"')
        conn.execute("SELECT pg_advisory_xact_lock(hashtext('strata.storage.quota'))")
        if conn.execute("SELECT 1 FROM storage.objects WHERE bucket_id = %s LIMIT 1", (bucket,)).fetchone():
            raise errors.Conflict("the bucket isn't empty", next_step="Delete its files first.")
        # nosemgrep: sqlalchemy-execute-raw-query, formatted-sql-query -- db_role maps the caller's role onto one of the project's four platform-made role names
        conn.execute(f'SET LOCAL ROLE "{pdb.db_role(who.role)}"')
        if not conn.execute("DELETE FROM storage.buckets WHERE id = %s", (bucket,)).rowcount:
            raise errors.NotFound("bucket not found")

    _run(pdb, who, go)
    return {"message": "deleted"}


@router.post("/storage/v1/object/list/{bucket}")
async def list_objects(ref: str, bucket: str, request: Request, db: DB, apikey: Key = None,
                       authorization: Auth = None):
    pdb = project_db(request, db, ref)
    who = caller(pdb, apikey, authorization)
    body = await _body_json(request, default={})
    if not isinstance(body, dict):
        raise errors.InvalidRequest("send a JSON object", next_step='{"prefix": "folder"}')
    limit, offset = max(1, min(int(body.get("limit") or 100), 1000)), max(0, int(body.get("offset") or 0))
    if body.get("recursive") is True:
        # Strata's own extension, for its dashboard and terminal: every file whose full name starts
        # with the prefix (a plain string), named in full, no folder entries.
        start = str(body.get("prefix") or "")
        like = start.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        return _run(pdb, who, lambda conn: conn.execute(
            """SELECT coalesce(json_agg(j ORDER BY name), '[]'::json) FROM (
                 SELECT name, jsonb_build_object('id', id, 'name', name, 'size', size, 'content_type', content_type,
                   'created_at', created_at, 'updated_at', updated_at,
                   'metadata', jsonb_build_object('size', size, 'mimetype', content_type)) AS j
                 FROM storage.objects WHERE bucket_id = %s AND name LIKE %s ORDER BY name LIMIT %s OFFSET %s) x""",
            (bucket, like, limit, offset)).fetchone()[0])
    # The prefix is a folder, as in storage-api: names come back relative to it, and what is in
    # a subfolder is one entry for the folder (its id null).
    folder = str(body.get("prefix") or "").strip("/")
    folder = folder + "/" if folder else ""
    like = folder.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    return _run(pdb, who, lambda conn: conn.execute(
        """WITH o AS (SELECT *, substr(name, %s) AS rel FROM storage.objects WHERE bucket_id = %s AND name LIKE %s),
           e AS (SELECT DISTINCT split_part(rel, '/', 1) AS name, jsonb_build_object('id', NULL,
                   'name', split_part(rel, '/', 1), 'size', NULL, 'content_type', NULL, 'created_at', NULL,
                   'updated_at', NULL, 'metadata', NULL) AS j FROM o WHERE strpos(rel, '/') > 0
                 UNION ALL
                 SELECT rel, jsonb_build_object('id', id, 'name', rel, 'size', size, 'content_type', content_type,
                   'created_at', created_at, 'updated_at', updated_at,
                   'metadata', jsonb_build_object('size', size, 'mimetype', content_type)) FROM o
                 WHERE strpos(rel, '/') = 0)
           SELECT coalesce(json_agg(j ORDER BY name), '[]'::json)
           FROM (SELECT * FROM e ORDER BY name LIMIT %s OFFSET %s) x""",
        (len(folder) + 1, bucket, like, limit, offset)).fetchone()[0])


@router.get("/storage/v1/object/public/{bucket}/{path:path}")
def public_object(ref: str, bucket: str, path: str, request: Request, db: DB):
    """Files in a public bucket, without a key (links in a web page)."""
    obs.note(role="anon")
    bucket = _bucket_name(bucket)
    pdb = project_db(request, db, ref)

    def go(conn):
        if not conn.execute("SELECT public FROM storage.buckets WHERE id = %s", (bucket,)).fetchone() == (True,):
            raise errors.NotFound("object not found")
        return conn.execute("SELECT content_type FROM storage.objects WHERE bucket_id = %s AND name = %s",
                            (bucket, _object_name(path))).fetchone()

    row = _run(pdb, _owner(pdb), go)
    return _file(pdb, bucket, path, row)


def _file(pdb, bucket, path, row) -> Response:
    f = _blob(pdb, bucket, path)
    if row is None or not f.exists():
        raise errors.NotFound("object not found")
    return Response(f.read_bytes(), media_type=row[0] or "application/octet-stream",
                    headers={"X-Content-Type-Options": "nosniff",
                             "Content-Disposition": "inline" if (row[0] or "").startswith("image/") else "attachment",
                             "Content-Security-Policy": "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'"})


@router.get("/storage/v1/object/{bucket}/{path:path}")
def get_object(ref: str, bucket: str, path: str, request: Request, db: DB, apikey: Key = None,
               authorization: Auth = None):
    bucket = _bucket_name(bucket)
    pdb = project_db(request, db, ref)
    who = caller(pdb, apikey, authorization)
    row = _run(pdb, who, lambda conn: conn.execute(
        "SELECT content_type FROM storage.objects WHERE bucket_id = %s AND name = %s",
        (bucket, _object_name(path))).fetchone())
    return _file(pdb, bucket, path, row)


def _too_large() -> errors.PayloadTooLarge:
    return errors.PayloadTooLarge(f"files are limited to {MAX_OBJECT_BYTES // 1024 ** 2} MB")


async def _upload(request: Request) -> tuple[bytes, str]:
    """An upload's bytes and content type: the body as sent, or, from a browser (storage-js sends a
    Blob or File as multipart/form-data, with cacheControl and the file), the file part's.
    Parsed with the standard library's MIME parser: no multipart package is a dependency."""
    ctype = (request.headers.get("content-type") or "application/octet-stream")[:200]
    multipart = ctype.split(";")[0].strip().lower() == "multipart/form-data"
    data = await request.body()
    # The multipart envelope (boundaries, the other fields) is allowed a little room of its own.
    if len(data) > MAX_OBJECT_BYTES + (64 * 1024 if multipart else 0):
        raise _too_large()
    if multipart:
        import email.parser
        import email.policy

        from starlette.concurrency import run_in_threadpool

        # Off the event loop: a 50 MB form takes a second or two to parse.
        msg = await run_in_threadpool(email.parser.BytesParser(policy=email.policy.HTTP).parsebytes,
                                      b"Content-Type: " + ctype.encode("latin-1", "replace") + b"\r\n\r\n" + data)
        parts = list(msg.iter_parts()) if msg.is_multipart() else []
        part = next((p for p in parts if p.get_filename() is not None), None) or next(
            (p for p in parts if p.get_param("name", header="content-disposition") == ""), None)
        if part is None:
            raise errors.InvalidRequest("the form has no file in it",
                                        next_step="Send the file as a form field, or send its bytes as the body.")
        data = part.get_payload(decode=True) or b""
        ctype = (part.get_content_type() if part.get("content-type") else "application/octet-stream")[:200]
    if len(data) > MAX_OBJECT_BYTES:
        raise _too_large()
    return data, ctype


@router.post("/storage/v1/object/{bucket}/{path:path}")
@router.put("/storage/v1/object/{bucket}/{path:path}")
async def put_object(ref: str, bucket: str, path: str, request: Request, db: DB, apikey: Key = None,
                     authorization: Auth = None):
    bucket = _bucket_name(bucket)
    pdb = project_db(request, db, ref)
    who = caller(pdb, apikey, authorization)
    name = _object_name(path)
    data, ctype = await _upload(request)
    upsert = request.headers.get("x-upsert", "").lower() == "true" or request.method == "PUT"
    quota = STORAGE_QUOTA.get(pdb.plan, STORAGE_QUOTA["free"])

    def go(conn):
        # The quota counts every byte the platform stored for the project (TM-STORAGE-1: not
        # storage.objects, which the owner can rewrite), one upload at a time under the project's
        # storage lock, held to commit (TM-DATAPLANE-3). The file this upload replaces on disk, if
        # any, stops counting.
        _storage_lock(conn, pdb, who)
        f = _blob(pdb, bucket, name)
        try:
            replaced = f.stat().st_size
        except FileNotFoundError:
            replaced = 0
        used = _stored_bytes(pdb) - replaced
        if used + len(data) > quota:
            raise errors.QuotaExceeded(f"this project's storage is full ({quota // 1024 ** 3} GB on its plan)",
                                       next_step="Delete files, or upgrade the organization's plan.")
        conflict = (" ON CONFLICT (bucket_id, name) DO UPDATE SET size = EXCLUDED.size, "
                    "content_type = EXCLUDED.content_type, updated_at = now()") if upsert else ""
        # nosemgrep: sqlalchemy-execute-raw-query -- a constant statement (plus a constant ON CONFLICT clause); values bound
        conn.execute("INSERT INTO storage.objects (bucket_id, name, size, content_type) VALUES (%s, %s, %s, %s)"
                     + conflict, (bucket, name, len(data), ctype))
        # Bytes are written inside the transaction: if the write fails, the row isn't committed.
        # The count follows the disk either way (a row rolled back after the write leaves the file).
        f.parent.mkdir(parents=True, exist_ok=True)
        tmp = f.with_suffix(".part")
        _set_stored_bytes(pdb, used + replaced + len(data))  # until the file is in place: both count
        tmp.write_bytes(data)
        tmp.replace(f)
        _set_stored_bytes(pdb, used + len(data))

    _run(pdb, who, go)
    return {"Key": f"{bucket}/{name}", "size": len(data)}


@router.delete("/storage/v1/object/{bucket}/{path:path}")
def delete_object(ref: str, bucket: str, path: str, request: Request, db: DB, apikey: Key = None,
                  authorization: Auth = None):
    bucket = _bucket_name(bucket)
    pdb = project_db(request, db, ref)
    who = caller(pdb, apikey, authorization)
    name = _object_name(path)

    def go(conn):
        _storage_lock(conn, pdb, who)
        n = conn.execute("DELETE FROM storage.objects WHERE bucket_id = %s AND name = %s", (bucket, name)).rowcount
        f = _blob(pdb, bucket, name)
        # The service role may also remove a file whose row is gone (the owner deleted it in SQL):
        # otherwise its bytes would count against the quota for good (TM-STORAGE-1).
        if n or (who.role == "service_role" and f.exists()):
            _remove_blob(pdb, f)
            return True
        return False

    if not _run(pdb, who, go):
        raise errors.NotFound("object not found")
    return {"message": "deleted"}


@router.delete("/storage/v1/object/{bucket}")
async def delete_objects(ref: str, bucket: str, request: Request, db: DB, apikey: Key = None,
                         authorization: Auth = None):
    """storage-js's remove([...]): `{"prefixes": [names]}`, each deleted as by the route above (the
    caller's policies decide), in one transaction. The answer lists the objects deleted; a name
    that isn't there, or that the caller can't delete, is left out, as storage-api does."""
    bucket = _bucket_name(bucket)
    pdb = project_db(request, db, ref)
    who = caller(pdb, apikey, authorization)
    body = await _body_json(request)
    names = body.get("prefixes") if isinstance(body, dict) else None
    if not isinstance(names, list) or not names or not all(isinstance(n, str) for n in names):
        raise errors.InvalidRequest("send the names to delete", next_step='{"prefixes": ["folder/file.png"]}')
    if len(names) > 1000:
        raise errors.InvalidRequest("at most 1000 files at a time")
    names = list(dict.fromkeys(_object_name(n) for n in names))

    def go(conn):
        _storage_lock(conn, pdb, who)
        gone = conn.execute(
            """WITH d AS (DELETE FROM storage.objects WHERE bucket_id = %s AND name = ANY(%s)
                 RETURNING id, bucket_id, name, owner, size, content_type, created_at, updated_at)
               SELECT coalesce(json_agg(json_build_object('id', id, 'bucket_id', bucket_id, 'name', name, 'owner', owner,
                 'created_at', created_at, 'updated_at', updated_at,
                 'metadata', json_build_object('size', size, 'mimetype', content_type)) ORDER BY name), '[]'::json)
               FROM d""", (bucket, names)).fetchone()[0]
        for o in gone:
            _remove_blob(pdb, _blob(pdb, bucket, o["name"]))
        return gone

    return _run(pdb, who, go)


@router.api_route("/storage/v1/object/{bucket}", methods=["GET", "HEAD", "POST", "PUT"], include_in_schema=False)
def object_without_path(ref: str, bucket: str):
    """A file's routes without its path answer as they did before the bucket's DELETE existed (not 405)."""
    raise errors.NotFound("object not found", next_step="Add the file's path after the bucket's name.")


# ---- for the dashboard: /pg/v1 (service key) ------------------------------------------------------------

def _service_first(request: Request, db, ref: str, apikey, authorization) -> None:
    """The service_role key, checked before ?branch= is looked up or its compute woken: without it the
    answer is the same 401/403 whatever the branch's name, so branch names can't be listed by
    guessing, and no branch is resumed (and billed) for a caller without the key. The project's
    keys are checked as `caller` checks them, without reaching its database."""
    from types import SimpleNamespace

    from .inactivity import refuse_data_plane

    refuse_data_plane(db, ref)
    proj = live_project(db, ref)
    row, secret = project_secret(db, request.app.state.platform, proj, create=False)
    if row is None or not secret:  # no keys were ever issued: no key can be valid
        raise errors.Unauthorized("invalid API key", next_step="Use a current key from the project's API page.")
    _service(SimpleNamespace(secret=secret, project=proj, generation=row.generation,
                             platform=request.app.state.platform), apikey, authorization)


@router.get("/pg/v1/tables")
def pg_tables(ref: str, request: Request, db: DB, branch: str | None = None, apikey: Key = None,
              authorization: Auth = None):
    _service_first(request, db, ref, apikey, authorization)
    pdb = project_db(request, db, ref, branch)
    _service(pdb, apikey, authorization)
    return _run(pdb, _owner(pdb), lambda conn: {"tables": _tables(conn)})


@router.post("/pg/v1/query")
async def pg_query(ref: str, request: Request, db: DB, branch: str | None = None, apikey: Key = None,
                   authorization: Auth = None):
    """Run SQL as the project's owner (the SQL editor), on `main` or another branch (?branch=).
    Returns the last statement's rows."""
    _service_first(request, db, ref, apikey, authorization)
    pdb = project_db(request, db, ref, branch)
    _service(pdb, apikey, authorization)
    body = await _body_json(request)
    sql_ = body.get("query") if isinstance(body, dict) else None
    if not isinstance(sql_, str) or not sql_.strip() or len(sql_) > 100_000:
        raise errors.InvalidRequest("send {\"query\": \"...\"}")
    started = time.perf_counter()

    # Several statements: the last one's result is shown. Rows are streamed and bounded
    # (MAX_ROWS, MAX_RESULT_BYTES, MAX_CELL_BYTES), never buffered whole (TM-AI-1).
    try:
        out = _run(pdb, _owner(pdb), lambda conn: stream_result(conn, sql_, single=False, max_rows=MAX_ROWS))
    except errors.ControlPlaneError as exc:
        if exc.details.get("pg_code") != "25001":
            raise
        out = _run_outside_transaction(pdb, _owner(pdb), sql_, exc)
    out["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 1)
    return out


def _run_outside_transaction(pdb: ProjectDB, who: Caller, query: str, refused: errors.ControlPlaneError) -> dict:
    """The SQL editor's script when Postgres refused it in a transaction block (25001: VACUUM, CREATE
    or DROP INDEX CONCURRENTLY, REINDEX CONCURRENTLY...); the transaction it ran in was rolled back.
    A script that is that one statement runs again on its own, outside a transaction: on a new
    autocommit connection (closed after, never reused), as the same role with the same claims, under
    the same statement_timeout and wall-clock deadline, as one statement of the extended protocol, so
    nothing can follow it (TM-DATAPLANE-6). A script of several statements is refused with why."""
    import psycopg

    try:
        conn = psycopg.connect(pdb.dsn, autocommit=True, connect_timeout=10)
    except psycopg.OperationalError as exc:
        raise errors.Unavailable("the project's database can't be reached", retry_after=2) from exc
    try:
        # nosemgrep: sqlalchemy-execute-raw-query, formatted-sql-query -- STATEMENT_TIMEOUT is a module constant
        conn.execute(f"SET statement_timeout = '{STATEMENT_TIMEOUT}'")
        conn.execute("SELECT set_config('request.jwt.claims', %s, false)", (json.dumps(who.claims),))
        # nosemgrep: sqlalchemy-execute-raw-query, formatted-sql-query -- db_role maps the caller's role onto one of the project's four platform-made role names
        conn.execute(f'SET ROLE "{pdb.db_role(who.role)}"')
        with deadline(conn):
            return stream_result(conn, query, single=True, max_rows=MAX_ROWS)
    except psycopg.Error as exc:
        if getattr(getattr(exc, "diag", None), "sqlstate", None) == "42601" and "multiple commands" in str(exc):
            raise errors.InvalidRequest(
                f"{refused.message}: the SQL editor runs a script of several statements in one transaction",
                pg_code="25001", next_step="Run that statement on its own (only it in the editor): a single "
                                           "statement that can't run in a transaction runs outside one.") from None
        raise _pg_error(exc) from None
    finally:
        conn.close()


JS_SAFE_INT = 2 ** 53 - 1


def column_types(conn, cur) -> list[str | None]:
    """Each result column's Postgres type name (numeric, int8, text...), from the connection's type
    registry: no extra query. None for a type it doesn't know (an extension's, a user's enum)."""
    reg = conn.adapters.types
    return [getattr(reg.get(c.type_code), "name", None) for c in cur.description]


def _nonfinite(v: float) -> str:
    return "NaN" if v != v else ("Infinity" if v > 0 else "-Infinity")


def json_safe(v):
    """v with every NaN / Infinity float (at any depth) as the text "NaN", "Infinity" or "-Infinity":
    JSON has no such numbers, so a response holding one would fail to encode. Used on results as
    they're kept and as they're read back (rows saved before results were cleaned can hold one)."""
    if isinstance(v, float):
        return v if math.isfinite(v) else _nonfinite(v)
    if isinstance(v, list):
        return [json_safe(x) for x in v]
    if isinstance(v, tuple):
        return [json_safe(x) for x in v]
    if isinstance(v, dict):
        return {k: json_safe(x) for k, x in v.items()}
    return v


# Result columns loaded through another type's text loader: an interval as Postgres's own text
# ("1 mon", not timedelta's "30 days, 0:00:00", which loses months), an interval[] as a text[].
_LOAD_AS_TEXT = {1186: 25, 1187: 1009}
# json / jsonb: a document's numbers stay JSON numbers (only NaN / Infinity, which JSON lacks, change).
_JSON_OIDS = {114, 3802}


def _interval_text(v: timedelta) -> str:
    """A Python timedelta in Postgres's interval text form ("1 day 02:00:00", "-00:00:01")."""
    neg = "-" if v < timedelta(0) else ""
    a = abs(v)
    hh, rest = divmod(a.seconds, 3600)
    hms = f"{hh:02d}:{rest // 60:02d}:{rest % 60:02d}" + (f".{a.microseconds:06d}".rstrip("0") if a.microseconds else "")
    parts = [f"{neg}{a.days} day{'' if a.days == 1 else 's'}"] if a.days else []
    if a.seconds or a.microseconds or not a.days:
        parts.append(neg + hms)
    return " ".join(parts)


def _cell(v):
    """A value for a result grid (SQL editor, MCP execute_sql). numeric keeps its exact text
    ("806663.00", not 806663.0), and so does an integer a browser can't hold exactly (beyond
    2^53); NaN and +/-Infinity become the text "NaN", "Infinity", "-Infinity" (JSON has no such
    numbers); other numbers stay JSON numbers. An array's elements get the same treatment (a
    numeric[] keeps "1.10", a bytea[] holds \\x text); a json document inside one is only made
    JSON-safe. The REST API is unaffected: it answers what Postgres's json does, numbers as numbers,
    like PostgREST."""
    if isinstance(v, Decimal):
        return str(v)
    if isinstance(v, int) and not isinstance(v, bool) and abs(v) > JS_SAFE_INT:
        return str(v)
    if isinstance(v, float) and not math.isfinite(v):
        return _nonfinite(v)
    if isinstance(v, (list, tuple)):
        return [_cell(x) for x in v]
    if isinstance(v, dict):
        return json_safe(v)
    if isinstance(v, timedelta):
        return _interval_text(v)
    if v is None or isinstance(v, (bool, int, float, str)):
        return v
    if isinstance(v, (bytes, memoryview)):
        return "\\x" + bytes(v).hex()
    return str(v)


# ---- when a project is deleted --------------------------------------------------------------------------

def purge(db, platform, proj: Project) -> None:
    """Called as a project's deletion finishes: its API-key secret is retired and its stored files
    are removed. (Its database and roles go with the engine resources.) Idempotent."""
    import shutil

    from ..models import Secret

    row = db.get(StrataProjectKey, proj.id)
    if row is not None:
        sec = db.get(Secret, row.secret_ref.split("/")[-1].split("#")[0])
        if sec is not None and sec.deleted_at is None:
            sec.deleted_at = clock.now()
        db.delete(row)
    from .dashboards import purge as purge_dashboards

    purge_dashboards(db, proj)
    from .notebooks import purge as purge_notebooks

    purge_notebooks(db, proj)  # notebooks and their saved outputs
    from .assistant import purge_project as purge_assistant

    purge_assistant(db, proj.id)  # the assistant's conversations on the project

    from ..models import StrataAuthSettings

    st = db.get(StrataAuthSettings, proj.id)
    if st is not None:
        db.delete(st)  # the auth settings (confirmation emails, redirect allow-list)
    from .teradata import remove as remove_teradata

    remove_teradata(db, proj.id)  # an attached Teradata system's connection, and its password's secret
    from .teradata.cloud import remove as remove_teradata_cloud

    remove_teradata_cloud(db, proj.id)  # its Teradata cloud account, and its API token's secret
    from .teradata.emcp import remove as remove_teradata_emcp

    remove_teradata_emcp(db, proj.id)  # its Teradata Enterprise MCP server, and its token's secret
    from .github.sync import purge as purge_github

    purge_github(db, proj.id)  # its GitHub connection, pull requests, runs and deliveries
    from .vercel.sync import purge as purge_vercel

    purge_vercel(db, platform, proj)  # its Vercel links: their variables are removed by an operation
    from .aws.routes import remove as remove_aws
    from .terminal.routes import purge as purge_terminal

    remove_aws(db, proj.id)  # its AWS connection (a role ARN and ExternalId) and linked resources
    from .functions.service import remove as remove_functions

    remove_functions(db, proj.id)  # its functions' rows and environment secrets (Lambda keeps the functions)
    purge_terminal(db, proj.id)  # terminal scripts, variables and history
    from .oauth.config import purge as purge_providers

    purge_providers(db, proj.id)  # sign-in providers (and their secrets) and sign-ins in flight
    from .oauth_server.console import purge as purge_oauth_server

    purge_oauth_server(db, proj.id)  # OAuth apps, settings and signing keys (and their secrets)
    from .fivetran.core import purge as purge_fivetran
    from .pipelines.core import purge as purge_pipelines
    from .pipelines.endpoint import purge as purge_endpoint

    purge_pipelines(db, proj.id)  # pipelines and their runs (what they wrote stays in the customer's bucket)
    purge_endpoint(db, platform, proj.id)  # the Postgres endpoint's row (its logins go with the owner role)
    purge_fivetran(db, proj.id)  # the Fivetran account's row and secrets
    from .dbt.cloud import remove as remove_dbt_cloud
    from .dbt.jobs import purge as purge_dbt

    remove_dbt_cloud(db, proj.id)  # its dbt Cloud account (and the token's secret)
    purge_dbt(db, proj.id)  # its dbt set-up (and stored .zip), jobs and runs
    shutil.rmtree(Path(platform.settings.data_dir) / "strata" / proj.id, ignore_errors=True)
    (Path(platform.settings.data_dir) / "strata-usage" / f"{proj.id}.json").unlink(missing_ok=True)


def offboarded_leftovers(db, platform, limit: int | None = None) -> list[str]:
    """Projects of offboarded (deleted) organizations that still hold Strata data: offboarding
    before it called purge() left each project's stored files, API-key secret, connections and
    alert rules behind. Found set-wise (a few queries, however many projects), from rows purge()
    deletes outright, the project's directory, and live alert rules; so a purged project is never
    found again."""
    from ..models import (AlertRule, StrataAuthSettings, StrataAwsConnection, StrataDashboard, StrataNotebook,
                          StrataOauthServer, StrataTeradataConnection, Tenant)
    from ..states import TERMINAL

    gone = (select(Project.id).join(Tenant, Tenant.id == Project.tenant_id)
            .where(Tenant.state == TERMINAL, Project.deleted_at.is_not(None)))
    found: set[str] = set()
    for model in (StrataProjectKey, StrataAuthSettings, StrataDashboard, StrataNotebook, StrataTeradataConnection,
                  StrataAwsConnection, StrataOauthServer):
        found.update(db.scalars(select(model.project_id).where(model.project_id.in_(gone)).distinct()))
    found.update(db.scalars(select(AlertRule.project_id).where(AlertRule.project_id.in_(gone),
                                                               AlertRule.deleted_at.is_(None)).distinct()))
    root = Path(platform.settings.data_dir) / "strata"
    if root.is_dir():
        names = {p.name for p in root.iterdir() if p.is_dir()}
        if names:
            found.update(n for n in db.scalars(gone) if n in names)
    out = sorted(found)
    return out if limit is None else out[:limit]


def sweep_offboarded(platform, mine=None, limit: int = 200) -> dict:
    """One-time clean-up (the controller runs it until it finds nothing): purge() and the alert rules
    of every project an organization's offboarding left Strata data behind for. Each project in its
    own transaction; idempotent, so replicas racing on one project, or a pass cut short, are
    harmless. Returns (and logs) the counts."""
    import logging

    from ..notify import retire_project_rules

    log = logging.getLogger("control_plane.strata")
    with platform.sessions() as db:
        pids = offboarded_leftovers(db, platform)
        if mine is not None and pids:
            owner = dict(db.execute(select(Project.id, Project.tenant_id).where(Project.id.in_(pids))).all())
            ours: dict = {}
            for tid in set(owner.values()):
                ours[tid] = mine(db, tid)
            pids = [p for p in pids if ours.get(owner.get(p))]
        pids = pids[:limit]
    purged = failed = 0
    for pid in pids:
        try:
            with platform.sessions() as db:
                proj = db.get(Project, pid)
                if proj is None:
                    continue
                purge(db, platform, proj)
                retire_project_rules(db, proj.id)
                db.commit()
                purged += 1
        except Exception:  # noqa: BLE001 - one project never stops the rest; the next pass retries it
            failed += 1
            log.exception("purging offboarded project %s failed", pid)
    if pids:
        log.info("offboarded organizations' leftovers: %d project(s) found, %d purged, %d failed",
                 len(pids), purged, failed)
    return {"found": len(pids), "purged": purged, "failed": failed}


# ---- management: the project's API (control-plane token) ---------------------------------------------

def _url(request: Request, proj: Project) -> str:
    base = request.app.state.platform.settings.public_url or str(request.base_url).rstrip("/")
    return f"{base}/p/{proj.id}"


def require_production_scope(db, ctx, proj: Project, action: str) -> None:
    """Strata's keys, assistant and agents reach the project's `main` branch: its production
    environment's data. An identity bound to another environment (PRJ-06) is refused them, as
    it is that environment's endpoint credentials; one bound to production keeps them (TM-AI-2).
    authz's ENV_ACTIONS let such identities read and reveal within their own environment, which
    is right for /v1 resources but not for these project-wide entry points."""
    env_id = getattr(ctx, "environment_id", None)
    if not env_id:
        return
    from ..mainbranch import main_endpoint

    ep = main_endpoint(db, proj.id)
    if ep is not None and ep.environment_id == env_id:
        return
    from ..authz import deny

    deny(db, ctx, action, "environment-scope", proj.tenant_id, proj.id, None)
    raise errors.Forbidden(f"an identity bound to one environment cannot perform '{action}' on the project's "
                           "production data", scope=env_id, policy="environment-scope",
                           next_step="Use a project-level identity, or one bound to the production environment.")


@manage.get("/projects/{project_id}/api")
def project_api(project_id: str, request: Request, db: DB, ctx: CTX):
    """The project's API URL and keys. Revealing the keys is an audited editor action."""
    from ..api.projects import _project_for
    from ..authz import EDITOR, audit

    proj = _project_for(db, ctx, project_id, EDITOR, "credentials.reveal")
    require_production_scope(db, ctx, proj, "credentials.reveal")
    from ..authz import refuse_operator_secrets
    from ..keys import require_key

    refuse_operator_secrets(db, ctx, proj.tenant_id, "credentials.reveal")

    require_key(db, proj.tenant_id)
    row, secret = project_secret(db, request.app.state.platform, proj)
    audit(db, ctx, "credentials.reveal", tenant_id=proj.tenant_id, project_id=proj.id, result="ok", what="api-keys")
    db.commit()
    keys = api_keys(proj, secret, row.generation)
    return {"url": _url(request, proj), "anon_key": keys["anon"], "service_role_key": keys["service_role"],
            "generation": row.generation}


@manage.post("/projects/{project_id}/api:rotate")
def rotate_api_keys(project_id: str, request: Request, db: DB, ctx: CTX):
    """New keys; the old ones, and every signed-in user's access token, stop working at once."""
    from ..api.projects import _project_for
    from ..authz import EDITOR, audit
    from ..crypto import rotate_secret

    proj = _project_for(db, ctx, project_id, EDITOR, "resource.rotate_credentials")
    require_production_scope(db, ctx, proj, "resource.rotate_credentials")
    from ..authz import refuse_operator_secrets

    refuse_operator_secrets(db, ctx, proj.tenant_id, "resource.rotate_credentials")  # the reply carries the new keys
    row, _ = project_secret(db, request.app.state.platform, proj)
    from ..models import Secret

    sec = db.get(Secret, row.secret_ref.split("/")[-1].split("#")[0])
    value = secrets.token_urlsafe(48)
    from ..crypto import secret_ref

    sec = rotate_secret(db, request.app.state.platform.vault, sec, value)
    row.secret_ref, row.generation = secret_ref(sec), row.generation + 1
    audit(db, ctx, "resource.rotate_credentials", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
          what="api-keys")
    from .vercel.sync import keys_rotated

    keys_rotated(db, request.app.state.platform, proj)  # linked Vercel projects get the new keys
    db.commit()
    for k in [k for k in _cache(request) if k[0] == proj.id]:
        _cache(request).pop(k, None)
    keys = api_keys(proj, value, row.generation)
    return {"url": _url(request, proj), "anon_key": keys["anon"], "service_role_key": keys["service_role"],
            "generation": row.generation}


@manage.get("/projects/{project_id}/database")
def database_stats(project_id: str, request: Request, db: DB, ctx: CTX):
    """Each branch's database size and open connections now, for the Reports page and alerts.
    One catalog query on the engine; on a simulated engine, what the controller last observed."""
    from ..adapters.mercury import db_name
    from ..api.projects import _project_for
    from ..authz import VIEWER

    proj = _project_for(db, ctx, project_id, VIEWER, "metrics.read")
    in_scope = [Resource.project_id == proj.id, Resource.service == "mercury", Resource.deleted_at.is_(None)]
    if ctx.environment_id:  # TM-ACCESS-2: an identity bound to one environment sees only its branches
        in_scope.append(Resource.environment_id == ctx.environment_id)
    branches = list(db.scalars(select(Resource).where(*in_scope, Resource.kind == "branch")
                               .order_by(Resource.created_at)))
    live: dict = {}
    mercury = request.app.state.platform.registry.get("mercury")
    if getattr(mercury, "real", False) and branches:
        try:
            live = {r[0]: (int(r[1]), int(r[2])) for r in mercury.backend._run(
                "SELECT d.datname, pg_database_size(d.datname), (SELECT count(*) FROM pg_stat_activity a "
                "WHERE a.datname = d.datname) FROM pg_database d WHERE d.datname = ANY(%s)",
                ([db_name(b.id) for b in branches],), fetch=True)}
        except Exception:  # noqa: BLE001 - the engine names its hosts in errors; fall back to observed values
            import logging

            logging.getLogger("control_plane.strata").warning("database stats query failed", exc_info=True)
    eps = list(db.scalars(select(Resource).where(*in_scope, Resource.kind == "endpoint")))
    out = []
    for b in branches:
        size, conns = live.get(db_name(b.id), (None, None))
        if size is None:
            size = (b.observed or {}).get("size_bytes")
            conns = sum((e.observed or {}).get("connections") or 0 for e in eps if e.parent_id == b.id)
        out.append({"id": b.id, "name": b.name, "state": b.state, "size_bytes": size, "connections": conns})
    return {"branches": out, "at": clock.now().isoformat(), "live": bool(live)}
