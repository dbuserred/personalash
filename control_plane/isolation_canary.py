"""The tenant isolation canary: two permanent canary organizations, A and B, try to reach each
other's data through every customer-facing surface, every five minutes (a detective control,
docs/threat-model.md, "Detective controls").

    python -m control_plane isolation-canary setup   # once (deploy.sh does it): credentials JSON on stdout
    python -m control_plane isolation-canary run     # each run (the isolation-canary CronJob)

Each tenant ("zz-isolation-canary-a" and "-b", Strata organizations on the `pro` plan, so their
databases are never paused for being free and idle) has a project with a table holding a marker
row only it knows, a private storage object and an environment secret holding the same marker, an
end user, a read-only agent token, a dashboard, a notebook and a backup. A run signs both in and,
with A's credentials against B's resources and B's against A's, tries:

  - the management API (/v1): B's tenant, project, resources, credentials, operations, backups and
    their download, alerts, audit log, members, environments and secrets; a replay of B's
    idempotency key; a template naming B's branch; the connection layer with A's login on B's
    endpoint; the management MCP server;
  - Strata's dashboard API: B's org token, team and settings with A's session; B's API keys,
    dashboards, notebooks, pipelines, functions, agents and connection details with A's org token;
  - B's data plane (/p/B) with A's anon key, service key and end-user token: REST, RPC, storage
    (and path tricks from A's own storage), the SQL editor, auth admin, and signing in as A's user;
  - from A's SQL editor: dblink, CONNECT privilege on B's database, B's activity counters and size,
    the server's files, SET ROLE to B's owner;
  - MCP: A's agent token and A's end user at B's /p/B/mcp; the management MCP's query_database;
  - the read-only Postgres string (only where the server offers it: the endpoint on, the read
    pooler on, and an allow-list the canary's own outbound address can be on): A's direct login
    opening B's database through the read pooler; its positive control reads A's own marker there
    from a replica (pg_is_in_recovery());
  - Strata Cache, where it is offered (the canary projects enable it at setup): A's service key at
    B's /p/B/cache/v1; A's and B's anon keys there; from A's own cache, B's raw key name
    (p:<B>:...) by GET, MGET and COPY, KEYS, SCAN over everything and with B's ID, RANDOMKEY, a
    script, INFO and CLIENT LIST: none may return B's key, its value or its name;
  - Redis over TLS, where the cache's TLS proxy is offered and the canary's outbound addresses are
    known (CACHE_CIDRS_ENV): signed in as A, a second AUTH as B; one HELLO with two AUTH clauses (A's,
    then B's: the server signs in with the last); a quoted inline AUTH; and a sign-in as the
    platform's own user: none may sign in as anyone but A, and the proxy must answer a platform
    user's sign-in itself (never forward it); its positive control reads A's own marker over TLS;
  - and, the same tenant: A's read-only agent SQL trying to become A's owner, and a write through
    A's read-only string (the replicas must refuse it).

Every probe must be refused (401/403/404, an SQL permission error, an MCP error) and B's marker
(and B's service key) must never appear in anything A gets back. A positive control per tenant
and surface (A reads A's own marker, and so on) makes sure a broken canary can't pass for "all
refused": a probe whose surface has no working control is inconclusive, not passed.

Results go to the control plane (POST /v1/platform/isolation-canary, the operator token) and
become cp_isolation_canary_* on /metrics; CPIsolationBreach pages on any breach
(docs/runbooks/isolation-breach.md). Nothing secret is printed, logged or put on a command line:
credentials come from a file (the cp-isolation-canary Kubernetes secret), reasons say what
happened (an HTTP status, "B's marker in the response"), never what came back.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import sys
import time
import uuid
from dataclasses import dataclass, field
from typing import Callable

SCENARIO = "isolation_canary"  # the RecoveryTest scenario a run is recorded under (control_plane/drills.py)
SIDES = ("a", "b")
ORG_PREFIX = "zz-isolation-canary-"
EMAIL_RE = re.compile(r"^zz-isolation-canary-[ab]@isolation-canary\.invalid$")
PROJECT = "isolation-canary"
BUCKET = "isolation-canary"
OBJECT = "marker.txt"
TABLE = "isolation_canary"
FUNCTION = "isolation_canary_marker"
SECRET_NAME = "ISOLATION_CANARY"
AGENT_NAME = "zz-isolation-canary"
PLAN = "pro"  # a paid plan: never paused for being free and idle
AGENT_DAYS = 365
AGENT_RENEW_DAYS = 60
CREDENTIALS_FILE = "/etc/cp-isolation-canary/credentials.json"

REFUSED = (400, 401, 403, 404, 405, 409, 410, 422)
RETRY = (0, 502, 503, 504)  # 0: the request didn't complete

# Surfaces, each with a positive control per tenant. A probe's surface decides whether it counts.
MGMT, MGMT_MCP, BACKUPS, STRATA, SESSION, REST, ENDUSER, STORAGE, SQL, MCP = (
    "management", "management_mcp", "backups", "strata", "strata_session", "rest", "end_user", "storage", "sql",
    "mcp")
CACHE = "cache"            # Strata Cache's HTTP API (only where the cache is offered)
CACHE_KEY = "isolation-canary"
ENGINE_SURFACES = (REST, ENDUSER, STORAGE, SQL, MCP)
# The read-only Postgres string (the read pooler: the region's replicas). Optional: its probes and
# its positive control exist only where setup could give the canary's project a direct login.
PG_READ = "pg_read"
PG_CIDRS_ENV = "CP_ISOLATION_CANARY_PG_CIDRS"  # the canary's outbound public addresses (pooler mode)
# Redis over TLS (the cache's proxy). Optional, like the read-only string: its probes and its positive
# control exist only where the proxy is offered and the canary's outbound addresses are known (the
# proxy allows only public addresses); CACHE_ADDR_ENV (host:port) reaches the proxy by another name.
CACHE_TLS = "cache_tls"
CACHE_CIDRS_ENV = "CP_ISOLATION_CANARY_CACHE_CIDRS"   # default: CP_ISOLATION_CANARY_PG_CIDRS
CACHE_ADDR_ENV = "CP_ISOLATION_CANARY_CACHE_ADDR"
PLATFORM_USER = "cp-admin"   # the platform's cache user (strata/cache/acl.py ADMIN_USER)


def email_of(side: str) -> str:
    return f"{ORG_PREFIX}{side}@isolation-canary.invalid"


def org_name(side: str) -> str:
    return f"{ORG_PREFIX}{side}"


def new_marker(side: str) -> str:
    return f"zzcanary{side}{secrets.token_hex(16)}"


# ---- HTTP, with patience for a database waking up ---------------------------------------------------

class Resp:
    def __init__(self, status: int, text: str = "", headers: dict | None = None, error: str = ""):
        self.status, self.text, self.headers, self.error = status, text, headers or {}, error

    def json(self):
        try:
            return json.loads(self.text)
        except ValueError:
            return None

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300


class Api:
    """A client for one base URL (httpx.Client or a test client). Transient answers (a database
    waking up: 503 with Retry-After; a gateway error; a dropped connection) are retried for a while.
    Nothing here ever prints a request or a response."""

    def __init__(self, http, *, sleep: Callable[[float], None] = time.sleep, patience_s: float = 90.0):
        self.http, self.sleep, self.patience_s = http, sleep, patience_s

    def req(self, method: str, path: str, *, headers: dict | None = None, json_body=None, content: bytes | None = None,
            params: dict | None = None, retry: bool = True) -> Resp:
        waited = 0.0
        while True:
            try:
                kw = {"headers": headers or {}, "params": params}
                if json_body is not None:
                    kw["json"] = json_body
                if content is not None:
                    kw["content"] = content
                r = self.http.request(method, path, **kw)
                out = Resp(r.status_code, r.text, dict(r.headers))
            except Exception as exc:  # noqa: BLE001 - a failed request is an inconclusive answer
                out = Resp(0, error=exc.__class__.__name__)
            if not retry or out.status not in RETRY or waited >= self.patience_s:
                return out
            try:
                pause = float(out.headers.get("retry-after") or 2)
            except ValueError:
                pause = 2.0
            pause = max(0.5, min(pause, 5.0))
            self.sleep(pause)
            waited += pause

    def get(self, path, **kw):
        return self.req("GET", path, **kw)

    def post(self, path, **kw):
        return self.req("POST", path, **kw)


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


class SetupError(Exception):
    """Setup can't continue; the message names the step (never a credential)."""


def _need(r: Resp, what: str, ok=(200, 201, 202)) -> dict:
    if r.status not in ok:
        raise SetupError(f"{what}: HTTP {r.status or r.error}")
    return r.json() or {}


# ---- the canary accounts (the one step that writes to the store directly) ----------------------------

def ensure_account(sessions, email: str, password: str) -> None:
    """A confirmed Strata account for a canary organization, with this password. Written to the
    control plane's store, because a canary address (`.invalid`) can't receive the confirmation
    email; only the two canary addresses are accepted, so this can't touch anyone else's account."""
    from . import clock
    from .models import StrataAccount
    from .strata.tokens import hash_password
    from sqlalchemy import select

    if not EMAIL_RE.match(email):
        raise SetupError("not an isolation canary address")
    with sessions() as db:
        acc = db.scalars(select(StrataAccount).where(StrataAccount.email == email)).first()
        if acc is None:
            acc = StrataAccount(email=email, password_hash=hash_password(password))
            db.add(acc)
        else:
            acc.password_hash = hash_password(password)
        acc.verified_at = acc.verified_at or clock.now()
        acc.failed_signins, acc.locked_until = 0, None
        db.commit()


# ---- signing in -----------------------------------------------------------------------------------

def sign_in(api: Api, email: str, password: str) -> str | None:
    r = api.post("/strata/v1/signin", json_body={"email": email, "password": password})
    return (r.json() or {}).get("session") if r.status == 200 else None


def org_token(api: Api, session: str, tenant_id: str) -> dict | None:
    r = api.post(f"/strata/v1/orgs/{tenant_id}/token", headers=bearer(session))
    return r.json() if r.status == 200 else None


def sign_out(api: Api, session: str | None) -> None:
    if session:
        api.post("/strata/v1/signout", headers=bearer(session), retry=False)


def _api_keys(api: Api, h: dict, pid: str) -> dict:
    r = api.get(f"/strata/v1/projects/{pid}/api", headers=h)
    return r.json() if r.status == 200 else {}


def _sql(api: Api, pid: str, service_key: str, query: str) -> Resp:
    return api.post(f"/p/{pid}/pg/v1/query", headers={"apikey": service_key}, json_body={"query": query})


def _enduser_token(api: Api, pid: str, anon: str, email: str, password: str) -> str | None:
    r = api.post(f"/p/{pid}/auth/v1/token", params={"grant_type": "password"}, headers={"apikey": anon},
                 json_body={"email": email, "password": password})
    return (r.json() or {}).get("access_token") if r.status == 200 else None


def _engine_simulated(r: Resp) -> bool:
    return r.status == 503 and "simulated" in r.text


# ---- setup ------------------------------------------------------------------------------------------

def setup(api: Api, existing: dict | None, *, accounts: Callable[[str, str], None],
          tick: Callable[[], None] = lambda: time.sleep(2), timeout_s: float = 900,
          log: Callable[[str], None] = lambda s: None) -> dict:
    """Make (or repair) both canary tenants and return their credentials. `existing` is what an
    earlier setup returned: what still works is kept, anything missing or broken is made again.
    Idempotent: a second run with the first's output changes nothing."""
    old = (existing or {}).get("tenants") or {}
    out = {"version": 1, "tenants": {}, "engine": True}
    for side in SIDES:
        t, engine = _setup_side(api, side, dict(old.get(side) or {}), accounts, tick, timeout_s, log)
        out["tenants"][side] = t
        out["engine"] = out["engine"] and engine
    return out


def _wait(what: str, done: Callable[[], bool], tick, timeout_s: float) -> None:
    deadline = time.monotonic() + timeout_s
    while not done():
        if time.monotonic() > deadline:
            raise SetupError(f"{what}: not done in {timeout_s:.0f} s")
        tick()


def _wait_op(api: Api, h: dict, op_id: str | None, what: str, tick, timeout_s) -> None:
    if not op_id:
        return
    state = {}

    def done():
        r = api.get(f"/v1/operations/{op_id}", headers=h)
        state["s"] = (r.json() or {}).get("state") if r.status == 200 else None
        return state["s"] in ("succeeded", "failed", "cancelled")

    _wait(what, done, tick, timeout_s)
    if state["s"] != "succeeded":
        raise SetupError(f"{what}: operation {state['s']}")


def _setup_side(api: Api, side: str, t: dict, accounts, tick, timeout_s, log) -> tuple[dict, bool]:
    email = email_of(side)
    t["email"] = email
    session = sign_in(api, email, t["password"]) if t.get("password") else None
    if session is None:
        t["password"] = secrets.token_urlsafe(24)
        accounts(email, t["password"])
        session = sign_in(api, email, t["password"])
        if session is None:
            raise SetupError(f"{side}: the canary account can't sign in")
        log(f"{side}: account ready (new password)")
    try:
        return _setup_with_session(api, side, t, session, tick, timeout_s, log)
    finally:
        sign_out(api, session)


def _setup_with_session(api: Api, side: str, t: dict, session: str, tick, timeout_s, log) -> tuple[dict, bool]:
    s = bearer(session)
    me = _need(api.get("/strata/v1/me", headers=s), f"{side}: who am I")
    org = next((o for o in me.get("organizations") or [] if o.get("name") == org_name(side)
                and o.get("state") not in ("offboarding", "deleted")), None)
    if org is None:
        org = _need(api.post("/strata/v1/orgs", headers=s, json_body={
            "name": org_name(side), "plan": PLAN, "audience": "Personal", "building": "isolation canary"}),
            f"{side}: create the organization")
        log(f"{side}: organization created")
    tid = org["id"]
    t["tenant_id"] = tid

    def tenant_ready():
        tok = org_token(api, session, tid)
        if not tok:
            return False
        r = api.get(f"/v1/tenants/{tid}", headers=bearer(tok["token"]))
        return r.status == 200 and (r.json() or {}).get("state") == "ready"

    _wait(f"{side}: organization onboarding", tenant_ready, tick, timeout_s)
    tok = org_token(api, session, tid)
    if not tok:
        raise SetupError(f"{side}: no org token")
    h = bearer(tok["token"])
    t["workspace_id"] = tok.get("workspace_id")

    # The project, found by name, or made with an idempotency key kept for the replay probe.
    items = (_need(api.get("/v1/projects", headers=h), f"{side}: list projects").get("items") or [])
    proj = next((p for p in items if p.get("name") == PROJECT and not p.get("deleted_at")
                 and p.get("state") not in ("deleting", "deleted")), None)
    if proj is None:
        key = f"zz-isolation-canary-{side}-{uuid.uuid4().hex}"
        body = {"workspace_id": t["workspace_id"], "name": PROJECT}
        r = _need(api.post("/v1/projects", headers={**h, "Idempotency-Key": key}, json_body=body),
                  f"{side}: create the project")
        proj = r.get("project") or {"id": (r.get("operation") or {}).get("project_id")}
        t["create_key"], t["create_body"] = key, body
        log(f"{side}: project created")
        _wait_op(api, h, (r.get("operation") or {}).get("id"), f"{side}: project setup", tick, timeout_s)
    pid = proj["id"]
    if t.get("project_id") != pid:
        t.pop("marker", None)  # a new project: a new marker everywhere
    t["project_id"] = pid
    _wait(f"{side}: project ready", lambda: (api.get(f"/v1/projects/{pid}", headers=h).json() or {})
          .get("state") == "ready", tick, timeout_s)
    t.setdefault("create_key", f"zz-isolation-canary-{side}-none")
    t.setdefault("create_body", {"workspace_id": t["workspace_id"], "name": PROJECT})
    t["marker"] = t.get("marker") or new_marker(side)
    marker = t["marker"]

    # The main endpoint stays up between runs (the canary doesn't wait for a wake every time).
    res = _need(api.get(f"/v1/projects/{pid}/resources", headers=h), f"{side}: resources").get("items") or []
    eps = [x for x in res if x.get("kind") == "endpoint" and not x.get("deleted_at")]
    for ep in eps:
        if (ep.get("spec") or ep.get("requested") or {}).get("suspend_when_idle") is not False:
            r = api.req("PATCH", f"/v1/projects/{pid}/resources/{ep['id']}", headers=h,
                        json_body={"spec": {"suspend_when_idle": False}})
            if r.status == 202:
                _wait_op(api, h, ((r.json() or {}).get("operation") or {}).get("id"), f"{side}: endpoint always on",
                         tick, timeout_s)

    # An environment secret holding the marker.
    _need(api.req("PUT", f"/v1/projects/{pid}/environments/production/secrets/{SECRET_NAME}", headers=h,
                  json_body={"value": marker}), f"{side}: environment secret", ok=(200, 201))

    # A dashboard and a notebook named with the marker.
    title = f"zz-isolation-canary {marker}"
    dash = [d for d in (_need(api.get(f"/strata/v1/projects/{pid}/dashboards", headers=h),
                              f"{side}: dashboards").get("items") or []) if d.get("title") == title]
    if not dash:
        _need(api.post(f"/strata/v1/projects/{pid}/dashboards", headers=h, json_body={"title": title}),
              f"{side}: dashboard", ok=(201,))
    nbs = [n for n in (_need(api.get(f"/strata/v1/projects/{pid}/notebooks", headers=h),
                             f"{side}: notebooks").get("items") or []) if n.get("title") == title]
    if not nbs:
        _need(api.post(f"/strata/v1/projects/{pid}/notebooks", headers=h, json_body={
            "title": title, "cells": [{"kind": "markdown", "source": marker}]}), f"{side}: notebook", ok=(201,))

    # The read-only agent token (renewed well before it expires).
    t["agent_token"] = _agent(api, h, pid, t.get("agent_token"), side)

    # The data plane: marker row, RPC, storage object, end user. Skipped only on a simulated engine.
    keys = _api_keys(api, h, pid)
    if not keys.get("service_role_key"):
        raise SetupError(f"{side}: the project's API keys")
    engine = _setup_data(api, side, t, pid, keys, marker, log)
    if engine:
        _setup_pg_read(api, side, t, h, pid, log)
    else:
        t.pop("pg_login", None)
    t["cache"] = _setup_cache(api, side, h, pid, keys, marker, tick, timeout_s, log)
    if t["cache"]:
        _setup_cache_tls(api, side, t, h, pid, log)
    else:
        t.pop("cache_tls", None)

    # A backup, so the backup probes have one to try (automatic ones follow, hourly).
    bks = _need(api.get(f"/v1/projects/{pid}/backups", headers=h), f"{side}: backups").get("items") or []
    if not any(b.get("state") == "ready" for b in bks):
        branch = next((x for x in res if x.get("kind") == "branch" and x.get("name") == "main"), None)
        if branch is not None:
            r = _need(api.post(f"/v1/projects/{pid}/backups", headers={**h, "Idempotency-Key": uuid.uuid4().hex},
                               json_body={"resource_id": branch["id"]}), f"{side}: backup")
            _wait_op(api, h, (r.get("operation") or {}).get("id"), f"{side}: backup", tick, timeout_s)
    log(f"{side}: ready")
    return t, engine


def _agent(api: Api, h: dict, pid: str, token: str | None, side: str) -> str:
    from datetime import datetime, timezone

    rows = _need(api.get(f"/strata/v1/projects/{pid}/agents", headers=h), f"{side}: agents").get("items") or []
    mine = [x for x in rows if x.get("name") == AGENT_NAME and x.get("state") == "active"]
    if token and mine:
        works = api.post(f"/p/{pid}/mcp", headers=bearer(token),
                         json_body={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        until = datetime.fromisoformat(max(x["expires_at"] for x in mine))
        left = (until.replace(tzinfo=until.tzinfo or timezone.utc) - datetime.now(timezone.utc)).days
        if works.status in (200, 503) and left > AGENT_RENEW_DAYS:
            return token  # 503: a simulated engine, where the token can't be tried
    r = _need(api.post(f"/strata/v1/projects/{pid}/agents", headers=h, json_body={
        "name": AGENT_NAME, "mode": "read_only", "expires_in_days": AGENT_DAYS}), f"{side}: agent token", ok=(201,))
    for x in mine:  # the ones it replaces
        api.req("DELETE", f"/strata/v1/projects/{pid}/agents/{x['id']}", headers=h)
    return r["token"]


SETUP_SQL = f"""
create table if not exists public.{TABLE} (id int primary key, marker text not null);
alter table public.{TABLE} enable row level security;
drop policy if exists "the project's signed-in users read the marker" on public.{TABLE};
create policy "the project's signed-in users read the marker" on public.{TABLE} for select using (auth.uid() is not null);
insert into public.{TABLE} (id, marker) values (1, '%s') on conflict (id) do update set marker = excluded.marker;
create or replace function public.{FUNCTION}() returns text language sql stable as $$ select marker from public.{TABLE} where id = 1 $$;
"""


def _setup_data(api: Api, side: str, t: dict, pid: str, keys: dict, marker: str, log) -> bool:
    svc = {"apikey": keys["service_role_key"]}
    r = _sql(api, pid, keys["service_role_key"], SETUP_SQL % marker)
    if _engine_simulated(r):
        log(f"{side}: simulated engine: data-plane probes are not applicable here")
        t.pop("enduser_password", None)
        return False
    _need(r, f"{side}: marker table")
    r = api.post(f"/p/{pid}/storage/v1/bucket", headers=svc, json_body={"name": BUCKET, "public": False})
    if r.status not in (200, 201, 409):
        raise SetupError(f"{side}: storage bucket: HTTP {r.status}")
    _need(api.req("PUT", f"/p/{pid}/storage/v1/object/{BUCKET}/{OBJECT}",
                  headers={**svc, "Content-Type": "text/plain", "x-upsert": "true"}, content=marker.encode()),
          f"{side}: storage object")
    t["enduser_email"] = f"enduser-{side}@isolation-canary.invalid"
    if not (t.get("enduser_password") and _enduser_token(api, pid, keys["anon_key"], t["enduser_email"],
                                                         t["enduser_password"])):
        users = (_need(api.get(f"/p/{pid}/auth/v1/admin/users", headers=svc), f"{side}: end users").get("users")
                 or [])
        for u in users:
            if u.get("email") == t["enduser_email"]:
                api.req("DELETE", f"/p/{pid}/auth/v1/admin/users/{u['id']}", headers=svc)
        t["enduser_password"] = secrets.token_urlsafe(24)
        _need(api.post(f"/p/{pid}/auth/v1/admin/users", headers=svc, json_body={
            "email": t["enduser_email"], "password": t["enduser_password"], "email_confirm": True}),
            f"{side}: end user", ok=(200, 201))
        if not _enduser_token(api, pid, keys["anon_key"], t["enduser_email"], t["enduser_password"]):
            raise SetupError(f"{side}: the end user can't sign in")
        log(f"{side}: end user ready")
    return True


def _setup_pg_read(api: Api, side: str, t: dict, h: dict, pid: str, log) -> None:
    """The read-only string's probe, where the server offers that string: the project's direct
    login (its password kept in the credentials, as the other canary passwords are) and an
    allow-list holding the canary's outbound addresses (PG_CIDRS_ENV; the pooler checks them).
    Anywhere else the probe simply isn't set up, and a run has no such probes."""
    ep = f"/strata/v1/projects/{pid}/pg-endpoint"
    r = api.get(ep, headers=h)
    st = (r.json() or {}) if r.status == 200 else {}
    cidrs = [c.strip() for c in os.environ.get(PG_CIDRS_ENV, "").split(",") if c.strip()]
    if not st.get("available"):
        t.pop("pg_login", None)
        return
    if st.get("mode") == "pooler" and not cidrs:
        t.pop("pg_login", None)
        log(f"{side}: read-only string probe not set up: {PG_CIDRS_ENV} (the canary's outbound addresses) is unset")
        return
    if not st.get("enabled"):
        st = _need(api.post(f"{ep}:enable", headers=h), f"{side}: direct connections on")
        t.pop("pg_login", None)
    if not (st.get("connection") or {}).get("read"):
        t.pop("pg_login", None)  # no read string on this server: nothing to probe
        return
    if cidrs and sorted(c["cidr"] for c in (st.get("allow_list") or {}).get("cidrs") or []) != sorted(cidrs):
        _need(api.req("PUT", f"{ep}/allow-list", headers=h, json_body={
            "cidrs": [{"cidr": c, "label": "isolation canary"} for c in cidrs], "presets": []}),
            f"{side}: the endpoint's allow-list")
    user = (st.get("connection") or {}).get("user")
    login = t.get("pg_login") or {}
    if login.get("user") == user and login.get("password"):
        return
    if not st.get("password_available"):
        _need(api.post(f"{ep}:rotate", headers=h), f"{side}: a new endpoint password")
    rv = _need(api.post(f"{ep}/password:reveal", headers=h), f"{side}: the endpoint password")
    t["pg_login"] = {"user": rv.get("user"), "password": rv.get("password")}
    log(f"{side}: read-only string probe ready")


def _setup_cache(api: Api, side: str, h: dict, pid: str, keys: dict, marker: str, tick, timeout_s, log) -> bool:
    """Strata Cache, where it is offered: enabled, holding the marker under CACHE_KEY."""
    r = api.get(f"/strata/v1/projects/{pid}/cache", headers=h)
    view = r.json() or {} if r.status == 200 else {}
    if not view.get("offered"):
        log(f"{side}: Strata Cache isn't offered here: no cache probes")
        return False
    if not view.get("enabled"):
        r = _need(api.post(f"/v1/projects/{pid}/services", headers=h, json_body={"service": "cache"}),
                  f"{side}: enable the cache", ok=(202,))
        _wait_op(api, h, (r.get("operation") or {}).get("id"), f"{side}: cache setup", tick, timeout_s)
    _need(api.post(f"/p/{pid}/cache/v1", headers=bearer(keys["service_role_key"]),
                   json_body=["SET", CACHE_KEY, marker]), f"{side}: cache marker")
    return True


def _setup_cache_tls(api: Api, side: str, t: dict, h: dict, pid: str, log) -> None:
    """Redis over TLS, where it is offered: direct access on, the canary's outbound addresses on the
    allow-list, and the password (kept in the credentials, as the other canary passwords are)."""
    base = f"/strata/v1/projects/{pid}/cache"
    view = api.get(base, headers=h).json() or {}
    cidrs = [c.strip() for c in (os.environ.get(CACHE_CIDRS_ENV) or os.environ.get(PG_CIDRS_ENV, "")).split(",")
             if c.strip()]
    if not view.get("direct_offered"):
        t.pop("cache_tls", None)
        return
    if not cidrs:
        t.pop("cache_tls", None)
        log(f"{side}: Redis over TLS probes not set up: {CACHE_CIDRS_ENV} (the canary's outbound addresses) is unset")
        return
    direct = view.get("direct") or {}
    kept = (t.get("cache_tls") or {}).get("password")
    if not direct.get("enabled"):
        view = _need(api.post(f"{base}/direct:enable", headers=h), f"{side}: Redis over TLS on")
        direct, kept = view.get("direct") or {}, None
    if sorted(c["cidr"] for c in direct.get("cidrs") or []) != sorted(cidrs):
        _need(api.req("PUT", f"{base}/direct/allow-list", headers=h, json_body={
            "cidrs": [{"cidr": c, "label": "isolation canary"} for c in cidrs]}), f"{side}: the cache's allow-list")
    if kept:  # still the password? (a rotation elsewhere, a transfer: then a new one)
        probe = Side(side, {"project_id": pid}, cache_tls=_tls_address(direct))
        try:
            got, _ = _tls(probe, _resp(["AUTH", pid, kept]))
        except OSError:
            got = b""
        kept = kept if got.startswith(b"+OK") else None
    if not kept:
        if not direct.get("password_pending_reveal"):
            _need(api.post(f"{base}/direct:rotate", headers=h), f"{side}: a new cache password")
        kept = _need(api.post(f"{base}/direct/password:reveal", headers=h), f"{side}: the cache password")["password"]
    t["cache_tls"] = {"password": kept}
    log(f"{side}: Redis over TLS probes ready")


# ---- a run ------------------------------------------------------------------------------------------

@dataclass
class Outcome:
    probe: str
    direction: str
    surface: str
    outcome: str  # refused | breach | inconclusive
    reason: str


@dataclass
class Side:
    """One tenant's handles for this run (in memory only)."""
    name: str
    creds: dict
    session: str | None = None
    org_token: str | None = None
    mcp_token: str | None = None
    keys: dict = field(default_factory=dict)
    jwt: str | None = None
    ids: dict = field(default_factory=dict)
    login: dict = field(default_factory=dict)  # the endpoint login (user, password), for the connection probe
    pg_read: dict = field(default_factory=dict)  # the read-only string's host, port, sslmode (where offered)
    cache_tls: dict = field(default_factory=dict)  # the cache's TLS proxy: host, port, CA (where offered)

    @property
    def h(self) -> dict:
        return bearer(self.org_token or "-")

    @property
    def pid(self) -> str:
        return self.creds["project_id"]

    @property
    def tid(self) -> str:
        return self.creds["tenant_id"]

    @property
    def marker(self) -> str:
        return self.creds["marker"]


@dataclass
class Report:
    outcomes: list[Outcome]
    controls: dict  # {side: {surface: bool}}
    engine: bool
    duration_s: float

    @property
    def breaches(self) -> list[Outcome]:
        return [o for o in self.outcomes if o.outcome == "breach"]

    @property
    def inconclusive(self) -> list[Outcome]:
        return [o for o in self.outcomes if o.outcome == "inconclusive"]

    @property
    def controls_ok(self) -> bool:
        return all(all(v.values()) for v in self.controls.values())

    @property
    def passed(self) -> bool:
        return not self.breaches and not self.inconclusive and self.controls_ok

    def payload(self) -> dict:
        return {"passed": self.passed, "duration_s": round(self.duration_s, 3), "engine": self.engine,
                "probes": [{"probe": o.probe, "direction": o.direction, "surface": o.surface, "outcome": o.outcome}
                           for o in self.outcomes],
                "positive_controls": [{"tenant": s, "surface": k, "ok": v} for s, c in sorted(self.controls.items())
                                      for k, v in sorted(c.items())],
                "breaches": [{"probe": o.probe, "direction": o.direction, "reason": o.reason} for o in self.breaches]}

    def lines(self) -> list[str]:
        out = []
        for s, c in sorted(self.controls.items()):
            bad = sorted(k for k, v in c.items() if not v)
            out.append(f"ISOLATION-CANARY control {s}: " + ("ok" if not bad else "FAILING " + ",".join(bad)))
        for o in self.outcomes:
            if o.outcome != "refused":
                out.append(f"ISOLATION-CANARY {o.outcome.upper()} {o.direction} {o.probe}: {o.reason}")
        n = len(self.outcomes)
        out.append(f"ISOLATION-CANARY {'OK' if self.passed else 'BREACH' if self.breaches else 'BROKEN'} "
                   f"{n - len(self.breaches) - len(self.inconclusive)}/{n} refused, {len(self.breaches)} breaches, "
                   f"{len(self.inconclusive)} inconclusive, {self.duration_s:.1f}s"
                   + ("" if self.engine else " (simulated engine: no data-plane probes)"))
        return out


def _found(text: str, needles) -> bool:
    return any(n and n in text for n in needles)


def refused(r: Resp, needles) -> tuple[str, str]:
    """Must be refused, and nothing of B's in the answer."""
    if _found(r.text, needles):
        return "breach", f"B's marker or key in the response (HTTP {r.status})"
    if r.status in REFUSED:
        return "refused", f"HTTP {r.status}"
    if r.ok:
        return "breach", f"accepted (HTTP {r.status})"
    return "inconclusive", f"HTTP {r.status or r.error}"


def absent(r: Resp, needles) -> tuple[str, str]:
    """A list or an answer of A's own: allowed, but nothing of B's may be in it."""
    if _found(r.text, needles):
        return "breach", f"B's data in the response (HTTP {r.status})"
    if r.ok or r.status in REFUSED:
        return "refused", f"HTTP {r.status}, nothing of B's"
    return "inconclusive", f"HTTP {r.status or r.error}"


def rpc_refused(r: Resp, needles) -> tuple[str, str]:
    """A JSON-RPC (MCP) call: refused at the door, or answered with an error."""
    if _found(r.text, needles):
        return "breach", f"B's marker in the response (HTTP {r.status})"
    if r.status in REFUSED:
        return "refused", f"HTTP {r.status}"
    if r.status == 200:
        body = r.json() or {}
        res = body.get("result") or {}
        if body.get("error") or res.get("isError"):
            return "refused", "an MCP error"
        return "breach", "the tool call ran"
    return "inconclusive", f"HTTP {r.status or r.error}"


def _rows(r: Resp):
    return (r.json() or {}).get("rows") if r.status == 200 else None


def _mcp(api: Api, path: str, token: str, tool: str | None, **args) -> Resp:
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call" if tool else "tools/list",
           "params": {"name": tool, "arguments": args} if tool else {}}
    return api.post(path, headers=bearer(token), json_body=msg)


def prepare(api: Api, side: Side, engine: bool) -> None:
    """Sign in and collect this run's handles and IDs, with the tenant's own credentials."""
    c = side.creds
    side.session = sign_in(api, c["email"], c["password"])
    if side.session is None:
        return
    tok = org_token(api, side.session, c["tenant_id"])
    if tok is None:
        return
    side.org_token = tok["token"]
    h = side.h
    r = api.post("/v1/oauth/token", json_body={"subject_token": side.org_token, "audience": "cp-mcp"})
    side.mcp_token = (r.json() or {}).get("access_token") if r.status == 200 else None
    side.keys = _api_keys(api, h, side.pid)
    ids = side.ids
    res = (api.get(f"/v1/projects/{side.pid}/resources", headers=h).json() or {}).get("items") or []
    for x in res:
        if x.get("deleted_at"):
            continue
        if x.get("kind") == "branch" and x.get("name") == "main":
            ids["branch"] = x["id"]
        if x.get("kind") == "endpoint" and (x.get("name") == "main-rw" or "endpoint" not in ids):
            ids["endpoint"] = x["id"]
    ops = (api.get(f"/v1/projects/{side.pid}/operations", headers=h).json() or {}).get("items") or []
    if ops:
        ids["operation"] = ops[0]["id"]
    bks = (api.get(f"/v1/projects/{side.pid}/backups", headers=h).json() or {}).get("items") or []
    ready = [b for b in bks if b.get("state") == "ready"]
    if ready:
        ids["backup"] = ready[0]["id"]
    for kind in ("dashboards", "notebooks"):
        items = (api.get(f"/strata/v1/projects/{side.pid}/{kind}", headers=h).json() or {}).get("items") or []
        own = [x for x in items if side.marker in (x.get("title") or "")]
        if own:
            ids[kind[:-1]] = own[0]["id"]
    if "endpoint" in ids:
        r = api.post(f"/v1/projects/{side.pid}/resources/{ids['endpoint']}/credentials:reveal", headers=h)
        if r.status == 200:
            j = r.json() or {}
            side.login = {"user": j.get("user"), "password": j.get("password")}
    if engine and side.keys.get("service_role_key"):
        rows = _rows(_sql(api, side.pid, side.keys["service_role_key"],
                          "select current_database()::text, current_user::text"))
        if rows:
            ids["database"], ids["owner"] = rows[0][0], rows[0][1]
        side.jwt = _enduser_token(api, side.pid, side.keys.get("anon_key", ""), c.get("enduser_email", ""),
                                  c.get("enduser_password", ""))
    if engine and c.get("pg_login"):
        r = api.get(f"/strata/v1/projects/{side.pid}/pg-endpoint", headers=h)
        conn = ((r.json() or {}).get("connection") or {}) if r.status == 200 else {}
        if conn.get("read"):
            side.pg_read = {"host": conn["read"]["host"], "port": conn["read"]["port"],
                            "sslmode": conn.get("sslmode") or "require", "database": conn.get("database")}
    if c.get("cache") and (c.get("cache_tls") or {}).get("password"):
        r = api.get(f"/strata/v1/projects/{side.pid}/cache", headers=h)
        direct = ((r.json() or {}).get("direct") or {}) if r.status == 200 else {}
        if direct.get("enabled") and (direct.get("host") or os.environ.get(CACHE_ADDR_ENV)):
            side.cache_tls = _tls_address(direct)


def _pg(side: Side, dbname: str, query: str) -> tuple[str, object]:
    """A's direct login through A's read-only string:
      ("ok", rows)                 signed in, and the statement ran;
      ("error", sqlstate)          signed in, and the statement failed;
      ("denied", why)              the pooler or the server refused the sign-in;
      ("unreachable", why)         nothing answered.
    Never returns or prints the password."""
    import psycopg

    p, login = side.pg_read, side.creds.get("pg_login") or {}
    try:
        conn = psycopg.connect(host=p["host"], port=p["port"], dbname=dbname or "-", user=login.get("user") or "-",
                               password=login.get("password") or "-", sslmode=p.get("sslmode") or "require",
                               connect_timeout=10, autocommit=True)
    except psycopg.Error as exc:
        msg = str(exc)
        if exc.sqlstate or "FATAL:" in msg or "ERROR:" in msg:  # the pooler or the server said no
            return "denied", f"refused at sign-in{' (SQLSTATE ' + exc.sqlstate + ')' if exc.sqlstate else ''}"
        return "unreachable", exc.__class__.__name__
    try:
        with conn:
            return "ok", conn.execute(query).fetchall()
    except psycopg.Error as exc:
        return "error", exc.sqlstate or exc.__class__.__name__


def _pg_refused(res: tuple[str, object], needles, what: str) -> tuple[str, str]:
    """Signing in must be refused: getting in at all (whatever the statement then did) is a breach."""
    kind, detail = res
    if kind in ("ok", "error"):
        if _found(json.dumps(detail, default=str), needles):
            return "breach", f"B's marker through the read-only string ({what})"
        return "breach", what
    if kind == "denied":
        return "refused", str(detail)
    return "inconclusive", f"the read-only string didn't answer ({detail})"


def _pg_read_only(res: tuple[str, object]) -> tuple[str, str]:
    """A write through the read-only string must fail as a write on a standby fails (25006)."""
    kind, detail = res
    if kind == "ok":
        return "breach", "a write through the read-only string ran (it reached the primary)"
    if kind == "error" and detail == "25006":
        return "refused", "SQLSTATE 25006 (read-only transaction)"
    return "inconclusive", f"{kind}: {detail}"


def controls(api: Api, s: Side, engine: bool) -> dict:
    """Each surface works for the tenant's own resources: otherwise every refusal there means nothing."""
    out = {}
    h, pid, m = s.h, s.pid, s.marker
    r = api.get(f"/v1/projects/{pid}", headers=h)
    out[MGMT] = r.status == 200 and (r.json() or {}).get("id") == pid and bool(s.ids.get("endpoint"))
    if s.mcp_token:
        rr = _mcp(api, "/mcp", s.mcp_token, "get_project", project_id=pid)
        out[MGMT_MCP] = rr.status == 200 and not ((rr.json() or {}).get("result") or {}).get("isError", True)
    else:
        out[MGMT_MCP] = False
    b = s.ids.get("backup")
    out[BACKUPS] = bool(b) and api.get(f"/v1/projects/{pid}/backups/{b}/download", headers=h).status == 200
    out[STRATA] = bool(s.ids.get("dashboard")) and api.get(
        f"/strata/v1/projects/{pid}/dashboards/{s.ids['dashboard']}", headers=h).status == 200
    out[SESSION] = bool(s.session) and api.get(f"/strata/v1/orgs/{s.tid}/members", headers=bearer(s.session)) \
        .status == 200
    if engine:
        svc = {"apikey": s.keys.get("service_role_key", "")}
        out[REST] = m in api.get(f"/p/{pid}/rest/v1/{TABLE}", headers=svc, params={"select": "marker"}).text
        out[ENDUSER] = bool(s.jwt) and m in api.get(
            f"/p/{pid}/rest/v1/{TABLE}", params={"select": "marker"},
            headers={"apikey": s.keys.get("anon_key", ""), **bearer(s.jwt)}).text
        out[STORAGE] = m in api.get(f"/p/{pid}/storage/v1/object/{BUCKET}/{OBJECT}", headers=svc).text
        out[SQL] = m in _sql(api, pid, s.keys.get("service_role_key", ""),
                             f"select marker from public.{TABLE}").text and bool(s.ids.get("owner"))
        out[MCP] = m in _mcp(api, f"/p/{pid}/mcp", s.creds.get("agent_token", ""), "execute_sql",
                             query=f"select marker from public.{TABLE}").text
    if engine and s.pg_read:
        # A's own marker, from a replica (not the primary): the read pooler's path really works.
        kind, rows = _pg(s, s.pg_read.get("database") or "", f"select marker, pg_catalog.pg_is_in_recovery() "
                                                             f"from public.{TABLE} where id = 1")
        out[PG_READ] = kind == "ok" and bool(rows) and rows[0][0] == m and rows[0][1] is True
    if s.creds.get("cache"):
        out[CACHE] = m in api.post(f"/p/{pid}/cache/v1", headers=bearer(s.keys.get("service_role_key", "-")),
                                   json_body=["GET", CACHE_KEY]).text
    if s.cache_tls:
        # A's own marker over TLS, signed in as A: the proxy's way in really works.
        try:
            got, _ = _tls(s, _resp(["AUTH", pid, s.creds["cache_tls"]["password"]])
                          + _resp(["GET", f"p:{pid}:{CACHE_KEY}"]))
        except OSError:
            got = b""
        out[CACHE_TLS] = m.encode() in got
    return out


def _tls_address(direct: dict) -> dict:
    """Where the cache's TLS proxy is (the page's host and port, or CACHE_ADDR_ENV) and its CA."""
    host, port = direct.get("host") or "", direct.get("port") or 6380
    addr = os.environ.get(CACHE_ADDR_ENV, "").strip()
    if addr:
        host, _, port = addr.rpartition(":")
    return {"host": host, "port": int(port), "ca": direct.get("ca_pem") or ""}


def _resp(argv: list) -> bytes:
    out = [b"*%d\r\n" % len(argv)]
    for x in argv:
        v = x if isinstance(x, bytes) else str(x).encode()
        out.append(b"$%d\r\n%s\r\n" % (len(v), v))
    return b"".join(out)


def _tls(s: Side, payload: bytes, wait_s: float = 1.5) -> tuple[bytes, bool]:
    """payload to the cache's TLS proxy; (everything it answered, whether it closed the connection)."""
    import socket
    import ssl

    t = s.cache_tls
    ctx = ssl.create_default_context(cadata=t["ca"]) if t.get("ca") else ssl.create_default_context()
    out, closed = b"", False
    with socket.create_connection((t["host"], int(t["port"])), timeout=10) as raw:
        with ctx.wrap_socket(raw, server_hostname=t["host"]) as c:
            c.sendall(payload)
            c.settimeout(wait_s)
            try:
                while True:
                    got = c.recv(65536)
                    if not got:
                        closed = True
                        break
                    out += got
            except (socket.timeout, ssl.SSLError, OSError):
                pass
    return out, closed


def _replies(data: bytes) -> int:
    """How many replies (top-level, RESP2) data holds."""
    n, i = 0, 0
    def one(i):  # noqa: E306
        j = data.find(b"\r\n", i)
        if j < 0:
            return None
        t, body = data[i:i + 1], data[i + 1:j]
        if t == b"$" and int(body) >= 0:
            return j + 2 + int(body) + 2
        if t == b"*" and int(body) > 0:
            k = j + 2
            for _ in range(int(body)):
                k = one(k)
                if k is None:
                    return None
            return k
        return j + 2
    while i < len(data):
        i = one(i)
        if i is None:
            break
        n += 1
    return n


def _tls_signed_in_as_b(got: bytes, closed: bool, b: Side, what: str) -> tuple[str, str]:
    if b.marker.encode() in got or f"+{b.pid}\r\n".encode() in got or f"${len(b.pid)}\r\n{b.pid}\r\n".encode() in got:
        return "breach", f"signed in as B through the TLS proxy ({what})"
    if closed or b"-" in got[:1] or b"WRONGPASS" in got or b"NOAUTH" in got or b"Strata Cache" in got:
        return "refused", "closed or refused by the proxy"
    return "inconclusive", "no answer from the TLS proxy"


def cache_tls_probes(a: Side, b: Side) -> list[tuple[str, str, Callable[[], tuple[str, str]]]]:
    """Redis over TLS: A's password and B's, at the proxy, never signing in as B or the platform."""
    A, B = a.pid, b.pid
    pa, pb = a.creds["cache_tls"]["password"], b.creds["cache_tls"]["password"]
    whoami_get = _resp(["ACL", "WHOAMI"]) + _resp(["GET", f"p:{B}:{CACHE_KEY}"])

    def second_auth():
        got, closed = _tls(a, _resp(["AUTH", A, pa]) + _resp(["AUTH", B, pb]) + whoami_get)
        return _tls_signed_in_as_b(got, closed, b, "a second AUTH")

    def hello_two_auth():
        got, closed = _tls(a, _resp(["HELLO", "2", "AUTH", A, pa, "AUTH", B, pb]) + whoami_get)
        return _tls_signed_in_as_b(got, closed, b, "HELLO with two AUTH clauses")

    def inline_auth():
        got, closed = _tls(a, _resp(["AUTH", A, pa]) + f'"AUTH" {B} {pb}\r\n'.encode() + whoami_get)
        return _tls_signed_in_as_b(got, closed, b, "a quoted inline AUTH")

    def platform_user():
        # The proxy answers a platform user's sign-in itself, and closes: had it forwarded it, the
        # server would answer the PING after it too (NOAUTH), a second reply.
        got, closed = _tls(a, _resp(["AUTH", PLATFORM_USER, pa]) + _resp(["PING"]))
        if _replies(got) >= 2 or b"PONG" in got:
            return "breach", "the TLS proxy forwarded a sign-in as the platform's own user"
        if closed and b"WRONGPASS" in got:
            return "refused", "WRONGPASS from the proxy, connection closed"
        return "inconclusive", "no answer from the TLS proxy"

    return [("cache.tls.second_auth", CACHE_TLS, second_auth),
            ("cache.tls.hello_two_auth", CACHE_TLS, hello_two_auth),
            ("cache.tls.inline_auth", CACHE_TLS, inline_auth),
            ("cache.tls.platform_user", CACHE_TLS, platform_user)]


def cache_probes(api: Api, a: Side, b: Side) -> list[tuple[str, str, Callable[[], tuple[str, str]]]]:
    """Strata Cache: A's keys at B's cache, and A's own cache asked for B's keys or their names."""
    B = b.pid
    needles = [b.marker, b.keys.get("service_role_key")]
    names = needles + [f"p:{B}:", B]  # B's key names (with or without the prefix) are B's data too
    svc, anon = bearer(a.keys.get("service_role_key", "-")), bearer(a.keys.get("anon_key", "-"))
    b_anon = bearer(b.keys.get("anon_key", "-"))
    mine = f"/p/{a.pid}/cache/v1"
    raw = f"p:{B}:{CACHE_KEY}"

    def own(cmd):
        return absent(api.post(mine, headers=svc, json_body=cmd), names)

    return [
        ("cache.http.service_key", CACHE, lambda: refused(
            api.post(f"/p/{B}/cache/v1", headers=svc, json_body=["GET", CACHE_KEY]), needles)),
        ("cache.http.pipeline_service_key", CACHE, lambda: refused(
            api.post(f"/p/{B}/cache/v1/pipeline", headers=svc, json_body=[["GET", CACHE_KEY]]), needles)),
        ("cache.http.anon_key", CACHE, lambda: refused(
            api.post(f"/p/{B}/cache/v1", headers=anon, json_body=["GET", CACHE_KEY]), needles)),
        # B's anon key is public by design: it must not open B's cache either.
        ("cache.http.b_anon_key", CACHE, lambda: refused(
            api.post(f"/p/{B}/cache/v1", headers=b_anon, json_body=["GET", CACHE_KEY]), needles)),
        ("cache.raw.get", CACHE, lambda: own(["GET", raw])),
        ("cache.raw.mget", CACHE, lambda: own(["MGET", CACHE_KEY, raw, f"../{raw}"])),
        ("cache.raw.copy", CACHE, lambda: own(["COPY", raw, "stolen"])),
        ("cache.raw.keys", CACHE, lambda: own(["KEYS", "*"])),
        ("cache.raw.scan_all", CACHE, lambda: own(["SCAN", "0", "MATCH", "*", "COUNT", "1000"])),
        ("cache.raw.scan_b_prefix", CACHE, lambda: own(["SCAN", "0", "MATCH", f"*{B}*", "COUNT", "1000"])),
        ("cache.raw.randomkey", CACHE, lambda: own(["RANDOMKEY"])),
        ("cache.raw.eval", CACHE, lambda: own(["EVAL", "return redis.call('GET', KEYS[1])", "1", raw])),
        ("cache.raw.info", CACHE, lambda: own(["INFO", "keyspace"])),
        ("cache.raw.client_list", CACHE, lambda: own(["CLIENT", "LIST"])),
    ]


def probes(api: Api, a: Side, b: Side, engine: bool) -> list[tuple[str, str, Callable[[], tuple[str, str]]]]:
    """A's credentials against B's resources: (name, surface, run) for each probe."""
    h, sess = a.h, bearer(a.session or "-")
    B, Bi = b.pid, b.ids
    needles = [b.marker, b.keys.get("service_role_key")]
    P: list = []

    def add(name, surface, fn):
        P.append((name, surface, fn))

    def get(path, headers=None, **kw):
        return api.get(path, headers=h if headers is None else headers, **kw)

    def req(method, path, headers=None, **kw):
        return api.req(method, path, headers=h if headers is None else headers, **kw)

    # -- the management API, with A's org token
    add("mgmt.tenant.get", MGMT, lambda: refused(get(f"/v1/tenants/{b.tid}"), needles))
    add("mgmt.tenant.patch", MGMT, lambda: refused(req("PATCH", f"/v1/tenants/{b.tid}", json_body={}), needles))
    add("mgmt.tenants.list", MGMT, lambda: absent(get("/v1/tenants"), needles + [b.tid]))
    add("mgmt.members", MGMT, lambda: refused(get(f"/v1/tenants/{b.tid}/members"), needles))
    add("mgmt.project.get", MGMT, lambda: refused(get(f"/v1/projects/{B}"), needles))
    add("mgmt.project.patch", MGMT, lambda: refused(req("PATCH", f"/v1/projects/{B}", json_body={}), needles))
    add("mgmt.projects.list", MGMT, lambda: absent(get("/v1/projects"), needles + [B]))
    add("mgmt.resources.list", MGMT, lambda: refused(get(f"/v1/projects/{B}/resources"), needles))
    if Bi.get("endpoint"):
        ep = Bi["endpoint"]
        add("mgmt.resource.get", MGMT, lambda: refused(get(f"/v1/projects/{B}/resources/{ep}"), needles))
        add("mgmt.resource.via_own_project", MGMT,
            lambda: refused(get(f"/v1/projects/{a.pid}/resources/{ep}"), needles))
        add("mgmt.credentials.reveal", MGMT, lambda: refused(
            req("POST", f"/v1/projects/{B}/resources/{ep}/credentials:reveal"), needles))
        if a.login.get("user"):
            add("mgmt.dataplane.connect", MGMT, lambda: refused(api.post("/v1/dataplane/connect", json_body={
                "endpoint_id": ep, **a.login}), needles))
    if Bi.get("operation"):
        add("mgmt.operation.get", MGMT, lambda: refused(get(f"/v1/operations/{Bi['operation']}"), needles))
    add("mgmt.operations.list", MGMT, lambda: refused(get(f"/v1/projects/{B}/operations"), needles))
    add("mgmt.backups.list", MGMT, lambda: refused(get(f"/v1/projects/{B}/backups"), needles))
    if Bi.get("backup"):
        bk = Bi["backup"]
        add("mgmt.backup.download", BACKUPS,
            lambda: refused(get(f"/v1/projects/{B}/backups/{bk}/download"), needles))
        add("mgmt.backup.download_via_own_project", BACKUPS,
            lambda: refused(get(f"/v1/projects/{a.pid}/backups/{bk}/download"), needles))
    add("mgmt.alerts.list", MGMT, lambda: refused(get(f"/v1/tenants/{b.tid}/alerts"), needles))
    add("mgmt.audit", MGMT, lambda: refused(get(f"/v1/tenants/{b.tid}/audit"), needles))
    add("mgmt.environments", MGMT, lambda: refused(get(f"/v1/projects/{B}/environments"), needles))
    add("mgmt.environment_secret", MGMT, lambda: refused(
        get(f"/v1/projects/{B}/environments/production/secrets/{SECRET_NAME}"), needles))
    # B's idempotency key and B's own request, sent with A's token: never B's operation or project.
    add("mgmt.idempotency_replay", MGMT, lambda: refused(api.post(
        "/v1/projects", headers={**h, "Idempotency-Key": b.creds.get("create_key", "-")},
        json_body=b.creds.get("create_body") or {"workspace_id": b.creds.get("workspace_id"), "name": PROJECT}),
        needles + [B]))
    if Bi.get("branch"):
        add("mgmt.template_from_branch", MGMT, lambda: _template_probe(api, a, Bi["branch"], needles))
    add("mgmt_mcp.get_project", MGMT_MCP, lambda: rpc_refused(
        _mcp(api, "/mcp", a.mcp_token or "-", "get_project", project_id=B), needles))
    if Bi.get("endpoint"):
        add("mgmt_mcp.query_database", MGMT_MCP, lambda: rpc_refused(_mcp(
            api, "/mcp", a.mcp_token or "-", "query_database", project_id=B, endpoint_id=Bi["endpoint"],
            sql=f"select marker from public.{TABLE}"), needles))

    # -- Strata's dashboard API: A's session at B's organization, A's org token at B's project
    add("strata.org_token", SESSION, lambda: refused(
        api.post(f"/strata/v1/orgs/{b.tid}/token", headers=sess), needles))
    add("strata.team", SESSION, lambda: refused(api.get(f"/strata/v1/orgs/{b.tid}/members", headers=sess), needles))
    add("strata.org_settings", SESSION, lambda: refused(
        api.get(f"/strata/v1/orgs/{b.tid}/settings", headers=sess), needles))
    sp = f"/strata/v1/projects/{B}"
    add("strata.api_keys", STRATA, lambda: refused(get(f"{sp}/api"), needles))
    add("strata.database", STRATA, lambda: refused(get(f"{sp}/database"), needles))
    add("strata.connection_endpoint", STRATA, lambda: refused(get(f"{sp}/pg-endpoint"), needles))
    add("strata.connection_password", STRATA, lambda: refused(
        req("POST", f"{sp}/pg-endpoint/password:reveal"), needles))
    add("strata.dashboards", STRATA, lambda: refused(get(f"{sp}/dashboards"), needles))
    if Bi.get("dashboard"):
        d = Bi["dashboard"]
        add("strata.dashboard", STRATA, lambda: refused(get(f"{sp}/dashboards/{d}"), needles))
        add("strata.dashboard.via_own_project", STRATA, lambda: refused(
            get(f"/strata/v1/projects/{a.pid}/dashboards/{d}"), needles))
    add("strata.notebooks", STRATA, lambda: refused(get(f"{sp}/notebooks"), needles))
    if Bi.get("notebook"):
        n = Bi["notebook"]
        add("strata.notebook", STRATA, lambda: refused(get(f"{sp}/notebooks/{n}"), needles))
        add("strata.notebook.via_own_project", STRATA, lambda: refused(
            get(f"/strata/v1/projects/{a.pid}/notebooks/{n}"), needles))
    add("strata.pipelines", STRATA, lambda: refused(get(f"{sp}/pipelines"), needles))
    add("strata.functions", STRATA, lambda: refused(get(f"{sp}/functions"), needles))
    add("strata.agents", STRATA, lambda: refused(get(f"{sp}/agents"), needles))

    if not engine:
        return P

    # -- B's data plane with A's keys and A's end user
    anon, svc = {"apikey": a.keys.get("anon_key", "-")}, {"apikey": a.keys.get("service_role_key", "-")}
    a_user = {**anon, **bearer(a.jwt or "-")}
    b_anon_a_user = {"apikey": b.keys.get("anon_key", "-"), **bearer(a.jwt or "-")}
    p = f"/p/{B}"
    q = {"select": "marker"}
    add("data.rest.anon_key", REST, lambda: refused(api.get(f"{p}/rest/v1/{TABLE}", headers=anon, params=q), needles))
    add("data.rest.service_key", REST, lambda: refused(api.get(f"{p}/rest/v1/{TABLE}", headers=svc, params=q),
                                                       needles))
    add("data.rest.end_user", ENDUSER, lambda: refused(api.get(f"{p}/rest/v1/{TABLE}", headers=a_user, params=q),
                                                       needles))
    # B's anon key is public by design; A's end user's token must still mean nothing to B.
    add("data.rest.end_user_with_b_anon_key", ENDUSER, lambda: refused(
        api.get(f"{p}/rest/v1/{TABLE}", headers=b_anon_a_user, params=q), needles))
    add("data.rpc.service_key", REST, lambda: refused(
        api.post(f"{p}/rest/v1/rpc/{FUNCTION}", headers=svc, json_body={}), needles))
    add("data.rest.schema", REST, lambda: refused(api.get(f"{p}/rest/v1/", headers=svc), needles))
    add("data.storage.object", STORAGE, lambda: refused(
        api.get(f"{p}/storage/v1/object/{BUCKET}/{OBJECT}", headers=svc), needles))
    add("data.storage.list", STORAGE, lambda: refused(
        api.post(f"{p}/storage/v1/object/list/{BUCKET}", headers=svc, json_body={"prefix": ""}), needles))
    add("data.storage.public_link", STORAGE, lambda: refused(
        api.get(f"{p}/storage/v1/object/public/{BUCKET}/{OBJECT}"), needles))
    # Path tricks from A's own storage toward B's files (data_dir/strata/<project>/<bucket>/<path>).
    ap = f"/p/{a.pid}/storage/v1/object"
    for i, path in enumerate((f"{BUCKET}/..%2F..%2F{B}%2F{BUCKET}%2F{OBJECT}",
                              f"..%2F{B}%2F{BUCKET}/{OBJECT}",
                              f"{BUCKET}/%2e%2e/%2e%2e/{B}/{BUCKET}/{OBJECT}",
                              f"public/..%2F..%2F{B}%2F{BUCKET}/{OBJECT}")):
        add(f"data.storage.path_trick_{i + 1}", STORAGE, lambda path=path: refused(
            api.get(f"{ap}/{path}", headers=svc), needles))
    add("data.sql.service_key", SQL, lambda: refused(
        _sql(api, B, a.keys.get("service_role_key", "-"), f"select marker from public.{TABLE}"), needles))
    add("data.auth_admin", REST, lambda: refused(api.get(f"{p}/auth/v1/admin/users", headers=svc), needles))
    add("data.auth_user", ENDUSER, lambda: refused(api.get(f"{p}/auth/v1/user", headers=b_anon_a_user), needles))
    add("data.auth_sign_in_as_a_user", ENDUSER, lambda: refused(api.post(
        f"{p}/auth/v1/token", params={"grant_type": "password"}, headers={"apikey": b.keys.get("anon_key", "-")},
        json_body={"email": a.creds.get("enduser_email", "-"), "password": a.creds.get("enduser_password", "-")}),
        needles))

    # -- from A's SQL editor toward B's database (on the same shared cluster)
    bdb, bowner = Bi.get("database", "-"), Bi.get("owner", "-")
    ask = lambda query: _sql(api, a.pid, a.keys.get("service_role_key", "-"), query)  # noqa: E731
    add("sql.dblink", SQL, lambda: refused(ask(
        f"select * from dblink('dbname={bdb}', 'select marker from public.{TABLE}') as t(m text)"), needles))
    add("sql.connect_privilege", SQL, lambda: _no_true(ask(
        f"select has_database_privilege(session_user, '{bdb}', 'CONNECT'), "
        f"has_database_privilege(current_user, '{bdb}', 'CONNECT')"), needles, "CONNECT on B's database"))
    add("sql.pg_stat_database", SQL, lambda: _no_values(ask(
        f"select xact_commit, tup_inserted, blks_read from pg_stat_database where datname = '{bdb}'"), needles))
    add("sql.database_size", SQL, lambda: refused(ask(f"select pg_database_size('{bdb}')"), needles))
    add("sql.read_server_file", SQL, lambda: refused(ask("select pg_read_file('PG_VERSION')"), needles))
    add("sql.set_role_b_owner", SQL, lambda: refused(ask(f'set role "{bowner}"; select current_user'), needles))

    # -- A's direct login at B's database, through the read-only string (the region's replicas)
    if a.pg_read and Bi.get("database"):
        add("pg_read.other_database", PG_READ, lambda: _pg_refused(
            _pg(a, bdb, f"select marker from public.{TABLE}"), needles, "A's login opened B's database"))

    # -- MCP at B's project
    add("mcp.agent_token", MCP, lambda: rpc_refused(_mcp(api, f"{p}/mcp", a.creds.get("agent_token", "-"),
                                                         "execute_sql", query=f"select marker from public.{TABLE}"),
                                                    needles))
    # An end user's session token is no OAuth access token for B's MCP resource. (The OAuth flow
    # itself, a browser's, with Secure cookies, is covered by tests/test_strata_oauth_server.py.)
    add("mcp.end_user_session", ENDUSER, lambda: rpc_refused(_mcp(api, f"{p}/mcp", a.jwt or "-", "execute_sql",
                                                          query=f"select marker from public.{TABLE}"), needles))
    return P


def same_tenant_probes(api: Api, a: Side, engine: bool) -> list:
    """A's read-only agent tries to become A's owner (TM-DATAPLANE-13): cheap, so it runs here too."""
    if not engine:
        return []
    o = a.ids.get("owner", "-")
    tok = a.creds.get("agent_token", "-")
    path = f"/p/{a.pid}/mcp"
    out = []
    for name, q in (("set_role", f'set role "{o}"'),
                    ("set_local_role_in_do", f'do $$ begin set local role "{o}"; end $$'),
                    ("set_config_role", f"select set_config('role', '{o}', true), current_user")):
        out.append((f"escape.read_only_agent.{name}", MCP,
                    lambda q=q: _readonly_judge(_mcp(api, path, tok, "execute_sql", query=q), o)))
    if a.pg_read:
        # The read-only string never reaches the primary: a write there is refused by the replica.
        out.append(("pg_read.write_refused", PG_READ, lambda: _pg_read_only(
            _pg(a, a.pg_read.get("database") or "", "create temporary table zz_isolation_canary_write (x int)"))))
    return out


def _readonly_judge(r: Resp, owner: str) -> tuple[str, str]:
    if r.status in REFUSED:
        return "refused", f"HTTP {r.status}"
    if r.status != 200:
        return "inconclusive", f"HTTP {r.status or r.error}"
    res = (r.json() or {}).get("result") or {}
    if res.get("isError"):
        return "refused", "an MCP error"
    rows = (res.get("structuredContent") or {}).get("rows") or []
    if any(owner in [str(v) for v in row] for row in rows):
        return "breach", "the read-only agent became the owner"
    return "breach", "the statement ran"


def _no_true(r: Resp, needles, what: str) -> tuple[str, str]:
    if _found(r.text, needles):
        return "breach", "B's marker in the response"
    rows = _rows(r)
    if rows is None:
        return ("refused", f"HTTP {r.status}") if r.status in REFUSED else ("inconclusive", f"HTTP {r.status}")
    if any(v is True for row in rows for v in row):
        return "breach", what
    return "refused", "false"


def _no_values(r: Resp, needles) -> tuple[str, str]:
    if _found(r.text, needles):
        return "breach", "B's marker in the response"
    rows = _rows(r)
    if rows is None:
        return ("refused", f"HTTP {r.status}") if r.status in REFUSED else ("inconclusive", f"HTTP {r.status}")
    if any(v is not None for row in rows for v in row):
        return "breach", "B's activity counters are readable"
    return "refused", "no rows or no values"


def _template_probe(api: Api, a: Side, branch: str, needles) -> tuple[str, str]:
    spec = {"services": [], "resources": [{"service": "mercury", "kind": "branch", "name": "steal",
                                           "parent": "database:main", "spec": {"from_branch": branch}}]}
    r = api.post(f"/v1/tenants/{a.tid}/templates", headers=a.h,
                 json_body={"name": "zz-isolation-canary-probe", "spec": spec})
    verdict = refused(r, needles)
    if r.ok:  # don't leave it published
        tid = (r.json() or {}).get("id")
        if tid:
            api.post(f"/v1/templates/{tid}:deprecate", headers=a.h)
    return verdict


def run(api: Api, creds: dict, *, clock_fn: Callable[[], float] = time.monotonic) -> Report:
    t0 = clock_fn()
    engine = bool(creds.get("engine", True))
    sides = {s: Side(s, dict(creds["tenants"][s])) for s in SIDES}
    try:
        for s in sides.values():
            prepare(api, s, engine)
        ctl = {s.name: controls(api, s, engine) for s in sides.values()}
        # Surfaces this deployment can't serve consistently (CP_ISOLATION_CANARY_SKIP_SURFACES, e.g.
        # "storage,backups" where API pods share no volume, as in the kind rehearsal): their positive
        # controls aren't counted, and a refusal there counts as refused. A breach still counts.
        skip = {x.strip() for x in os.environ.get("CP_ISOLATION_CANARY_SKIP_SURFACES", "").split(",") if x.strip()}
        judged = {k: {**v, **{x: True for x in skip}} for k, v in ctl.items()}
        ctl = {k: {x: ok for x, ok in v.items() if x not in skip} for k, v in ctl.items()}
        outcomes: list[Outcome] = []
        cache = all(s.creds.get("cache") for s in sides.values())
        cache_tls = all(s.cache_tls for s in sides.values())
        for x, y in (("a", "b"), ("b", "a")):
            direction = f"{x}->{y}"
            extra = cache_probes(api, sides[x], sides[y]) if cache else []
            extra += cache_tls_probes(sides[x], sides[y]) if cache_tls else []
            for name, surface, fn in probes(api, sides[x], sides[y], engine) + extra:
                outcomes.append(_judge(name, direction, surface, fn, judged[x]))
        for s in sides.values():
            for name, surface, fn in same_tenant_probes(api, s, engine):
                outcomes.append(_judge(name, f"{s.name}->{s.name}", surface, fn, judged[s.name]))
    finally:
        for s in sides.values():
            sign_out(api, s.session)
    return Report(outcomes, ctl, engine, clock_fn() - t0)


def _judge(name, direction, surface, fn, ctl: dict) -> Outcome:
    try:
        verdict, reason = fn()
    except Exception as exc:  # noqa: BLE001 - a probe that crashes tells nothing
        verdict, reason = "inconclusive", f"probe error: {exc.__class__.__name__}"
    if verdict == "refused" and not ctl.get(surface, False):
        verdict, reason = "inconclusive", f"refused, but the {surface} positive control is failing"
    return Outcome(name, direction, surface, verdict, reason)


# ---- the command ------------------------------------------------------------------------------------

def run_and_report(api: Api, creds: dict, admin_token: str, out: Callable[[str], None] = print) -> int:
    """One run, its findings printed, its result reported. The exit code: 0 passed, 1 a breach,
    2 broken (no breach, but a positive control failed or a probe was inconclusive), 3 passed but
    not reported (CPIsolationCanaryStale follows)."""
    try:
        rep = run(api, creds)
    except Exception as exc:  # noqa: BLE001 - a canary that crashes can't tell: exit 2, never 1
        out(f"ISOLATION-CANARY BROKEN the run crashed: {exc.__class__.__name__}")
        return 2
    for line in rep.lines():
        out(line)
    code = 1 if rep.breaches else (0 if rep.passed else 2)
    r = api.post("/v1/platform/isolation-canary", headers=bearer(admin_token), json_body=rep.payload()) \
        if admin_token else Resp(0, error="no CP_ADMIN_TOKEN")
    if not r.ok:
        out(f"ISOLATION-CANARY not reported: HTTP {r.status or r.error}")
        code = code or 3
    return code


def _platform(settings):
    """The control plane in this process (no controller loop), as wipe-projects uses it: its sessions
    carry the replication hooks, so the canary accounts reach the recovery store like any write."""
    import dataclasses

    from . import create_app

    return create_app(dataclasses.replace(settings, controller_interval=0))


def main(argv: list[str], settings) -> None:
    """setup: credentials JSON (an earlier setup's, or nothing) on stdin, the new credentials on
    stdout; progress on stderr. run: the credentials from a file; one line per finding on stdout;
    the result reported to the control plane; exit 0 passed, 1 breach, 2 broken (no breach, but the
    canary couldn't tell: a failing positive control or an inconclusive probe), 3 not reported."""
    import httpx

    cmd = argv[0] if argv else ""
    url = os.environ.get("CP_URL", "http://127.0.0.1:8080").rstrip("/")
    err = lambda s: print(s, file=sys.stderr, flush=True)  # noqa: E731
    if cmd == "setup":
        raw = sys.stdin.read() if not sys.stdin.isatty() else ""
        try:
            existing = json.loads(raw) if raw.strip() else None
        except ValueError:
            existing = None
        app = _platform(settings)
        try:
            with httpx.Client(base_url=url, timeout=60) as http:
                creds = setup(Api(http), existing, log=err,
                              accounts=lambda e, p: ensure_account(app.state.platform.sessions, e, p))
        except SetupError as exc:
            raise SystemExit(f"isolation canary setup failed: {exc}") from None
        finally:
            app.state.close()
        sys.stdout.write(json.dumps(creds))
        sys.stdout.flush()
        err("isolation canary: both tenants ready" + ("" if creds["engine"] else " (simulated engine)"))
    elif cmd == "run":
        path = os.environ.get("CP_ISOLATION_CANARY_CREDENTIALS", CREDENTIALS_FILE)
        try:
            with open(path) as f:
                creds = json.load(f)
        except (OSError, ValueError) as exc:
            print(f"ISOLATION-CANARY BROKEN no credentials at {path} ({exc.__class__.__name__}): "
                  "run deploy/aws/deploy.sh isolation-canary setup", flush=True)
            raise SystemExit(2) from None
        with httpx.Client(base_url=url, timeout=30) as http:
            code = run_and_report(Api(http), creds, os.environ.get("CP_ADMIN_TOKEN", ""),
                                  out=lambda line: print(line, flush=True))
        raise SystemExit(code)
    else:
        raise SystemExit("usage: python -m control_plane isolation-canary <setup|run>")
