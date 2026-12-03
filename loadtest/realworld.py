"""A real-world load test: 10,000 tenants, 1,000,000 databases, 500 tenants and up to 2,000
databases active at any time.

    python -m loadtest.realworld --db postgresql+psycopg://postgres:postgres@localhost/cp_rw \\
        --tenants 10000 --databases 1000000 --active-tenants 500 --active-dbs 2000 --minutes 20

What it simulates:

* **The fleet.** Tenants differ in size the way a SaaS customer base does: a few tenants run tens
  of thousands of databases (a database per customer), most run a handful (`--skew`, a power law
  over the tenants' rank). Every database starts suspended by scale to zero.
* **Who is active.** Exactly `--active-tenants` tenants are active at any time. Each stays for a
  while (`--tenant-session-s`, log-normal) and is then replaced by another, chosen with a bias to
  bigger tenants. An active tenant works on a few of its databases at once (more for bigger
  tenants), so that `--active-dbs` databases are in use across the fleet.
* **How a database becomes active.** As in production, by a connection: the data path's
  `/v1/dataplane/connect` resumes a suspended endpoint (202, then a retry until it is ready). While
  in use, the client opens new connections now and then and the data plane reports activity.
  When its session ends the client goes quiet, and the controller's idle check suspends the
  endpoint after the project's idle window (`--idle-window-s`).
* **The ceiling.** No more than `--active-dbs` endpoints may be running at once: a new session
  waits while in-use plus not-yet-suspended endpoints are at the ceiling. A sampler reads the
  store every `--sample-s` and checks the real number of running endpoints against it.
* **Management traffic.** Each active tenant also uses the management API, about once every
  `--mgmt-interval-s`: reads (project, resources, health, metrics, backups, the project list) and
  changes (manual backups, new projects, idle-window updates).

It reports the latency of each kind of request, the time to wake a database, the controller's pass
times under this load, and the active counts over time, and exits non-zero when a budget is missed.
`--scale 0.01` runs the same shape at 1/100 of the size (CI).
"""
from __future__ import annotations

import argparse
import asyncio
import bisect
import json
import math
import os
import random
import statistics
import subprocess
import sys
import time
import uuid
from pathlib import Path

import httpx

READ_TARGET_MS, CHANGE_TARGET_MS = 750.0, 500.0
RUNNING_STATES = ("ready", "resuming", "suspending", "scaling")


# ---- the fleet's shape (pure functions, unit tested) -------------------------------------------

def tenant_sizes(total: int, tenants: int, skew: float) -> list[int]:
    """Databases per tenant, largest first: weight 1/rank^skew, at least one each, summing to total."""
    if total < tenants:
        raise ValueError("every tenant needs at least one database")
    weights = [1.0 / (r + 1) ** skew for r in range(tenants)]
    spare = total - tenants
    wsum = sum(weights)
    raw = [spare * w / wsum for w in weights]
    sizes = [1 + int(x) for x in raw]
    left = total - sum(sizes)
    # largest remainders get the rest
    for i in sorted(range(tenants), key=lambda i: raw[i] - int(raw[i]), reverse=True)[:left]:
        sizes[i] += 1
    return sizes


def selection_weight(size: int) -> float:
    """Bigger tenants are more often active, but not in proportion to their size."""
    return math.sqrt(size)


def db_quota(size: int, c: float) -> int:
    """How many of its databases an active tenant uses at once."""
    return max(1, min(size, round(c * math.sqrt(size))))


def calibrate(sizes: list[int], active_tenants: int, active_dbs: int) -> float:
    """The c in db_quota for which `active_tenants` tenants, chosen by selection_weight, use about
    `active_dbs` databases at once in expectation."""
    w = [selection_weight(s) for s in sizes]
    wsum = sum(w)

    def expected(c: float) -> float:
        return active_tenants * sum(wi * db_quota(s, c) for wi, s in zip(w, sizes)) / wsum

    lo, hi = 0.0, 1.0
    while expected(hi) < active_dbs and hi < 1e6:
        hi *= 2
    for _ in range(60):
        mid = (lo + hi) / 2
        if expected(mid) < active_dbs:
            lo = mid
        else:
            hi = mid
    return hi


def lognormal(rng: random.Random, median: float, sigma: float = 0.8, lo: float = 1.0, hi: float | None = None) -> float:
    x = median * math.exp(rng.gauss(0, sigma))
    return max(lo, min(x, hi if hi is not None else median * 10))


def body(r: httpx.Response):
    """The JSON body, or None: an error page (a 500 from a proxy, say) is still that status."""
    try:
        return r.json()
    except ValueError:
        return None


def pct(xs: list[float], q: float) -> float | None:
    if not xs:
        return None
    xs = sorted(xs)
    return round(xs[min(len(xs) - 1, int(q * len(xs)))], 2)


# ---- the simulation ------------------------------------------------------------------------------

class World:
    def __init__(self, a, sizes: list[int], tenants: list[dict], password_key: bytes, store_url: str):
        self.a = a
        self.sizes = sizes
        self.tenants = tenants
        self.password_key = password_key
        self.rng = random.Random(a.seed)
        # Tenants want a little more than the ceiling, so it stays full as in a busy fleet.
        self.c = calibrate(sizes, a.active_tenants, round(a.active_dbs * a.demand))
        w = [selection_weight(s) for s in sizes]
        self.cum = []
        acc = 0.0
        for x in w:
            acc += x
            self.cum.append(acc)
        self.active: set[int] = set()
        self.in_use: set[str] = set()
        self.draining: dict[str, float] = {}
        self.start = time.monotonic()
        self.stop_at = self.start + a.minutes * 60
        self.lat: dict[str, list[float]] = {}
        self.count: dict[str, dict[str, int]] = {}
        self.wakes: list[float] = []
        self.wake_starts: list[float] = []  # when each wake began, to tell the ramp from the steady state
        self.wake_timeouts = 0
        self.samples: list[dict] = []
        self.sessions = 0
        self.tenant_sessions = 0
        self.projects_created = 0
        self.stuck_draining = 0
        from sqlalchemy import create_engine

        self.store = create_engine(store_url, pool_size=4, max_overflow=4)

    # bookkeeping
    def t(self) -> float:
        return time.monotonic() - self.start

    def running(self) -> bool:
        return time.monotonic() < self.stop_at

    def used(self) -> int:
        return len(self.in_use) + len(self.draining)

    def record(self, op: str, ms: float | None, status: int) -> None:
        c = self.count.setdefault(op, {"requests": 0, "errors": 0, "throttled": 0, "client_errors": 0, "timeouts": 0})
        c["requests"] += 1
        if status == 599:  # no answer within the client's timeout (or the connection failed)
            c["timeouts"] += 1
        elif status == 429:
            c["throttled"] += 1
        elif status >= 500 and status != 503:
            c["errors"] += 1
        elif status >= 400 and status != 503:
            c["client_errors"] += 1
        if ms is not None and status < 500 and status != 429:
            self.lat.setdefault(op, []).append(ms)

    def pick_tenant(self) -> int:
        for _ in range(1000):
            i = bisect.bisect_left(self.cum, self.rng.random() * self.cum[-1])
            if i not in self.active:
                return i
        return next(i for i in range(len(self.sizes)) if i not in self.active)

    async def endpoints(self, ti: int) -> list[tuple[str, str, str]]:
        """(endpoint, project, branch) of a tenant's seeded databases, from the store."""
        from sqlalchemy import text

        def q():
            # Seeded projects are named p<n>; the ones the workload creates (rw-...) have passwords
            # the load generator doesn't know.
            with self.store.connect() as conn:
                return [tuple(r) for r in conn.execute(text(
                    "select r.id, r.project_id, r.parent_id from resources r join projects p on p.id = r.project_id "
                    "where r.tenant_id = :t and r.kind = 'endpoint' and r.deleted_at is null "
                    "and p.name not like 'rw-%'"), {"t": self.tenants[ti]["tenant_id"]})]
        return await asyncio.to_thread(q)

    async def sample(self) -> None:
        from sqlalchemy import bindparam, text

        stmt = text("select id, tenant_id, state from resources where kind = 'endpoint' and deleted_at is null "
                    "and state in :st").bindparams(bindparam("st", expanding=True))

        def q():
            with self.store.connect() as conn:
                return conn.execute(stmt, {"st": list(RUNNING_STATES)}).all()
        while self.running():
            t0 = time.perf_counter()
            rows = await asyncio.to_thread(q)
            running_ids = {r[0] for r in rows}
            now = time.monotonic()
            reserved = sorted((t, k) for k, t in self.draining.items() if k.startswith("new:"))
            for ep in running_ids - self.in_use - set(self.draining):
                self.draining[ep] = now  # running but not ours (a new project's): count it until suspended
                if reserved:  # it takes the place reserved for it when the project was created
                    del self.draining[reserved.pop(0)[1]]
            for t_, k in reserved:
                if now - t_ > 120:  # a creation that never started a database
                    del self.draining[k]
            for ep, ended in list(self.draining.items()):
                if ep.startswith("new:"):
                    continue
                if ep not in running_ids:
                    del self.draining[ep]
                elif now - ended > self.a.idle_window_s + 300:
                    del self.draining[ep]  # not suspended long after its idle window: count it, stop waiting
                    self.stuck_draining += 1
            self.samples.append({"t": round(self.t()), "active_tenants": len(self.active), "in_use": len(self.in_use),
                                 "draining": len(self.draining), "running": len(rows),
                                 "resuming": sum(1 for r in rows if r[2] == "resuming"),
                                 "tenants_running": len({r[1] for r in rows}),
                                 "sample_ms": round((time.perf_counter() - t0) * 1000)})
            await asyncio.sleep(self.a.sample_s)

    # requests
    async def call(self, http: httpx.AsyncClient, op: str, method: str, path: str, *, token: str,
                   payload: dict | None = None, change: bool = False) -> tuple[int, dict | None]:
        headers = {"Authorization": f"Bearer {token}", "X-Client": "sdk"}
        if change:
            headers["Idempotency-Key"] = uuid.uuid4().hex
        t0 = time.perf_counter()
        try:
            r = await http.request(method, path, json=payload, headers=headers)
            status, data = r.status_code, body(r)
        except httpx.HTTPError:
            status, data = 599, None
        self.record(op, (time.perf_counter() - t0) * 1000, status)
        return status, data

    async def connect(self, http, ep: str) -> tuple[int, dict | None]:
        from .seed import endpoint_password

        creds = {"endpoint_id": ep, "user": f"e_{ep[4:]}", "password": endpoint_password(self.password_key, ep)}
        t0 = time.perf_counter()
        try:
            r = await http.post("/v1/dataplane/connect", json=creds, headers={"Authorization": f"Bearer {self.a.admin_token}"})
            status, data = r.status_code, body(r)
        except httpx.HTTPError:
            status, data = 599, None
        ms = (time.perf_counter() - t0) * 1000
        st = (data or {}).get("status") if isinstance(data, dict) else None
        self.record("connect (running)" if st == "ready" else "connect (wakes it)", ms, status)
        return status, data

    async def activity(self, http, ep: str) -> None:
        t0 = time.perf_counter()
        try:
            r = await http.post("/v1/dataplane/activity", json={"endpoint_id": ep, "load_cu": round(self.rng.uniform(0.25, 1), 2)},
                                headers={"Authorization": f"Bearer {self.a.admin_token}"})
            status = r.status_code
        except httpx.HTTPError:
            status = 599
        self.record("activity report", (time.perf_counter() - t0) * 1000, status)

    async def db_session(self, http, ep: str, until: float) -> None:
        """A client works on one database: wakes it by connecting, keeps using it, then goes quiet."""
        self.sessions += 1
        woke = time.perf_counter()
        status, data = await self.connect(http, ep)
        if status in (202, 503) or (isinstance(data, dict) and data.get("status") not in (None, "ready")):
            started = self.t()
            deadline = time.perf_counter() + self.a.wake_timeout_s
            while time.perf_counter() < deadline:
                # retry as a driver would: after the server's retry_after_s (503), else a second
                await asyncio.sleep(float((data or {}).get("retry_after_s", 1)) if isinstance(data, dict) else 1.0)
                status, data = await self.connect(http, ep)
                if status == 200 and isinstance(data, dict) and data.get("status") == "ready":
                    self.wakes.append(time.perf_counter() - woke)
                    self.wake_starts.append(started)
                    break
            else:
                self.wake_timeouts += 1
        end = min(until, time.monotonic() + lognormal(self.rng, self.a.db_session_s, hi=self.a.db_session_s * 6))
        next_beat = time.monotonic() + self.rng.uniform(0, self.a.heartbeat_s)
        next_conn = time.monotonic() + self.rng.expovariate(self.a.connects_per_min / 60)
        while time.monotonic() < end and self.running():
            now = time.monotonic()
            wait = min(next_beat, next_conn, end) - now
            if wait > 0:
                await asyncio.sleep(wait)
                continue
            if now >= next_beat:
                await self.activity(http, ep)
                next_beat = now + self.a.heartbeat_s
            if now >= next_conn:
                await self.connect(http, ep)
                next_conn = now + self.rng.expovariate(self.a.connects_per_min / 60)

    async def lane(self, http, eps: list, taken: set, until: float) -> None:
        """One of an active tenant's concurrent database sessions, one database after another."""
        while time.monotonic() < until and self.running():
            free = [e for e in eps if e[0] not in taken]
            if not free:
                return
            ep = self.rng.choice(free)
            taken.add(ep[0])
            # One thread: checking for room and taking it happen with no await in between.
            while self.used() >= self.a.active_dbs and self.running() and time.monotonic() < until:
                await asyncio.sleep(0.2)
            if not self.running() or time.monotonic() >= until:
                taken.discard(ep[0])
                return
            self.in_use.add(ep[0])
            try:
                await self.db_session(http, ep[0], until)
            finally:
                self.in_use.discard(ep[0])
                self.draining[ep[0]] = time.monotonic()
                taken.discard(ep[0])

    async def management(self, http, ti: int, eps: list, until: float) -> None:
        tenant = self.tenants[ti]
        tokens = [tenant["token"], *tenant.get("members", [])]
        # Someone arriving at the dashboard first lists the tenant's projects. Doing it once per tenant
        # session (as well as at random below) also means every run measures the project list: a run
        # whose random reads happened to include none failed its budget with nothing measured.
        if self.running():
            await self.call(http, "read: project list", "GET", "/v1/projects", token=self.rng.choice(tokens))
        while time.monotonic() < until and self.running():
            tok = {**tenant, "token": self.rng.choice(tokens)}  # the owner, a member or an agent
            await asyncio.sleep(min(self.rng.expovariate(1 / self.a.mgmt_interval_s), max(0.0, until - time.monotonic())))
            if time.monotonic() >= until or not self.running():
                return
            _ep, pid, br = self.rng.choice(eps)
            roll = self.rng.random()
            if roll < self.a.change_share:
                c = self.rng.random()
                if c < 0.5:
                    await self.call(http, "change: manual backup", "POST", f"/v1/projects/{pid}/backups",
                                    token=tok["token"], payload={"resource_id": br}, change=True)
                elif c < 0.8:
                    await self.call(http, "change: idle window", "PATCH", f"/v1/projects/{pid}",
                                    token=tok["token"], payload={"idle_window_s": self.a.idle_window_s})
                elif self.used() < self.a.active_dbs:  # a new project starts a database: only under the ceiling
                    self.draining[f"new:{uuid.uuid4().hex}"] = time.monotonic()
                    status, _ = await self.call(http, "change: new project", "POST", "/v1/projects", token=tok["token"],
                                                payload={"workspace_id": tok["workspace_id"], "name": f"rw-{uuid.uuid4().hex[:10]}"},
                                                change=True)
                    self.projects_created += status in (200, 201, 202)
            else:
                path, op = self.rng.choices(
                    [(f"/v1/projects/{pid}", "read: project"), (f"/v1/projects/{pid}/resources", "read: resources"),
                     (f"/v1/projects/{pid}/health", "read: health"), (f"/v1/projects/{pid}/metrics", "read: metrics"),
                     (f"/v1/projects/{pid}/backups", "read: backups"), ("/v1/projects", "read: project list")],
                    weights=[30, 20, 15, 10, 15, self.a.list_share * 100])[0]
                await self.call(http, op, "GET", path, token=tok["token"])

    async def tenant_slot(self, http, slot: int) -> None:
        """One of the active tenants' places: a tenant is active for a while, then another takes over."""
        await asyncio.sleep(self.rng.uniform(0, self.a.ramp_s))
        while self.running():
            ti = self.pick_tenant()
            self.active.add(ti)
            self.tenant_sessions += 1
            try:
                eps = await self.endpoints(ti)
                if not eps:
                    continue
                until = time.monotonic() + lognormal(self.rng, self.a.tenant_session_s, hi=self.a.tenant_session_s * 6)
                taken: set = set()
                k = min(len(eps), db_quota(self.sizes[ti], self.c))
                await asyncio.gather(self.management(http, ti, eps, until),
                                     *(self.lane(http, eps, taken, until) for _ in range(k)))
            finally:
                self.active.discard(ti)


async def heartbeat_watch(world: World, path: Path) -> list[float]:
    """The controller touches its heartbeat file after each pass: the gaps are its pass times."""
    gaps, last = [], None
    while world.running():
        try:
            m = path.stat().st_mtime
        except FileNotFoundError:
            m = None
        if m is not None and last is not None and m != last:
            gaps.append(m - last)
        last = m if m is not None else last
        await asyncio.sleep(0.25)
    return gaps


async def store_heartbeat_watch(world: World) -> list[float]:
    """Each controller replica records its last pass's duration in the store (controller_heartbeats)."""
    from sqlalchemy import text

    def q():
        with world.store.connect() as conn:
            return conn.execute(text("select replica, last_pass_at, last_pass_s from controller_heartbeats")).all()
    passes, seen = [], {}
    while world.running():
        for replica, at, secs in await asyncio.to_thread(q):
            if at is not None and seen.get(replica) != at:
                if replica in seen and secs is not None:
                    passes.append(float(secs))
                seen[replica] = at
        await asyncio.sleep(0.5)
    return passes


async def simulate(world: World, url: str, heartbeat: Path | None) -> list[float]:
    """Runs the workload; returns the controller's pass times (from its heartbeat file, or the store)."""
    limits = httpx.Limits(max_connections=world.a.connections, max_keepalive_connections=world.a.connections)
    async with httpx.AsyncClient(base_url=url, timeout=60, limits=limits) as http:
        watch = asyncio.create_task(heartbeat_watch(world, heartbeat) if heartbeat else store_heartbeat_watch(world))
        sampler = asyncio.create_task(world.sample())
        await asyncio.gather(*(world.tenant_slot(http, s) for s in range(world.a.active_tenants)))
        await sampler
        return await watch


# ---- seeding, running and the report -----------------------------------------------------------

def scaled(a) -> None:
    if a.scale != 1:
        for k in ("tenants", "databases", "active_tenants", "active_dbs"):
            setattr(a, k, max(1, round(getattr(a, k) * a.scale)))


def seed_fleet(a, master_key: str, password_key: bytes) -> dict:
    from .seed import seed

    sizes = tenant_sizes(a.databases, a.tenants, a.skew)
    last = {"t": 0.0}

    def progress(c):
        if time.monotonic() - last["t"] > 15:
            last["t"] = time.monotonic()
            print(f"  seeded {c['projects']:,} of {a.databases:,} databases", flush=True)
    out = seed(a.db, master_key, a.tenants, 0, active_share=0.0, sizes=sizes, sample_tokens=a.tenants,
               project_policy={"idle_window_s": a.idle_window_s}, password_key=password_key, progress=progress,
               seed_=a.seed)
    from control_plane import clock

    return {"counts": out["counts"], "sizes": sizes, "seeded_at": clock.now().isoformat(),
            "tenants": [{k: t[k] for k in ("tenant_id", "workspace_id", "token")} for t in out["tokens"]]}


def report(a, world: World, fleet: dict, gaps: list[float]) -> tuple[list[str], dict, bool]:
    steady = [s for s in world.samples if s["t"] >= a.ramp_s] or world.samples
    ops = {}
    for op in sorted(set(world.count) | set(world.lat)):
        lat, c = world.lat.get(op, []), world.count.get(op, {})
        ops[op] = {"requests": c.get("requests", 0), "rate_per_s": round(c.get("requests", 0) / (a.minutes * 60), 2),
                   "p50_ms": pct(lat, 0.5), "p95_ms": pct(lat, 0.95), "p99_ms": pct(lat, 0.99),
                   "errors": c.get("errors", 0), "throttled": c.get("throttled", 0), "client_errors": c.get("client_errors", 0),
                   "timeouts": c.get("timeouts", 0)}

    def merged(prefix):
        return [x for op, xs in world.lat.items() if op.startswith(prefix) for x in xs]
    reads = [x for op, xs in world.lat.items() if op.startswith("read:") and op != "read: project list" for x in xs]
    changes, hot = merged("change:"), world.lat.get("connect (running)", [])
    errors = sum(c["errors"] for c in world.count.values())
    timeouts = sum(c["timeouts"] for c in world.count.values())
    steady_wakes = [w for w, t in zip(world.wakes, world.wake_starts) if t >= a.ramp_s]
    ramp_wakes = [w for w, t in zip(world.wakes, world.wake_starts) if t < a.ramp_s]
    sizes = fleet["sizes"]
    budgets = {
        "running databases, most at once": (max((s["running"] for s in world.samples), default=0), a.active_dbs),
        "active tenants, fewest at once (steady)": (min((s["active_tenants"] for s in steady), default=0),
                                                     a.active_tenants),
        "databases in use, mean (steady, share of ceiling)": (
            round(statistics.fmean(s["in_use"] + s["draining"] for s in steady) / a.active_dbs, 3) if steady else 0, 0.85),
        "management read p99 (ms), without the project list": (pct(reads, 0.99), READ_TARGET_MS),
        "project list p99 (ms)": (pct(world.lat.get("read: project list", []), 0.99), a.budget_list_ms),
        "management change p99 (ms)": (pct(changes, 0.99), CHANGE_TARGET_MS),
        "connect to a running database p99 (ms)": (pct(hot, 0.99), a.budget_connect_ms),
        "wake a database p95 (s), steady state": (round(pct(steady_wakes, 0.95), 2) if steady_wakes else None,
                                                   a.budget_wake_s),
        "wake a database p95 (s), during the ramp": (round(pct(ramp_wakes, 0.95), 2) if ramp_wakes else None,
                                                      a.budget_ramp_wake_s),
        "wakes that timed out": (world.wake_timeouts, 0),
        "controller cycle p95 (s, a pass + 1 s pause)": (round(pct(gaps, 0.95), 2) if gaps else None, a.budget_pass_s),
        "server errors": (errors, 0),
        "requests with no answer (client timeout)": (timeouts, 0),
    }
    at_least = {"active tenants, fewest at once (steady)", "databases in use, mean (steady, share of ceiling)"}
    tol = {"active tenants, fewest at once (steady)": 0.98}

    def ok(k, v, b):
        if v is None:
            return False
        if k in at_least:
            return v >= b * tol.get(k, 1.0)
        return v <= b
    passed = all(ok(k, v, b) for k, (v, b) in budgets.items())
    step = max(1, len(world.samples) // 30)
    lines = [
        "# Real-world load test", "",
        f"- Fleet: {fleet['counts']['tenants']:,} tenants, {fleet['counts']['projects']:,} databases "
        f"({fleet['counts']['resources']:,} resources); seeded in {fleet['counts'].get('seconds', '?')} s",
        f"- Tenant sizes: largest {sizes[0]:,} databases, median {statistics.median(sizes):g}, "
        f"{sum(1 for s in sizes if s == 1):,} tenants with one (skew {a.skew})",
        f"- Activity: {a.active_tenants:,} tenants active at once (sessions of about {a.tenant_session_s:g} s), "
        f"up to {a.active_dbs:,} databases running (sessions of about {a.db_session_s:g} s, idle window "
        f"{a.idle_window_s} s); each tenant uses about {world.c:.2f}×√(its size) databases at once",
        f"- Run: {a.minutes:g} min, {a.ramp_s:g} s ramp; {world.tenant_sessions:,} tenant sessions, "
        f"{world.sessions:,} database sessions, {len(world.wakes):,} wakes, {world.projects_created:,} projects created",
        f"- Machine: {os.cpu_count()} CPUs; {a.workers} API workers + 1 controller", "",
        "## Budgets", "", "| Check | Measured | Budget | |", "|---|---|---|---|",
        *[f"| {k} | {v} | {'≥' if k in at_least else '≤'} {b} | {'✅' if ok(k, v, b) else '❌'} |"
          for k, (v, b) in budgets.items()], "",
        "## Requests", "", "| Request | Count | Per s | p50 ms | p95 ms | p99 ms | 5xx | 429 | 4xx | No answer |",
        "|---|---|---|---|---|---|---|---|---|---|",
        *[f"| {op} | {o['requests']:,} | {o['rate_per_s']} | {o['p50_ms']} | {o['p95_ms']} | {o['p99_ms']} | "
          f"{o['errors']} | {o['throttled']} | {o['client_errors']} | {o['timeouts']} |" for op, o in ops.items()], "",
        f"Wake time (connect to ready), steady state: p50 {pct(steady_wakes, 0.5)} s, p95 {pct(steady_wakes, 0.95)} s, "
        f"max {round(max(steady_wakes), 2) if steady_wakes else None} s ({len(steady_wakes)} wakes); during the "
        f"ramp: p50 {pct(ramp_wakes, 0.5)} s, p95 {pct(ramp_wakes, 0.95)} s ({len(ramp_wakes)} wakes). "
        f"Controller passes: {len(gaps)}, "
        f"p50 {pct(gaps, 0.5)} s, max {round(max(gaps), 2) if gaps else None} s. "
        f"Endpoints not suspended within their idle window + 300 s: {world.stuck_draining}.", "",
        "## Over time", "", "| t (s) | Active tenants | In use | Draining | Running (store) | Resuming | Tenants running |",
        "|---|---|---|---|---|---|---|",
        *[f"| {s['t']} | {s['active_tenants']} | {s['in_use']} | {s['draining']} | {s['running']} | {s['resuming']} | "
          f"{s['tenants_running']} |" for s in world.samples[::step]], ""]
    data = {"fleet": {k: v for k, v in fleet.items() if k in ("counts",)}, "requests": ops,
            "wakes_s": {"steady": {"p50": pct(steady_wakes, 0.5), "p95": pct(steady_wakes, 0.95), "count": len(steady_wakes)},
                        "ramp": {"p50": pct(ramp_wakes, 0.5), "p95": pct(ramp_wakes, 0.95), "count": len(ramp_wakes)},
                        "timeouts": world.wake_timeouts},
            "controller_pass_s": {"p50": pct(gaps, 0.5), "p95": pct(gaps, 0.95), "count": len(gaps)},
            "samples": world.samples, "budgets": {k: {"measured": v, "budget": b} for k, (v, b) in budgets.items()},
            "passed": passed}
    return lines, data, passed


def add_workload_args(ap: argparse.ArgumentParser) -> None:
    """The workload's shape and budgets (shared with loadtest.capacity)."""
    ap.add_argument("--skew", type=float, default=0.9, help="power-law exponent of tenant sizes")
    ap.add_argument("--minutes", type=float, default=20)
    ap.add_argument("--ramp-s", type=float, default=180, help="active tenants arrive over this long at the start")
    ap.add_argument("--tenant-session-s", type=float, default=900, help="median time a tenant stays active")
    ap.add_argument("--db-session-s", type=float, default=240, help="median time a database stays in use")
    ap.add_argument("--idle-window-s", type=int, default=60, help="scale to zero after this long idle (min 60)")
    ap.add_argument("--heartbeat-s", type=float, default=60, help="data-plane activity reports per database")
    ap.add_argument("--connects-per-min", type=float, default=0.5, help="new connections per database in use")
    ap.add_argument("--mgmt-interval-s", type=float, default=30, help="mean gap between an active tenant's API calls")
    ap.add_argument("--change-share", type=float, default=0.1)
    ap.add_argument("--list-share", type=float, default=0.05, help="share of reads that list all the tenant's projects")
    ap.add_argument("--wake-timeout-s", type=float, default=120)
    ap.add_argument("--sample-s", type=float, default=10)
    ap.add_argument("--connections", type=int, default=256, help="HTTP connections of the load generator")
    ap.add_argument("--workers", type=int, default=max(1, (os.cpu_count() or 2) - 2))
    ap.add_argument("--demand", type=float, default=1.2,
                    help="how many databases tenants want at once, as a multiple of --active-dbs")
    ap.add_argument("--budget-connect-ms", type=float, default=500)
    ap.add_argument("--budget-list-ms", type=float, default=2000,
                    help="listing every project of a tenant (unpaginated; the largest tenants have tens of thousands)")
    ap.add_argument("--budget-wake-s", type=float, default=10)
    ap.add_argument("--budget-ramp-wake-s", type=float, default=30,
                    help="waking while every active tenant arrives at once (a wake storm)")
    ap.add_argument("--budget-pass-s", type=float, default=10)


def main() -> int:
    ap = argparse.ArgumentParser(prog="python -m loadtest.realworld", description=__doc__.split("\n\n")[0])
    ap.add_argument("--db", required=True, help="the control plane's store (Postgres)")
    ap.add_argument("--tenants", type=int, default=10_000)
    ap.add_argument("--databases", type=int, default=1_000_000)
    ap.add_argument("--active-tenants", type=int, default=500)
    ap.add_argument("--active-dbs", type=int, default=2_000)
    ap.add_argument("--scale", type=float, default=1.0, help="multiply the four counts above (0.01 for CI)")
    add_workload_args(ap)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--manifest", default="loadtest-realworld-fleet.json",
                    help="seeding writes the fleet here; --reuse reads it instead of seeding again")
    ap.add_argument("--reuse", action="store_true", help="skip seeding: run against the fleet in --manifest")
    ap.add_argument("--report", default="loadtest-realworld-report.md")
    ap.add_argument("--json", default="loadtest-realworld-report.json")
    a = ap.parse_args()
    scaled(a)
    if a.idle_window_s < 60:
        ap.error("--idle-window-s must be at least 60 (the smallest a project may set)")
    a.admin_token = "loadtest-" + uuid.uuid4().hex
    if a.reuse:
        fleet = json.loads(Path(a.manifest).read_text())
        master_key, password_key = fleet["master_key"], bytes.fromhex(fleet["password_key"])
        a.tenants, a.databases = len(fleet["sizes"]), sum(fleet["sizes"])
    else:
        from cryptography.fernet import Fernet

        master_key, password_key = Fernet.generate_key().decode(), os.urandom(32)
        print(f"seeding {a.tenants:,} tenants with {a.databases:,} databases ...", flush=True)
        fleet = seed_fleet(a, master_key, password_key)
        fleet.update(master_key=master_key, password_key=password_key.hex())
        Path(a.manifest).write_text(json.dumps(fleet))
        os.chmod(a.manifest, 0o600)  # it holds the run's master key and every tenant's token
        print(json.dumps(fleet["counts"]), flush=True)
    from .__main__ import _port

    work = Path(a.report).resolve().parent / "loadtest-realworld-data"
    work.mkdir(parents=True, exist_ok=True)
    heartbeat = work / "controller-heartbeat"
    heartbeat.unlink(missing_ok=True)
    port = _port()
    env = {**os.environ, "CP_HEARTBEAT_FILE": str(heartbeat), "CP_DATABASE_URL": a.db, "CP_MASTER_KEY": master_key,
           "CP_ADMIN_TOKEN": a.admin_token, "CP_HOST": "127.0.0.1", "CP_PORT": str(port), "CP_DATA_DIR": str(work),
           "CP_AUTO_MIGRATE": "0"}
    # nosemgrep: dangerous-subprocess-use-audit -- argument list, no shell: this Python starting the control plane for the load test
    api = subprocess.Popen([sys.executable, "-m", "control_plane", "serve"],
                           env={**env, "CP_CONTROLLER_INTERVAL": "0", "CP_WORKERS": str(a.workers)},
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    controller_log = open(work / "controller.log", "w")  # its slow-pass breakdowns (controller.SLOW_PASS_S)
    # nosemgrep: dangerous-subprocess-use-audit -- argument list, no shell: this Python starting the load test's fleet controller
    controller = subprocess.Popen([sys.executable, "-m", "loadtest.fleet_controller"], env=env,
                                  stdout=controller_log, stderr=subprocess.STDOUT)
    try:
        url = f"http://127.0.0.1:{port}"
        for _ in range(600):
            try:
                if httpx.get(url + "/healthz", timeout=1).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.2)
        deadline = time.time() + 600
        while not heartbeat.exists() and time.time() < deadline:  # the controller's cold first pass
            if controller.poll() is not None:  # it exited: say why now, not after a 10-minute wait
                break
            time.sleep(0.5)
        if not heartbeat.exists():
            controller_log.flush()
            tail = (work / "controller.log").read_text(errors="replace").splitlines()[-60:]
            state = f"exited with {controller.returncode}" if controller.poll() is not None else "still running"
            print(f"the controller never finished its first pass ({state}); the end of its log:", flush=True)
            print("\n".join("  " + line for line in tail) or "  (empty)", flush=True)
        print(f"running: {a.active_tenants:,} active tenants, up to {a.active_dbs:,} running databases, "
              f"{a.minutes:g} min ...", flush=True)
        world = World(a, fleet["sizes"], fleet["tenants"], password_key, a.db)
        gaps = asyncio.run(simulate(world, url, heartbeat))
    finally:
        for p in (api, controller):
            p.terminate()
        for p in (api, controller):
            try:
                p.wait(120)
            except subprocess.TimeoutExpired:
                p.kill()
        controller_log.close()
    lines, data, passed = report(a, world, fleet, gaps)
    Path(a.report).write_text("\n".join(lines))
    Path(a.json).write_text(json.dumps(data, indent=2))
    print("\n".join(lines))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
