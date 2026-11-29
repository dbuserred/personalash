"""Time a controller pass, part by part, against a seeded store.

    python -m loadtest.bench --url postgresql+psycopg://... --master-key ... [--passes 3]

The controller's sweeps run every pass (default every second), so their cost at scale bounds how
quickly idle suspension, metering, backups and key checks keep up.
"""
from __future__ import annotations

import argparse
import functools
import json
import statistics
import time

from control_plane import create_app
from control_plane.config import Settings

PARTS = ("dispatch_events", "run_schedules", "_meter_and_renew", "_idle", "_expire", "_pitr", "_backups",
         "_prune_backups", "_retention", "_keys", "_deliver", "_ship")


def bench(url: str, master_key: str, passes: int = 3, **settings_kw) -> dict:
    settings = Settings(database_url=url, admin_token="bench", master_key=master_key, controller_interval=0,
                        **settings_kw)
    app = create_app(settings)
    ctl = app.state.controller
    timings: dict[str, list[float]] = {p: [] for p in PARTS}
    timings.update({"engine": [], "gateway_sync": [], "tenant_loop": [], "total": []})
    # Queries per part: each is a round trip to the store, about 1 ms on RDS against about 0.1 ms
    # on a local Postgres, so a part with many runs far slower in a deployment than here.
    queries: dict[str, list[int]] = {k: [] for k in timings}
    counter = {"n": 0}
    from sqlalchemy import event

    store_engine = app.state.platform.sessions.kw["bind"]

    @event.listens_for(store_engine, "before_cursor_execute")
    def _count(*_a, **_kw):
        counter["n"] += 1

    def wrap(obj, name, key):
        fn = getattr(obj, name)

        @functools.wraps(fn)
        def timed(*a, **kw):
            t, q = time.perf_counter(), counter["n"]
            try:
                return fn(*a, **kw)
            finally:
                timings[key].append(time.perf_counter() - t)
                queries[key].append(counter["n"] - q)
        setattr(obj, name, timed)

    for p in PARTS:
        wrap(ctl, p, p)
    wrap(ctl.engine, "run_once", "engine")
    import control_plane.controller as cmod
    import control_plane.gateway as gmod

    real_sync = gmod.sync

    def timed_sync(platform):
        t, q = time.perf_counter(), counter["n"]
        try:
            return real_sync(platform)
        finally:
            timings["gateway_sync"].append(time.perf_counter() - t)
            queries["gateway_sync"].append(counter["n"] - q)
    gmod.sync = timed_sync
    real_rebalance, real_cap = cmod.rebalance, cmod.cap_alerts
    loop = {"t": 0.0}

    def r(*a, **kw):
        t = time.perf_counter()
        try:
            return real_rebalance(*a, **kw)
        finally:
            loop["t"] += time.perf_counter() - t

    def c(*a, **kw):
        t = time.perf_counter()
        try:
            return real_cap(*a, **kw)
        finally:
            loop["t"] += time.perf_counter() - t
    cmod.rebalance, cmod.cap_alerts = r, c
    try:
        for _ in range(passes):
            loop["t"] = 0.0
            t, q = time.perf_counter(), counter["n"]
            ctl.run_once()
            timings["total"].append(time.perf_counter() - t)
            queries["total"].append(counter["n"] - q)
            timings["tenant_loop"].append(loop["t"])
    finally:
        gmod.sync, cmod.rebalance, cmod.cap_alerts = real_sync, real_rebalance, real_cap
        app.state.close()
    # The first pass does one-off work (allowances, PITR, schedules); report it and the steady state.
    out = {}
    for k, v in timings.items():
        if not v:
            continue
        q = queries.get(k) or []
        out[k] = {"first_s": round(v[0], 3), "steady_s": round(statistics.median(v[1:]), 3) if len(v) > 1 else None,
                  "first_queries": q[0] if q else None,
                  "steady_queries": int(statistics.median(q[1:])) if len(q) > 1 else None}
    return out


def main() -> None:
    ap = argparse.ArgumentParser(prog="python -m loadtest.bench")
    ap.add_argument("--url", required=True)
    ap.add_argument("--master-key", required=True)
    ap.add_argument("--passes", type=int, default=3)
    a = ap.parse_args()
    print(json.dumps(bench(a.url, a.master_key, a.passes), indent=2))


if __name__ == "__main__":
    main()
