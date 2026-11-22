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

    def wrap(obj, name, key):
        fn = getattr(obj, name)

        @functools.wraps(fn)
        def timed(*a, **kw):
            t = time.perf_counter()
            try:
                return fn(*a, **kw)
            finally:
                timings[key].append(time.perf_counter() - t)
        setattr(obj, name, timed)

    for p in PARTS:
        wrap(ctl, p, p)
    wrap(ctl.engine, "run_once", "engine")
    import control_plane.controller as cmod
    import control_plane.gateway as gmod

    real_sync = gmod.sync

    def timed_sync(platform):
        t = time.perf_counter()
        try:
            return real_sync(platform)
        finally:
            timings["gateway_sync"].append(time.perf_counter() - t)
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
            t = time.perf_counter()
            ctl.run_once()
            timings["total"].append(time.perf_counter() - t)
            timings["tenant_loop"].append(loop["t"])
    finally:
        gmod.sync, cmod.rebalance, cmod.cap_alerts = real_sync, real_rebalance, real_cap
        app.state.close()
    # The first pass does one-off work (allowances, PITR, schedules); report it and the steady state.
    return {k: {"first_s": round(v[0], 3), "steady_s": round(statistics.median(v[1:]), 3) if len(v) > 1 else None}
            for k, v in timings.items() if v}


def main() -> None:
    ap = argparse.ArgumentParser(prog="python -m loadtest.bench")
    ap.add_argument("--url", required=True)
    ap.add_argument("--master-key", required=True)
    ap.add_argument("--passes", type=int, default=3)
    a = ap.parse_args()
    print(json.dumps(bench(a.url, a.master_key, a.passes), indent=2))


if __name__ == "__main__":
    main()
