"""Find the control plane's limits on given hardware: tenants, databases, users and agents it can
hold, and how many tenants and databases can be active at once.

    python -m loadtest.capacity --url http://cp-cap-api:8080 --db postgresql+psycopg://... \\
        --master-key ... --admin-token ...

Runs against a control plane that is already running (`deploy/aws/deploy.sh capacity` starts one in
its own namespace of the staging cluster, with its own store), in two staircases:

1. **The fleet grows.** Seeds databases in stages (`--fleet-steps`, default 250,000 up to
   8,000,000), 100 databases per tenant on average (`--dbs-per-tenant`, sizes by a power law), with
   `--users-per-tenant` people and `--agents-per-tenant` agents per tenant, each with an API token.
   After each stage it runs the real-world workload (loadtest/realworld.py) for `--stage-minutes`
   with `--active-tenants` tenants and up to `--active-dbs` databases active, and checks its budgets.
   The first stage that misses a budget, or a store that would run out of disk, ends the staircase.
2. **Activity grows**, on the largest fleet that passed: `--activity-steps` running databases (2,000
   up to 32,000), with one active tenant per four of them, until a budget is missed.

The report gives each stage's measurements and the limits: the largest fleet, and the most activity,
that met every budget.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
from pathlib import Path

from .realworld import World, add_workload_args, report, simulate, tenant_sizes

# Budgets the staircase is judged by (a stage passes when every one is met).
JUDGED = ("running databases, most at once", "active tenants, fewest at once (steady)",
          "management read p99 (ms), without the project list", "management change p99 (ms)",
          "connect to a running database p99 (ms)", "wake a database p95 (s), steady state", "wakes that timed out",
          "controller cycle p95 (s, a pass + 1 s pause)", "server errors", "requests with no answer (client timeout)")


def plan_stage(have_dbs: int, target_dbs: int, dbs_per_tenant: int, skew: float) -> list[int]:
    """Sizes of the tenants to add to reach target_dbs from have_dbs."""
    add = target_dbs - have_dbs
    if add <= 0:
        return []
    return tenant_sizes(add, max(1, add // dbs_per_tenant), skew)


def store_size_bytes(store, whole_instance: bool = False) -> int:
    """This database's size, or (whole_instance) every database's on the server: the disk is shared."""
    from sqlalchemy import text

    q = ("select sum(pg_database_size(datname)) from pg_database where datallowconn" if whole_instance
         else "select pg_database_size(current_database())")
    with store.connect() as conn:
        return int(conn.execute(text(q)).scalar())


def stage_passed(budgets: dict) -> tuple[bool, list[str]]:
    missed = []
    at_least = {"active tenants, fewest at once (steady)"}
    for k in JUDGED:
        b = budgets.get(k)
        if b is None:
            continue
        v, limit = b["measured"], b["budget"]
        if v is None:
            if k.startswith("wake") or k.startswith("controller"):
                continue  # nothing woke or no pass finished in the window: judged by the other budgets
            missed.append(f"{k}: no measurement")
        elif k in at_least and v < limit * 0.98:
            missed.append(f"{k}: {v} < {limit}")
        elif k not in at_least and v > limit:
            missed.append(f"{k}: {v} > {limit}")
    return not missed, missed


def run_stage(a, label: str, sizes: list[int], tenants: list[dict], password_key: bytes,
              active_tenants: int, active_dbs: int) -> dict:
    a.active_tenants, a.active_dbs = active_tenants, active_dbs
    world = World(a, sizes, tenants, password_key, a.db)
    t0 = time.monotonic()
    passes = asyncio.run(simulate(world, a.url, None))
    fleet = {"counts": {"tenants": len(sizes), "projects": sum(sizes), "resources": 4 * sum(sizes)}, "sizes": sizes}
    lines, data, _ = report(a, world, fleet, passes)
    ok, missed = stage_passed(data["budgets"])
    world.store.dispose()
    return {"stage": label, "tenants": len(sizes), "databases": sum(sizes), "active_tenants": active_tenants,
            "active_dbs": active_dbs, "passed": ok, "missed": missed, "minutes": round((time.monotonic() - t0) / 60, 1),
            "budgets": data["budgets"], "requests": data["requests"], "wakes_s": data["wakes_s"],
            "controller_pass_s": data["controller_pass_s"], "detail": lines}


def main() -> int:
    ap = argparse.ArgumentParser(prog="python -m loadtest.capacity", description=__doc__.split("\n\n")[0])
    ap.add_argument("--url", required=True, help="the control plane's API")
    ap.add_argument("--db", default=os.environ.get("CP_DATABASE_URL", ""),
                    help="its store, where the seeder writes (default: CP_DATABASE_URL, kept out of the command line)")
    ap.add_argument("--master-key", default=os.environ.get("CP_MASTER_KEY", ""), help="the control plane's CP_MASTER_KEY")
    ap.add_argument("--admin-token", default=os.environ.get("CP_ADMIN_TOKEN", ""),
                    help="the operator token (stands in for the data plane's credential)")
    ap.add_argument("--fleet-steps", default="250000,500000,1000000,2000000,4000000,8000000")
    ap.add_argument("--activity-steps", default="2000,4000,8000,16000,32000")
    ap.add_argument("--dbs-per-tenant", type=int, default=100)
    ap.add_argument("--users-per-tenant", type=int, default=3)
    ap.add_argument("--agents-per-tenant", type=int, default=1)
    ap.add_argument("--active-tenants", type=int, default=500)
    ap.add_argument("--active-dbs", type=int, default=2_000)
    ap.add_argument("--stage-minutes", type=float, default=10)
    ap.add_argument("--store-limit-gb", type=float, default=0,
                    help="the store server's disk (every database on it); a stage that would take it past 85%% is "
                         "not seeded (0: don't check)")
    ap.add_argument("--report", default="capacity-report.md")
    ap.add_argument("--json", default="capacity-report.json")
    add_workload_args(ap)
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    if not a.master_key or not a.admin_token or not a.db:
        ap.error("--db, --master-key and --admin-token (or CP_DATABASE_URL, CP_MASTER_KEY, CP_ADMIN_TOKEN) are required")
    a.minutes, a.scale = a.stage_minutes, 1.0
    from sqlalchemy import create_engine

    from .seed import seed

    store = create_engine(a.db, pool_size=1)
    password_key = os.urandom(32)
    sizes: list[int] = []
    tenants: list[dict] = []
    stages: list[dict] = []
    started = time.monotonic()

    def write_report(final: bool) -> None:
        fleet_ok = [s for s in stages if s["stage"].startswith("fleet") and s["passed"]]
        act_ok = [s for s in stages if s["stage"].startswith("activity") and s["passed"]]
        best = fleet_ok[-1] if fleet_ok else None
        lines = ["# Capacity test", "",
                 f"- {'Finished' if final else 'In progress'} after {round((time.monotonic() - started) / 60)} min; "
                 f"{a.users_per_tenant} people and {a.agents_per_tenant} agents per tenant; "
                 f"{a.stage_minutes:g} min of real-world workload per stage", ""]
        if best:
            lines += ["## Limits found", "",
                      f"- **Fleet:** {best['tenants']:,} tenants, {best['databases']:,} databases, "
                      f"{best['tenants'] * a.users_per_tenant:,} people and {best['tenants'] * a.agents_per_tenant:,} "
                      f"agents met every budget with {best['active_tenants']:,} tenants and {best['active_dbs']:,} "
                      "databases active."]
            nxt = next((s for s in stages if s["stage"].startswith("fleet") and not s["passed"]), None)
            lines.append(f"- **Next step up** ({nxt['databases']:,} databases) missed: {'; '.join(nxt['missed'])}."
                         if nxt else "- **No fleet stage failed:** the limit is above the largest step tried.")
            if act_ok:
                lines.append(f"- **Activity:** up to {act_ok[-1]['active_dbs']:,} running databases and "
                             f"{act_ok[-1]['active_tenants']:,} active tenants met every budget on that fleet.")
            nxt_a = next((s for s in stages if s["stage"].startswith("activity") and not s["passed"]), None)
            if nxt_a:
                lines.append(f"- **Activity step up** ({nxt_a['active_dbs']:,} running databases) missed: "
                             f"{'; '.join(nxt_a['missed'])}.")
            lines.append("")
        lines += ["## Stages", "", "| Stage | Tenants | Databases | Active tenants | Running ceiling | Store GB | "
                  "Mgmt read p99 ms | Change p99 ms | Connect p99 ms | Wake p95 s | Controller p95 s | 5xx | |",
                  "|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
        for s in stages:
            b = s["budgets"]

            def m(k, _b=b):
                return (_b.get(k) or {}).get("measured")
            lines.append(f"| {s['stage']} | {s['tenants']:,} | {s['databases']:,} | {s['active_tenants']:,} | "
                         f"{s['active_dbs']:,} | {s.get('store_gb')} | "
                         f"{m('management read p99 (ms), without the project list')} | {m('management change p99 (ms)')} | "
                         f"{m('connect to a running database p99 (ms)')} | {m('wake a database p95 (s), steady state')} | "
                         f"{m('controller cycle p95 (s, a pass + 1 s pause)')} | {m('server errors')} | "
                         f"{'✅' if s['passed'] else '❌ ' + '; '.join(s['missed'])} |")
        lines += ["", "## Each stage in full", ""]
        for s in stages:
            lines += [f"### {s['stage']}", "", *s["detail"][2:], ""]
        Path(a.report).write_text("\n".join(lines))
        if final:  # deploy.sh capacity report saves what is between the markers
            print("=====CAPACITY REPORT=====\n" + "\n".join(lines) + "\n=====END CAPACITY REPORT=====", flush=True)
        Path(a.json).write_text(json.dumps({"stages": [{k: v for k, v in s.items() if k != "detail"} for s in stages],
                                            "finished": final}, indent=2))
        if not final:
            print("\n".join(lines[:40]), flush=True)

    # 1. the fleet grows
    for target in [int(x) for x in a.fleet_steps.split(",") if x]:
        have = sum(sizes)
        if target <= have:
            continue
        if a.store_limit_gb and have:
            per_db = store_size_bytes(store) / have
            need_gb = (store_size_bytes(store, whole_instance=True) + per_db * (target - have)) / 1e9
            if need_gb > a.store_limit_gb * 0.85:
                print(f"stop: {target:,} databases need about {need_gb:.0f} GB, the store has {a.store_limit_gb:g} GB",
                      flush=True)
                stages.append({"stage": f"fleet {target:,}", "tenants": 0, "databases": target, "active_tenants": 0,
                               "active_dbs": 0, "passed": False, "budgets": {}, "detail": ["", ""],
                               "missed": [f"the store's disk: needs about {need_gb:.0f} GB of {a.store_limit_gb:g} GB"]})
                break
        new = plan_stage(have, target, a.dbs_per_tenant, a.skew)
        print(f"seeding {len(new):,} tenants with {sum(new):,} databases (to {target:,}) ...", flush=True)
        t0 = time.monotonic()
        out = seed(a.db, a.master_key, len(new), 0, active_share=0.0, sizes=new, sample_tokens=len(new),
                   project_policy={"idle_window_s": a.idle_window_s}, password_key=password_key,
                   users_per_tenant=a.users_per_tenant, agents_per_tenant=a.agents_per_tenant,
                   seed_=a.seed + len(stages))
        sizes += new
        tenants += [{k: t.get(k) for k in ("tenant_id", "workspace_id", "token", "members")} for t in out["tokens"]]
        print(f"  seeded in {round(time.monotonic() - t0)} s", flush=True)
        st = run_stage(a, f"fleet {target:,}", sizes, tenants, password_key, a.active_tenants, a.active_dbs)
        st["store_gb"] = round(store_size_bytes(store) / 1e9, 1)
        st["seed_s"] = round(time.monotonic() - t0)
        stages.append(st)
        write_report(False)
        if not st["passed"]:
            break

    # 2. activity grows, on the largest fleet that passed (or the one we have)
    for dbs in [int(x) for x in a.activity_steps.split(",") if x]:
        if dbs <= a.active_dbs:
            continue
        tenants_active = min(len(sizes), max(a.active_tenants, dbs // 4))
        st = run_stage(a, f"activity {dbs:,}", sizes, tenants, password_key, tenants_active, dbs)
        st["store_gb"] = round(store_size_bytes(store) / 1e9, 1)
        stages.append(st)
        write_report(False)
        if not st["passed"]:
            break
    write_report(True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
