"""Seed, benchmark the controller, drive traffic, report, and check budgets.

    python -m loadtest --db postgresql+psycopg://postgres:postgres@localhost/cp_load \\
        --tenants 10000 --projects-per-tenant 10 --concurrency 8 --seconds 60 --report loadtest-report.md

Starts the API (CP_WORKERS processes, no controller) and a separate controller process against the
seeded store, as a deployment runs them, then drives traffic at the API. Exits non-zero when a
budget is missed, so CI can hold the line.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform as py_platform
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx

from .bench import bench
from .seed import seed
from .traffic import run as traffic


def _port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main() -> int:
    ap = argparse.ArgumentParser(prog="python -m loadtest")
    ap.add_argument("--db", required=True)
    ap.add_argument("--tenants", type=int, default=10000)
    ap.add_argument("--projects-per-tenant", type=int, default=10)
    ap.add_argument("--active-share", type=float, default=0.02)
    ap.add_argument("--concurrency", type=int, default=8)
    ap.add_argument("--seconds", type=float, default=60)
    ap.add_argument("--workers", type=int, default=max(1, (os.cpu_count() or 2) - 1))
    ap.add_argument("--report", default="loadtest-report.md")
    ap.add_argument("--json", default="loadtest-report.json")
    ap.add_argument("--budget-steady-pass-s", type=float, default=5.0)
    ap.add_argument("--budget-full-pass-s", type=float, default=60.0)
    ap.add_argument("--after-cold-pass", action="store_true",
                    help="drive traffic once the controller's cold first pass has finished. For machines "
                         "where the API and controller share too few CPUs (CI); a deployment runs them on "
                         "separate pods. The cold pass keeps its own budget.")
    a = ap.parse_args()
    from cryptography.fernet import Fernet

    key = Fernet.generate_key().decode()
    print(f"seeding {a.tenants * a.projects_per_tenant} projects ...", flush=True)
    seeded = seed(a.db, key, a.tenants, a.projects_per_tenant, a.active_share)
    print(json.dumps(seeded["counts"]), flush=True)
    print("benchmarking the controller ...", flush=True)
    ctl = bench(a.db, key, passes=4)
    work = Path(a.report).resolve().parent / "loadtest-data"
    port = _port()
    work.mkdir(parents=True, exist_ok=True)
    heartbeat = work / "controller-heartbeat"
    heartbeat.unlink(missing_ok=True)
    env = {**os.environ, "CP_HEARTBEAT_FILE": str(heartbeat), "CP_DATABASE_URL": a.db, "CP_MASTER_KEY": key, "CP_ADMIN_TOKEN": "loadtest",
           "CP_HOST": "127.0.0.1", "CP_PORT": str(port), "CP_DATA_DIR": str(work), "CP_AUTO_MIGRATE": "0"}
    # nosemgrep: dangerous-subprocess-use-audit -- argument list, no shell: this Python starting the control plane for the load test
    api = subprocess.Popen([sys.executable, "-m", "control_plane", "serve"],
                           env={**env, "CP_CONTROLLER_INTERVAL": "0", "CP_WORKERS": str(a.workers)},
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    # nosemgrep: dangerous-subprocess-use-audit -- argument list, no shell: this Python starting the control plane for the load test
    controller = subprocess.Popen([sys.executable, "-m", "control_plane", "controller"], env=env,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        url = f"http://127.0.0.1:{port}"
        for _ in range(300):
            try:
                if httpx.get(url + "/healthz", timeout=1).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.2)
        if a.after_cold_pass:
            # The controller touches its heartbeat file after each finished pass.
            deadline = time.time() + a.budget_full_pass_s * 2
            while not heartbeat.exists() and time.time() < deadline:
                time.sleep(0.5)
            print(f"controller's cold pass {'finished' if heartbeat.exists() else 'still running'}", flush=True)
        else:
            time.sleep(5)  # let the controller's cold first pass get going, as after a deploy
        print(f"driving traffic: {a.concurrency} clients for {a.seconds:.0f}s ...", flush=True)
        api_report = asyncio.run(traffic(url, seeded["tokens"], a.concurrency, a.seconds))
    finally:
        for p in (api, controller):
            p.terminate()
        for p in (api, controller):
            try:
                p.wait(120)  # a controller finishes the pass it is in before it stops
            except subprocess.TimeoutExpired:
                p.kill()
    total = ctl["total"]
    budgets = {
        "steady controller pass": (total["steady_s"], a.budget_steady_pass_s),
        "full controller pass": (total["first_s"], a.budget_full_pass_s),
        "read p99 (ms)": (api_report["read"]["p99_ms"], api_report["read"]["target_p99_ms"]),
        "change p99 (ms)": (api_report["change"]["p99_ms"], api_report["change"]["target_p99_ms"]),
        "server errors": (api_report["read"]["errors"] + api_report["change"]["errors"], 0),
    }
    ok = all(v is not None and v <= b for v, b in budgets.values())
    env_line = f"{os.cpu_count()} CPUs, Python {py_platform.python_version()}, {a.workers} API workers + 1 controller"
    lines = [
        "# Load test", "", f"- Scale: {seeded['counts']['projects']:,} projects, {seeded['counts']['tenants']:,} "
        f"tenants, {seeded['counts']['resources']:,} resources, {seeded['counts']['active_endpoints']:,} active "
        f"endpoints (seeded in {seeded['counts']['seconds']} s)", f"- Machine: {env_line}",
        f"- Traffic: {a.concurrency} concurrent clients for {a.seconds:.0f} s, as {len(seeded['tokens'])} tenants, "
        + ("after the controller's cold pass" if a.after_cold_pass else "starting during the controller's cold pass"),
        "",
        "## Budgets", "", "| Check | Measured | Budget | |", "|---|---|---|---|",
        *[f"| {k} | {v} | {b} | {'✅' if v is not None and v <= b else '❌'} |" for k, (v, b) in budgets.items()], "",
        "## API", "", "| Class | Requests/s | p50 ms | p95 ms | p99 ms | Errors | Throttled |", "|---|---|---|---|---|---|---|",
        *[f"| {k} | {api_report[k]['rate_per_s']} | {api_report[k]['p50_ms']} | {api_report[k]['p95_ms']} | "
          f"{api_report[k]['p99_ms']} | {api_report[k]['errors']} | {api_report[k]['throttled']} |" for k in ("read", "change")],
        "", "## Controller pass, by part (seconds)", "", "| Part | Full pass | Steady pass |", "|---|---|---|",
        *[f"| {k} | {v['first_s']} | {v['steady_s']} |" for k, v in ctl.items()], ""]
    Path(a.report).write_text("\n".join(lines))
    Path(a.json).write_text(json.dumps({"seed": seeded["counts"], "controller": ctl, "api": api_report,
                                        "budgets": {k: {"measured": v, "budget": b} for k, (v, b) in budgets.items()},
                                        "passed": ok}, indent=2))
    print("\n".join(lines))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
