"""Drive management traffic at a running control plane and compare latency with the targets.

    python -m loadtest.traffic --url http://localhost:8080 --tokens loadtest-tokens.json \\
        --concurrency 64 --seconds 60

Each virtual client acts as one of the seeded tenants: mostly reads of its projects and
resources, some changes (idempotent project creates, policy updates, suspends). Latencies are
grouped by the SLI function class (HA-01) and checked against the published targets: p99 750 ms
for reads, 500 ms for change acknowledgement.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import random
import statistics
import time
import uuid

import httpx

READ_TARGET_MS, CHANGE_TARGET_MS = 750.0, 500.0


def pct(xs: list[float], q: float) -> float | None:
    if not xs:
        return None
    xs = sorted(xs)
    return round(xs[min(len(xs) - 1, int(q * len(xs)))], 2)


async def client_loop(http: httpx.AsyncClient, t: dict, deadline: float, out: dict, rng: random.Random,
                      change_share: float) -> None:
    h = {"Authorization": f"Bearer {t['token']}", "X-Client": "sdk"}
    while time.perf_counter() < deadline:
        pid = rng.choice(t["projects"]) if t["projects"] else None
        roll = rng.random()
        if roll < change_share:
            kind = "change"
            choice = rng.random()
            if choice < 0.4:
                req = ("POST", "/v1/projects", {"workspace_id": t["workspace_id"], "name": f"lt-{uuid.uuid4().hex[:10]}"})
            elif choice < 0.8 and pid:
                req = ("PATCH", f"/v1/projects/{pid}", {"idle_window_s": rng.choice([300, 600, 900])})
            else:
                req = ("POST", f"/v1/projects/{pid}:suspend", None)
            headers = {**h, "Idempotency-Key": uuid.uuid4().hex}
        else:
            kind = "read"
            req = rng.choice([("GET", f"/v1/projects/{pid}", None), ("GET", f"/v1/projects/{pid}/resources", None),
                              ("GET", "/v1/projects", None), ("GET", f"/v1/projects/{pid}/health", None)])
            headers = h
        method, path, body = req
        start = time.perf_counter()
        try:
            r = await http.request(method, path, json=body, headers=headers)
            status = r.status_code
        except httpx.HTTPError:
            status = 599
        ms = (time.perf_counter() - start) * 1000
        bucket = out[kind]
        if status == 429:
            bucket["throttled"] += 1
        elif status >= 500:
            bucket["errors"] += 1
        else:
            bucket["latencies"].append(ms)
            if status >= 400:
                bucket["client_errors"] += 1


async def run(url: str, tokens: list[dict], concurrency: int, seconds: float, change_share: float = 0.2,
              seed: int = 1) -> dict:
    rng = random.Random(seed)
    out = {k: {"latencies": [], "errors": 0, "throttled": 0, "client_errors": 0} for k in ("read", "change")}
    limits = httpx.Limits(max_connections=concurrency, max_keepalive_connections=concurrency)
    async with httpx.AsyncClient(base_url=url, timeout=30, limits=limits) as http:
        deadline = time.perf_counter() + seconds
        await asyncio.gather(*(client_loop(http, tokens[i % len(tokens)], deadline, out, random.Random(rng.random()),
                                           change_share) for i in range(concurrency)))
    report = {"concurrency": concurrency, "seconds": seconds}
    for kind, target in (("read", READ_TARGET_MS), ("change", CHANGE_TARGET_MS)):
        lat = out[kind]["latencies"]
        n = len(lat) + out[kind]["errors"]
        report[kind] = {"requests": n + out[kind]["throttled"], "rate_per_s": round((n + out[kind]["throttled"]) / seconds, 1),
                        "p50_ms": pct(lat, 0.5), "p95_ms": pct(lat, 0.95), "p99_ms": pct(lat, 0.99),
                        "mean_ms": round(statistics.fmean(lat), 2) if lat else None, "errors": out[kind]["errors"],
                        "throttled": out[kind]["throttled"], "client_errors": out[kind]["client_errors"],
                        "target_p99_ms": target,
                        "meets_target": bool(lat) and pct(lat, 0.99) <= target and out[kind]["errors"] == 0}
    return report


def main() -> None:
    ap = argparse.ArgumentParser(prog="python -m loadtest.traffic")
    ap.add_argument("--url", required=True)
    ap.add_argument("--tokens", required=True)
    ap.add_argument("--concurrency", type=int, default=64)
    ap.add_argument("--seconds", type=float, default=60)
    ap.add_argument("--change-share", type=float, default=0.2)
    a = ap.parse_args()
    with open(a.tokens) as f:
        tokens = json.load(f)
    print(json.dumps(asyncio.run(run(a.url, tokens, a.concurrency, a.seconds, a.change_share)), indent=2))


if __name__ == "__main__":
    main()
