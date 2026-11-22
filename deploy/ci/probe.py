"""A client of the control plane, run inside the cluster while it is upgraded and loses a zone
(HA-02). It behaves as the SDK does: every change carries an idempotency key, and a request that
fails to connect, or meets a 502/503/504, is retried with the same key. It records what a caller
experiences end to end, and at the end checks that every accepted operation completed.

Prints one line: PROBE-RESULT {json}.
"""
import json
import os
import time
import uuid

import httpx

URL = os.environ["CP_URL"]
ADMIN = os.environ["CP_ADMIN_TOKEN"]
DURATION = float(os.environ.get("DURATION", "150"))
RETRYABLE = {502, 503, 504}


def call(c, method, path, token, body=None, key=None):
    headers = {"Authorization": f"Bearer {token}"}
    if key:
        headers["Idempotency-Key"] = key
    start, tries = time.perf_counter(), 0
    while True:
        tries += 1
        try:
            r = c.request(method, URL + path, json=body, headers=headers, timeout=5)
            if r.status_code not in RETRYABLE:
                return r, (time.perf_counter() - start) * 1000, tries
        except httpx.TransportError:
            r = None
        if tries >= 8:
            return r, (time.perf_counter() - start) * 1000, tries
        time.sleep(min(0.1 * 2 ** tries, 1.0))


def pct(xs, q):
    xs = sorted(xs)
    return round(xs[min(len(xs) - 1, int(q * len(xs)))], 1) if xs else None


def main():
    c = httpx.Client()
    slug = "probe-" + uuid.uuid4().hex[:6]
    r, _, _ = call(c, "POST", "/v1/tenants", ADMIN, {"slug": slug, "name": slug, "home_region": "us-east-1",
                                                     "plan": "payg", "admin_email": f"ops@{slug}.example"},
                   key=uuid.uuid4().hex)
    r.raise_for_status()
    body = r.json()
    token, ws, tid = body["token"], body["workspace"]["id"], body["tenant"]["id"]
    while call(c, "GET", f"/v1/tenants/{tid}", token)[0].json().get("state") != "ready":
        time.sleep(0.5)
    out = {"read": [], "change": []}
    failures, retried, ops, projects, i = [], 0, [], [], 0
    deadline = time.time() + DURATION
    while time.time() < deadline:
        i += 1
        if i % 3:
            kind, (method, path, b, key) = "read", (("GET", "/v1/whoami", None, None) if i % 2 else
                                                    ("GET", "/v1/projects", None, None))
        else:
            kind = "change"
            if len(projects) < 40 and i % 2:
                method, path, b = "POST", "/v1/projects", {"workspace_id": ws, "name": f"p{len(projects)}"}
            elif projects:
                method, path, b = "PATCH", f"/v1/projects/{projects[i % len(projects)]}", {"idle_window_s": 600 + i}
            else:
                continue
            key = uuid.uuid4().hex
        r, ms, tries = call(c, method, path, token, b, key)
        retried += tries > 1
        if r is None or r.status_code >= 500:
            failures.append({"at": round(time.time(), 3), "path": path,
                             "status": None if r is None else r.status_code})
            continue
        if r.status_code >= 400 and r.status_code != 429:
            failures.append({"at": round(time.time(), 3), "path": path, "status": r.status_code,
                             "error": r.text[:200]})
            continue
        out[kind].append(ms)
        if method == "POST" and r.status_code in (200, 202):
            projects.append(r.json()["project"]["id"])
            ops.append(r.json()["operation"]["id"])
        time.sleep(0.05)
    # Every operation accepted during the upgrade and the zone loss must complete.
    lost, give_up = [], time.time() + 300
    pending = list(ops)
    while pending and time.time() < give_up:
        still = []
        for op in pending:
            r, _, _ = call(c, "GET", f"/v1/operations/{op}", token)
            state = r.json().get("state") if r is not None and r.status_code == 200 else None
            if state in ("failed", "cancelled"):
                lost.append({"operation": op, "state": state, "failure": r.json().get("failure")})
            elif state != "succeeded":
                still.append(op)
        pending = still
        time.sleep(2)
    lost += [{"operation": op, "state": "unfinished"} for op in pending]
    result = {"duration_s": DURATION, "requests": {k: len(v) for k, v in out.items()},
              "p50_ms": {k: pct(v, 0.5) for k, v in out.items()}, "p99_ms": {k: pct(v, 0.99) for k, v in out.items()},
              "max_ms": {k: round(max(v), 1) if v else None for k, v in out.items()}, "retried": retried,
              "failures": failures, "operations": len(ops), "lost_operations": lost}
    print("PROBE-RESULT " + json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
