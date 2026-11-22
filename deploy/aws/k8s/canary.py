"""A canary: management calls a customer makes, every few minutes, so the region's availability
(HA-01) is measured continuously during the staging burn-in, not only when someone uses it.

Each run signs up a throwaway developer, creates a project, reads it and its resources, connects to
its database through the connection layer, deletes the project and offboards the tenant. Exits
non-zero if anything a customer would notice fails, so a failed run is visible as a failed Job.
"""
import os
import sys
import time
import uuid

import httpx

URL = os.environ.get("CP_URL", "http://cp-control-plane:8080")


def main() -> int:
    c = httpx.Client(base_url=URL, timeout=15)
    key = lambda: {"Idempotency-Key": uuid.uuid4().hex}  # noqa: E731
    t0 = time.perf_counter()
    s = c.post("/v1/signup", json={"email": f"canary-{uuid.uuid4().hex[:10]}@canary.invalid", "name": "Canary"},
               headers=key())
    s.raise_for_status()
    h = {"Authorization": f"Bearer {s.json()['token']}"}
    tid, ws = s.json()["tenant"]["id"], s.json()["workspace"]["id"]
    for _ in range(60):
        if c.get(f"/v1/tenants/{tid}", headers=h).json()["state"] == "ready":
            break
        time.sleep(0.5)
    p = c.post("/v1/projects", json={"workspace_id": ws, "name": "canary"}, headers={**h, **key()})
    p.raise_for_status()
    pid, op = p.json()["project"]["id"], p.json()["operation"]["id"]
    for _ in range(120):
        state = c.get(f"/v1/operations/{op}", headers=h).json()["state"]
        if state in ("succeeded", "failed"):
            break
        time.sleep(0.5)
    if state != "succeeded":
        print(f"CANARY-FAIL project {pid}: operation {op} {state}")
        return 1
    c.get(f"/v1/projects/{pid}", headers=h).raise_for_status()
    res = c.get(f"/v1/projects/{pid}/resources", headers=h).json()["items"]
    ep = next(r for r in res if r["kind"] == "endpoint")
    cr = c.post(f"/v1/projects/{pid}/resources/{ep['id']}/credentials:reveal", headers=h).json()
    conn = c.post("/v1/dataplane/connect", json={"endpoint_id": ep["id"], "user": cr["user"],
                                                 "password": cr["password"]})
    if conn.status_code >= 500:
        print(f"CANARY-FAIL connect {conn.status_code} {conn.text[:200]}")
        return 1
    c.delete(f"/v1/projects/{pid}", headers={**h, **key()}).raise_for_status()
    # Leave nothing behind: the throwaway tenant is offboarded (TEN-05), so runs don't accumulate.
    c.post(f"/v1/tenants/{tid}:offboard", headers={**h, **key()}).raise_for_status()
    print(f"CANARY-OK {time.perf_counter() - t0:.2f}s project {pid}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except httpx.HTTPError as exc:
        print(f"CANARY-FAIL {exc.__class__.__name__}: {exc}")
        sys.exit(1)
