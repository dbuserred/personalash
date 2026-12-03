"""The sandbox workers, end to end (deploy.sh sandbox-check; docs/strata.md, "Sandbox workers").

Runs inside an API pod (`kubectl exec -i ... -- python - [gvisor|runc|any]`), with the API's own
environment: CP_SANDBOX_URL, its token, and the data volume at CP_DATA_DIR. It
  1. asks every worker's /healthz through the Service: ready, and on the runtime expected
     (gvisor: the kernel the worker sees is gVisor's);
  2. checks a worker refuses a job without the token (401);
  3. makes a throwaway session file on the data volume, as the analytics adapter does, then runs
     the API's own code on it (strata.analytics._run): a query that writes a table, an import from
     a CSV next to the session, and a read back. Each runs on a worker (never here: with
     CP_SANDBOX_URL set the API has no local path), so the volume is shared and the worker's
     answers are the API's;
  4. removes the session's folder, whatever happened.

The last line is always `SANDBOX-CHECK <json>`; the exit code is 0 only if every step passed.
Nothing secret is printed: the token stays in the environment.
"""
from __future__ import annotations

import json
import os
import secrets
import shutil
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path


def _get(url: str, token: str | None = None, body: bytes | None = None) -> tuple[int, dict]:
    req = urllib.request.Request(url, data=body, method="POST" if body is not None else "GET")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if body is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except ValueError:
            return e.code, {}


def main(expect: str) -> dict:
    out: dict = {"expect": expect}
    base = os.environ.get("CP_SANDBOX_URL", "").rstrip("/")
    if not base:
        raise SystemExit("CP_SANDBOX_URL is not set in this API pod: is sandbox.enabled on?")
    out["url"] = base

    # 1. health and runtime (a few tries: each lands on one worker behind the Service)
    seen = {}
    for _ in range(12):
        status, h = _get(f"{base}/healthz")
        if status == 200 and h.get("ok"):
            seen[h.get("runtime")] = h
        time.sleep(0.25)
    out["runtimes"] = sorted(k for k in seen if k)
    if not seen:
        raise AssertionError("no worker answered /healthz as ready")
    if expect != "any" and set(seen) != {expect}:
        raise AssertionError(f"workers run on {sorted(seen)}, expected {expect}")
    any_h = next(iter(seen.values()))
    out["slots"], out["dbt_isolation"] = any_h.get("slots"), any_h.get("dbt_isolation")

    # 2. no token, no job
    status, _ = _get(f"{base}/v1/analytics", None, b"{}")
    if status != 401:
        raise AssertionError(f"a job without the token got HTTP {status}, not 401")
    out["unauthenticated"] = 401

    # 3. the API's own code, on a throwaway session on the shared volume
    import duckdb

    from control_plane import sandbox
    from control_plane.strata import analytics as A

    assert sandbox.enabled()
    tenant, session = f"zzc_{secrets.token_hex(10)}", f"zzs_{secrets.token_hex(10)}"
    folder = Path(os.environ.get("CP_DATA_DIR", "/data")) / "analytics" / tenant
    path = folder / f"{session}.duckdb"
    try:
        folder.mkdir(parents=True, mode=0o700)
        con = duckdb.connect(str(path))
        con.execute("CREATE TABLE _control_plane (key VARCHAR PRIMARY KEY, value VARCHAR)")
        con.execute("CHECKPOINT")
        con.close()
        t0 = time.perf_counter()
        r = A._run(path, "query", "CREATE TABLE t AS SELECT range AS i FROM range(100000)")
        r = A._run(path, "query", "SELECT sum(i) AS s, count(*) AS n FROM t")
        if r.get("rows") != [[4999950000, 100000]]:
            raise AssertionError(f"query: unexpected answer {r.get('rows')}")
        out["query_ms"] = round((time.perf_counter() - t0) * 1000)
        csv = folder / f"{session}.duckdb.import-check.csv"
        csv.write_text("id,name\n1,a\n2,b\n3,\n")
        try:
            r = A._run(path, "import", json.dumps({"table": "people", "csv": str(csv),
                                                   "columns": [["id", "INTEGER"], ["name", "VARCHAR"]],
                                                   "limit": 1000}))
        finally:
            csv.unlink(missing_ok=True)
        if r.get("rows") != 3:
            raise AssertionError(f"import: unexpected answer {r}")
        r = A._run(path, "read", "SELECT count(*) FROM people WHERE name IS NOT NULL")
        if r.get("rows") != [[2]]:
            raise AssertionError(f"read: unexpected answer {r.get('rows')}")
        out["session_rw"] = "ok"
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    return out


if __name__ == "__main__":
    expect = (sys.argv[1] if len(sys.argv) > 1 else "any").lower()
    try:
        result, code = main(expect), 0
        result["passed"] = True
    except Exception as exc:  # noqa: BLE001 - reported, then a non-zero exit
        result, code = {"expect": expect, "passed": False, "error": f"{type(exc).__name__}: {exc}"[:500]}, 1
    print("SANDBOX-CHECK " + json.dumps(result, sort_keys=True), flush=True)
    sys.exit(code)
