"""Seed a control-plane store at scale, fast, by bulk insert.

    python -m loadtest.seed --url postgresql+psycopg://... --tenants 10000 --projects-per-tenant 10

Each project is what project creation leaves behind: Mercury service, database, main branch and
main-rw endpoint (suspended, as idle projects are under scale to zero), the endpoint's password
secret, and a recent automatic backup record. A fraction of endpoints are active. Every tenant gets
an owner with an API token; tokens for a sample are written to --tokens for the traffic runner.

Rows are built from the models' own columns, so the schema stays the migrations' schema.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import random
import time
from datetime import timedelta

from sqlalchemy import insert

from control_plane import clock, migrate
from control_plane.crypto import Vault, new_api_token, new_publishable_key
from control_plane.db import make_engine, new_id
from control_plane.models import (Backup, Credential, Principal, Project, Resource, RoleBinding, Secret, Tenant,
                                  Workspace)
from control_plane.workflows import uniq_key

CHUNK = 5000


def _flush(conn, model, rows: list) -> None:
    for i in range(0, len(rows), CHUNK):
        conn.execute(insert(model), rows[i:i + CHUNK])
    rows.clear()


def endpoint_password(password_key: bytes, endpoint_id: str) -> str:
    """A seeded endpoint's password, derived so a load generator can connect to any of a million
    endpoints without the seeder handing it a million secrets."""
    return hmac.new(password_key, endpoint_id.encode(), hashlib.sha256).hexdigest()[:32]


def seed(url: str, master_key: str, tenants: int, per_tenant: int, active_share: float = 0.02,
         region: str = "us-east-1", plan: str = "payg", sample_tokens: int = 200, cells: int = 4,
         seed_: int = 1, sizes: list[int] | None = None, project_policy: dict | None = None,
         password_key: bytes | None = None, progress=None, users_per_tenant: int = 0,
         agents_per_tenant: int = 0) -> dict:
    """`sizes`, when given, is the number of projects of each tenant (one entry per tenant) instead of
    `per_tenant` for all. `password_key` derives each endpoint's password (endpoint_password)."""
    rng = random.Random(seed_)
    if sizes is not None and len(sizes) != tenants:
        raise ValueError("sizes needs one entry per tenant")
    engine = make_engine(url)
    migrate.upgrade(engine)
    from control_plane.plans import get_plan

    vault = Vault(master_key)
    now = clock.now()
    pitr = get_plan(plan).pitr_window_s > 0
    t0 = time.perf_counter()
    rows: dict = {m: [] for m in (Tenant, Workspace, Principal, Credential, RoleBinding, Project, Resource, Secret,
                                  Backup)}
    tokens, counts = [], {"tenants": 0, "projects": 0, "resources": 0, "active_endpoints": 0, "users": 0, "agents": 0}
    base = dict(created_at=now, updated_at=now)
    with engine.begin() as conn:
        for ti in range(tenants):
            tid, uid, wid = new_id("tnt"), new_id("usr"), new_id("wsp")
            rows[Tenant].append(dict(id=tid, slug=f"load-{ti:06d}-{tid[-6:]}", name=f"Load tenant {ti}",
                                     home_region=region, plan=plan, paid_opt_in=True, state="ready",
                                     state_changed_at=now, verified=True, policy={"allowed_regions": [region]},
                                     onboarding_checks={}, cell=f"cell-{ti % cells + 1}", **base))
            rows[Principal].append(dict(id=uid, tenant_id=tid, kind="user", name=f"owner {ti}",
                                        email=f"owner{ti}@load.example", status="active", auth_source="email", **base))
            plaintext, prefix, digest = new_api_token()
            rows[Credential].append(dict(id=new_id("cred"), principal_id=uid, tenant_id=tid, name="load",
                                         prefix=prefix, secret_hash=digest, **base))
            if len(tokens) < sample_tokens:
                tokens.append({"tenant_id": tid, "workspace_id": wid, "token": plaintext, "projects": []})
            rows[Workspace].append(dict(id=wid, tenant_id=tid, name="default", owner_id=uid, is_default=True, **base))
            for scope_type, scope_id in (("tenant", tid), ("workspace", wid)):
                rows[RoleBinding].append(dict(id=new_id("rb"), tenant_id=tid, principal_id=uid, scope_type=scope_type,
                                              scope_id=scope_id, role="owner", **base))
            # More people (editors of the tenant) and agents (workload identities, editors of the
            # workspace), each with an API token, as a team using the platform has.
            for kind, n in (("user", users_per_tenant), ("agent", agents_per_tenant)):
                for k in range(n):
                    mid = new_id("usr" if kind == "user" else "agt")
                    rows[Principal].append(dict(id=mid, tenant_id=tid, kind=kind, name=f"{kind} {k} of {ti}",
                                                email=f"{kind}{k}.t{ti}@load.example" if kind == "user" else None,
                                                status="active", auth_source="email" if kind == "user" else "token",
                                                **base))
                    plaintext_m, prefix_m, digest_m = new_api_token()
                    rows[Credential].append(dict(id=new_id("cred"), principal_id=mid, tenant_id=tid, name="load",
                                                 prefix=prefix_m, secret_hash=digest_m, **base))
                    scope = ("tenant", tid) if kind == "user" else ("workspace", wid)
                    rows[RoleBinding].append(dict(id=new_id("rb"), tenant_id=tid, principal_id=mid, scope_type=scope[0],
                                                  scope_id=scope[1], role="editor", **base))
                    if tokens and tokens[-1]["tenant_id"] == tid:
                        tokens[-1].setdefault("members", []).append(plaintext_m)
                    counts["users" if kind == "user" else "agents"] += 1
            for pi in range(per_tenant if sizes is None else sizes[ti]):
                pid = new_id("prj")
                rows[Project].append(dict(id=pid, tenant_id=tid, workspace_id=wid, name=f"p{pi}", region=region,
                                          isolation="shared", state="ready", state_changed_at=now,
                                          publishable_key=new_publishable_key(), regulated=False,
                                          policy=dict(project_policy or {}),
                                          uniq_key=f"p{pi}", template={}, **base))
                if tokens and tokens[-1]["tenant_id"] == tid:
                    tokens[-1]["projects"].append(pid)
                common = dict(tenant_id=tid, workspace_id=wid, project_id=pid, service="mercury", region=region,
                              isolation="shared", state="ready", state_changed_at=now, observed_at=now,
                              generation=1, observed_generation=1, placement={}, adapter_version="16.0-cp1",
                              current_cu=0.0, reserved_cu_s=0.0, outputs={}, observed={}, **base)
                svc, dbr, br, ep = (new_id("res") for _ in range(4))
                rows[Resource] += [
                    dict(id=svc, parent_id=None, kind="service", name="mercury", spec={},
                         uniq_key=uniq_key(pid, None, "service", "mercury"), **common),
                    dict(id=dbr, parent_id=svc, kind="database", name="main", spec={},
                         uniq_key=uniq_key(pid, svc, "database", "main"), **common),
                    dict(id=br, parent_id=dbr, kind="branch", name="main", spec={},
                         uniq_key=uniq_key(pid, dbr, "branch", "main"),
                         # paid plans journal for point-in-time restore from creation (DAT-02)
                         **{**common, "observed": {"size_bytes": 8192, "database": f"b_{br[4:]}",
                                                   **({"pitr_since": now.isoformat()} if pitr else {})}}),
                ]
                sec = new_id("sec")
                pw = endpoint_password(password_key, ep) if password_key else new_id("pw")
                rows[Secret].append(dict(id=sec, tenant_id=tid, project_id=pid, region=region, name=f"{ep}/password",
                                         version=1, value_enc=vault.encrypt_str(pw), **base))
                active = rng.random() < active_share
                counts["active_endpoints"] += active
                rows[Resource].append(dict(
                    id=ep, parent_id=br, kind="endpoint", name="main-rw",
                    spec={"mode": "read_write", "min_cu": 0, "max_cu": 1, "suspend_when_idle": True},
                    uniq_key=uniq_key(pid, br, "endpoint", "main-rw"),
                    **{**common, "state": "ready" if active else "suspended", "current_cu": 1.0 if active else 0.0,
                       "state_reason": None if active else "idle; the next connection resumes it",
                       "last_activity_at": now, "metered_until": now if active else None,
                       "outputs": {"user": f"e_{ep[4:]}", "host": f"ep-{ep[4:]}.{region}.mercury.cp.internal",
                                   "secret_refs": {"password": f"secret://{region}/{tid}/{sec}#v1"}}}))
                rows[Backup].append(dict(id=new_id("bkp"), tenant_id=tid, workspace_id=wid, project_id=pid,
                                         resource_id=br, service="mercury", kind="automatic", state="ready",
                                         region=region, size_bytes=8192, encrypted=True,
                                         artifact={"pitr_point": {"journaling": True, "at": now.isoformat()}}
                                         if pitr else {},
                                         expires_at=now + timedelta(days=7), legal_hold=False, **base))
                counts["projects"] += 1
                counts["resources"] += 4
                if len(rows[Resource]) >= 20000:  # inside the loop: one tenant can have 100,000 projects
                    for m in rows:
                        _flush(conn, m, rows[m])
                    if progress:
                        progress(counts)
            counts["tenants"] += 1
        for m in rows:
            _flush(conn, m, rows[m])
    engine.dispose()
    counts["seconds"] = round(time.perf_counter() - t0, 1)
    return {"counts": counts, "tokens": tokens}


def main() -> None:
    ap = argparse.ArgumentParser(prog="python -m loadtest.seed")
    ap.add_argument("--url", required=True)
    ap.add_argument("--master-key", required=True)
    ap.add_argument("--tenants", type=int, default=10000)
    ap.add_argument("--projects-per-tenant", type=int, default=10)
    ap.add_argument("--active-share", type=float, default=0.02)
    ap.add_argument("--tokens", default="loadtest-tokens.json")
    a = ap.parse_args()
    out = seed(a.url, a.master_key, a.tenants, a.projects_per_tenant, a.active_share)
    with open(a.tokens, "w") as f:
        json.dump(out["tokens"], f)
    print(json.dumps(out["counts"]))


if __name__ == "__main__":
    main()
