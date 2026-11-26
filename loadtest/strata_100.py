"""Strata at scale: create organizations (tenants) and projects (real Postgres databases),
exercise each project a different way, then destroy everything it made.

    python -m loadtest.strata_100 http://localhost:8080 [--tenants 3] [--projects 100] [--workers 8] [--keep]
    python -m loadtest.strata_100 http://localhost:8080 --tenants 1000 --projects 100
    python -m loadtest.strata_100 http://localhost:8080 --per-tenant --projects 100

Needs a server whose sign-up shows the confirmation link (CP_STRATA_SHOW_LINKS=1, as on staging
and in local development). It signs up throwaway accounts (up to 100 organizations each) and
creates the organizations, every 10th on Pro and the rest Free. Projects go one per organization
while there are enough, then onto the Pro ones. It checks each account sees exactly its own
organizations, that an organization's token can't read another tenant, and the Free plan's
2-project limit.

Every project runs one of eight scenarios, by its number:
  0 rest      CRUD, filters, ordering, counts
  1 rls       two end users who each see only their own rows
  2 storage   buckets, upload, download, public links, listing
  3 sql       several statements, a function called over RPC
  4 bulk      500-row insert, upsert, paging
  5 rotate    key rotation: the old key is refused, the new one works
  6 auth      sign-up, password and refresh grants, a refresh token works once, logout
  7 isolate   a key from one project is refused by another

With --per-tenant, every project goes into one Pro organization instead (a Free one is still
made, for the isolation and Free-limit checks). When that fills the Pro plan's project limit (100),
one more must be refused.

One project is paused and must wake on its next request. At the end every project is deleted
and every organization offboarded (unless --keep): each deleted project's API must answer 404,
every tenant must end deleted, and the accounts must list no organizations. The exit status is non-zero if any check failed.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import statistics
import sys
import threading
import time
import uuid

import httpx

SCENARIOS = ["rest", "rls", "storage", "sql", "bulk", "rotate", "auth", "isolate"]


class Client:
    """HTTP with the retries a real client needs: 429 (rate limits) and 503 (a database waking)."""

    def __init__(self, base: str):
        self.base = base.rstrip("/")
        self.http = httpx.Client(base_url=self.base, timeout=60)
        self.lock = threading.Lock()

    def call(self, method: str, path: str, *, tries: int = 40, **kw) -> httpx.Response:
        for _ in range(tries):
            r = self.http.request(method, path, **kw)
            if r.status_code in (429, 503):
                time.sleep(min(float(r.headers.get("retry-after", 1) or 1), 5))
                continue
            return r
        return r


def ok(r: httpx.Response, *codes: int) -> httpx.Response:
    if r.status_code not in (codes or (200, 201, 202, 204)):
        raise AssertionError(f"{r.request.method} {r.request.url.path} -> {r.status_code}: {r.text[:300]}")
    return r


def check(cond: bool, what: str) -> None:
    if not cond:
        raise AssertionError(what)


# ---- account, organizations, projects --------------------------------------------------------------

def account(c: Client) -> dict:
    email = f"strata100-{uuid.uuid4().hex[:8]}@example.com"
    r = ok(c.call("POST", "/strata/v1/signup", json={"email": email, "password": "strata-100-test"}), 202)
    link = (r.json().get("delivery") or {}).get("link")
    if not link:
        sys.exit("this server doesn't show confirmation links (set CP_STRATA_SHOW_LINKS=1)")
    s = ok(c.call("POST", "/strata/v1/verify", json={"token": link.split("token=")[1],
                                                    "password": "strata-100-test"})).json()["session"]
    return {"email": email, "h": {"Authorization": f"Bearer {s}"}}


def org(c: Client, acc: dict, name: str, plan: str) -> dict:
    o = ok(c.call("POST", "/strata/v1/orgs", json={"name": name, "plan": plan}, headers=acc["h"]), 201).json()
    t = ok(c.call("POST", f"/strata/v1/orgs/{o['id']}/token", headers=acc["h"])).json()
    h = {"Authorization": f"Bearer {t['token']}"}
    for _ in range(120):
        if c.call("GET", f"/v1/tenants/{o['id']}", headers=h).json().get("state") == "ready":
            break
        time.sleep(1)
    return {"id": o["id"], "plan": plan, "ws": t["workspace_id"], "h": h}


def create_project(c: Client, o: dict, name: str) -> dict:
    t0 = time.monotonic()
    r = ok(c.call("POST", "/v1/projects", json={"workspace_id": o["ws"], "name": name}, headers=o["h"]), 202)
    body = r.json()
    pid = (body.get("project") or {}).get("id") or body["operation"]["project_id"]
    for _ in range(600):
        st = c.call("GET", f"/v1/projects/{pid}", headers=o["h"]).json().get("state")
        if st == "ready":
            break
        if st in ("failed", "deleted"):
            raise AssertionError(f"project {name} ended {st}")
        time.sleep(1)
    else:
        raise AssertionError(f"project {name} not ready after 10 minutes")
    api = ok(c.call("GET", f"/strata/v1/projects/{pid}/api", headers=o["h"])).json()
    base = "/" + api["url"].split("://", 1)[1].split("/", 1)[1]
    # The scenarios sign end users up and in at once: confirmation emails off for this project.
    ok(c.call("PATCH", f"/strata/v1/projects/{pid}/auth/settings", json={"confirm_email": False}, headers=o["h"]))
    return {"id": pid, "name": name, "org": o, "base": base, "anon": {"apikey": api["anon_key"]},
            "svc": {"apikey": api["service_role_key"]}, "ready_s": time.monotonic() - t0}


# ---- scenarios -----------------------------------------------------------------------------------

def sql(c, p, q):
    return ok(c.call("POST", f"{p['base']}/pg/v1/query", json={"query": q}, headers=p["svc"])).json()


def s_rest(c, p, _):
    b, k = p["base"], p["svc"]
    sql(c, p, "create table items (id bigint generated by default as identity primary key, "
              "name text not null, qty int not null default 0, tag text)")
    ok(c.call("POST", f"{b}/rest/v1/items", json=[{"name": f"n{i}", "qty": i, "tag": "ab"[i % 2]} for i in range(10)],
              headers=k), 201)
    r = ok(c.call("GET", f"{b}/rest/v1/items?qty=gte.5&tag=eq.a&order=qty.desc&select=name,qty",
                  headers={**k, "Prefer": "count=exact"}))
    check([x["qty"] for x in r.json()] == [8, 6], f"filters: {r.json()}")
    check(r.headers.get("content-range") == "0-1/2", f"count: {r.headers.get('content-range')}")
    ok(c.call("PATCH", f"{b}/rest/v1/items?name=eq.n1", json={"qty": 100}, headers=k), 204)
    ok(c.call("DELETE", f"{b}/rest/v1/items?qty=lt.3", headers=k), 204)
    check(len(ok(c.call("GET", f"{b}/rest/v1/items", headers=k)).json()) == 8, "after delete")


def s_rls(c, p, _):
    b, anon = p["base"], p["anon"]
    sql(c, p, "create table notes (id serial primary key, body text, owner uuid not null default auth.uid());"
              "alter table notes enable row level security;"
              "create policy own on notes for all using (owner = auth.uid()) with check (owner = auth.uid())")
    toks = []
    for who in ("ann", "bob"):
        r = ok(c.call("POST", f"{b}/auth/v1/signup", json={"email": f"{who}@example.com", "password": f"{who}-secret"},
                      headers=anon))
        h = {**anon, "Authorization": f"Bearer {r.json()['access_token']}"}
        ok(c.call("POST", f"{b}/rest/v1/notes", json={"body": f"{who}'s"}, headers=h), 201)
        toks.append((who, h))
    for who, h in toks:
        check([n["body"] for n in ok(c.call("GET", f"{b}/rest/v1/notes", headers=h)).json()] == [f"{who}'s"],
              f"{who} sees only their row")
    check(ok(c.call("GET", f"{b}/rest/v1/notes", headers=anon)).json() == [], "anon sees nothing")
    check(len(ok(c.call("GET", f"{b}/rest/v1/notes", headers=p["svc"])).json()) == 2, "service sees all")


def s_storage(c, p, _):
    b, k = p["base"], p["svc"]
    ok(c.call("POST", f"{b}/storage/v1/bucket", json={"name": "pub", "public": True}, headers=k), 201)
    ok(c.call("POST", f"{b}/storage/v1/bucket", json={"name": "priv"}, headers=k), 201)
    data = uuid.uuid4().bytes * 1000
    ok(c.call("POST", f"{b}/storage/v1/object/pub/a/b.bin", content=data, headers=k))
    ok(c.call("POST", f"{b}/storage/v1/object/priv/s.txt", content=b"secret", headers=k))
    check(c.call("GET", f"{b}/storage/v1/object/public/pub/a/b.bin").content == data, "public download")
    check(c.call("GET", f"{b}/storage/v1/object/public/priv/s.txt").status_code == 404, "private isn't public")
    check(ok(c.call("GET", f"{b}/storage/v1/object/priv/s.txt", headers=k)).content == b"secret", "keyed download")
    listed = ok(c.call("POST", f"{b}/storage/v1/object/list/pub", json={"prefix": "a/"}, headers=k)).json()
    check([o["name"] for o in listed] == ["a/b.bin"], f"list: {listed}")


def s_sql(c, p, _):
    out = sql(c, p, "create table t (a int); insert into t select generate_series(1, 50);"
                    "create function total() returns bigint language sql as $$ select sum(a) from t $$;"
                    "select count(*) as n, sum(a) as s from t")
    check(out["rows"] == [[50, 1275]], f"sql: {out}")
    check(ok(c.call("POST", f"{p['base']}/rest/v1/rpc/total", json={}, headers=p["svc"])).json() == 1275, "rpc")
    r = c.call("POST", f"{p['base']}/pg/v1/query", json={"query": "select * from nope"}, headers=p["svc"])
    check(r.status_code == 404, f"missing table -> {r.status_code}")


def s_bulk(c, p, _):
    b, k = p["base"], p["svc"]
    sql(c, p, "create table kv (k text primary key, v int)")
    ok(c.call("POST", f"{b}/rest/v1/kv", json=[{"k": f"k{i}", "v": i} for i in range(500)], headers=k), 201)
    ok(c.call("POST", f"{b}/rest/v1/kv", json=[{"k": "k1", "v": -1}, {"k": "new", "v": 7}],
              headers={**k, "Prefer": "resolution=merge-duplicates"}), 201)
    r = ok(c.call("GET", f"{b}/rest/v1/kv?order=k.asc&limit=100&offset=400", headers={**k, "Prefer": "count=exact"}))
    check(len(r.json()) == 100 and r.headers["content-range"].endswith("/501"), f"paging: {r.headers}")
    check(ok(c.call("GET", f"{b}/rest/v1/kv?k=eq.k1", headers=k)).json()[0]["v"] == -1, "upsert")


def s_rotate(c, p, _):
    old = p["svc"]
    r = ok(c.call("POST", f"/strata/v1/projects/{p['id']}/api:rotate", headers=p["org"]["h"])).json()
    check(c.call("GET", f"{p['base']}/rest/v1/", headers=old).status_code == 401, "old key refused")
    p["svc"], p["anon"] = {"apikey": r["service_role_key"]}, {"apikey": r["anon_key"]}
    ok(c.call("GET", f"{p['base']}/rest/v1/", headers=p["svc"]))


def s_auth(c, p, _):
    b, anon = p["base"], p["anon"]
    ok(c.call("POST", f"{b}/auth/v1/signup", json={"email": "u@example.com", "password": "u-secret"}, headers=anon))
    check(c.call("POST", f"{b}/auth/v1/token?grant_type=password", json={"email": "u@example.com", "password": "x"},
                 headers=anon).status_code == 401, "wrong password refused")
    s = ok(c.call("POST", f"{b}/auth/v1/token?grant_type=password",
                  json={"email": "u@example.com", "password": "u-secret"}, headers=anon)).json()
    h = {**anon, "Authorization": f"Bearer {s['access_token']}"}
    check(ok(c.call("GET", f"{b}/auth/v1/user", headers=h)).json()["email"] == "u@example.com", "user")
    ok(c.call("POST", f"{b}/auth/v1/token?grant_type=refresh_token", json={"refresh_token": s["refresh_token"]},
              headers=anon))
    check(c.call("POST", f"{b}/auth/v1/token?grant_type=refresh_token", json={"refresh_token": s["refresh_token"]},
                 headers=anon).status_code == 401, "refresh token works once")
    ok(c.call("POST", f"{b}/auth/v1/logout", headers=h), 204)
    check(ok(c.call("GET", f"{b}/auth/v1/admin/users", headers=p["svc"])).json()["total"] == 1, "admin list")


def s_isolate(c, p, everyone):
    other = next(q for q in everyone if q["id"] != p["id"])
    for key in (other["svc"], other["anon"]):
        check(c.call("GET", f"{p['base']}/rest/v1/", headers=key).status_code == 401, "foreign key refused")
    check(c.call("GET", f"/strata/v1/projects/{p['id']}/api", headers=other["org"]["h"]).status_code in (403, 404)
          or other["org"]["id"] == p["org"]["id"], "another org can't read this project's keys")
    sql(c, p, "create table mine (x int); insert into mine values (1)")
    r = c.call("POST", f"{p['base']}/pg/v1/query", json={"query": f"select 1 from pg_database where datname = "
                                                                  f"current_database()"}, headers=p["svc"])
    ok(r)


RUN = {"rest": s_rest, "rls": s_rls, "storage": s_storage, "sql": s_sql, "bulk": s_bulk, "rotate": s_rotate,
       "auth": s_auth, "isolate": s_isolate}


# ---- the run ---------------------------------------------------------------------------------------

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("base_url")
    ap.add_argument("--projects", type=int, default=100, help="projects (databases) to create")
    ap.add_argument("--tenants", type=int, default=3,
                    help="organizations (tenants) to create; projects go one per organization while "
                         "there are enough")
    ap.add_argument("--per-tenant", action="store_true",
                    help="put every project in one Pro organization, and check its project limit")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--keep", action="store_true", help="don't delete what was made")
    a = ap.parse_args(argv)
    if a.tenants < 2:
        sys.exit("--tenants must be at least 2 (a Free organization and a Pro one)")
    c = Client(a.base_url)
    failures: list[str] = []
    t_start = time.monotonic()

    def timed(fn, *args):
        t0 = time.monotonic()
        return fn(*args), time.monotonic() - t0

    def pct(xs, q):
        return sorted(xs)[max(0, int(len(xs) * q) - 1)] if xs else 0.0

    # ---- tenants: up to 100 organizations per account, every 10th on Pro ------------------------
    n_acc = (a.tenants + 99) // 100
    accounts = [account(c) for _ in range(n_acc)]
    print(f"{n_acc} account(s); creating {a.tenants} organizations (tenants) with {a.workers} workers ...")
    plan_of = ["pro" if i % 10 == 1 else "free" for i in range(a.tenants)]
    orgs: list[dict] = [None] * a.tenants  # type: ignore[list-item]
    org_s = []
    with cf.ThreadPoolExecutor(a.workers) as ex:
        futs = {ex.submit(timed, org, c, accounts[i // 100], f"strata100 {plan_of[i]} {i:04d}", plan_of[i]): i
                for i in range(a.tenants)}
        for f in cf.as_completed(futs):
            i = futs[f]
            try:
                o, s_ = f.result()
                o["account"] = accounts[i // 100]
                orgs[i] = o
                org_s.append(s_)
            except Exception as exc:  # noqa: BLE001
                failures.append(f"org {i}: {exc}")
    orgs = [o for o in orgs if o]
    print(f"  {len(orgs)} ready: median {statistics.median(org_s):.1f}s, p95 {pct(org_s, .95):.1f}s"
          if org_s else "  none ready")

    # Each account sees exactly its own organizations.
    for acc in accounts:
        mine = {o["id"] for o in orgs if o["account"] is acc}
        seen = {x["id"] for x in ok(c.call("GET", "/strata/v1/me", headers=acc["h"])).json()["organizations"]}
        if seen != mine:
            failures.append(f"{acc['email']} sees {len(seen)} organizations, owns {len(mine)}")
    # Tenant isolation: an organization's token can't read another tenant (a sample of pairs).
    pairs = [(orgs[i], orgs[(i * 7 + 3) % len(orgs)]) for i in range(0, len(orgs), max(1, len(orgs) // 50))]
    leaks = sum(1 for x, y in pairs if x["id"] != y["id"]
                and c.call("GET", f"/v1/tenants/{y['id']}", headers=x["h"]).status_code not in (403, 404))
    if leaks:
        failures.append(f"{leaks} organization tokens could read another tenant")
    else:
        print(f"  tenant isolation: {len(pairs)} cross-tenant reads refused: ok")

    # ---- databases: one project per organization while there are enough, Pro ones take the rest --
    pros = [o for o in orgs if o["plan"] == "pro"] or orgs
    if a.per_tenant:
        plan = [(pros[0], f"s100-{i:03d}") for i in range(a.projects)]
    else:
        plan = [(orgs[i], f"s100-{i:03d}") for i in range(min(a.projects, len(orgs)))]
        plan += [(pros[i % len(pros)], f"s100-x{i:03d}") for i in range(a.projects - len(plan))]
    print(f"creating {len(plan)} projects with {a.workers} workers ...")
    projects: list[dict] = []
    with cf.ThreadPoolExecutor(a.workers) as ex:
        futs = {ex.submit(create_project, c, o, n): n for o, n in plan}
        for f in cf.as_completed(futs):
            try:
                projects.append(f.result())
            except Exception as exc:  # noqa: BLE001
                failures.append(f"create {futs[f]}: {exc}")
    projects.sort(key=lambda p: p["name"])
    ready = [p["ready_s"] for p in projects]
    if ready:
        print(f"  {len(projects)} ready: median {statistics.median(ready):.1f}s, p95 {pct(ready, .95):.1f}s, "
              f"max {max(ready):.1f}s")

    # One organization holding them all: its plan's project limit holds too.
    if a.per_tenant and pros:
        big = pros[0]
        have = sum(1 for p in projects if p["org"] is big)
        rows = c.call("GET", f"/v1/tenants/{big['id']}/limits", headers=big["h"]).json().get("items", [])
        limit = next((r.get("limit") for r in rows if r.get("name") in ("projects", "max_projects")), None)
        print(f"  one {big['plan']} organization holds {have} projects (plan limit {limit})")
        if have != a.projects:
            failures.append(f"only {have} of {a.projects} projects were created in one organization")
        if limit is not None and have >= limit:
            r = c.call("POST", "/v1/projects", json={"workspace_id": big["ws"], "name": "s100-over-limit"},
                       headers=big["h"], tries=3)
            if r.status_code in (403, 409, 422, 429):
                print(f"  project {have + 1} refused ({r.status_code}): ok")
            else:
                failures.append(f"project {have + 1} past the plan limit was allowed: {r.status_code}")
                if r.status_code == 202:  # clean it up with the rest
                    body = r.json()
                    pid = (body.get("project") or {}).get("id") or body["operation"]["project_id"]
                    projects.append({"id": pid, "name": "s100-over-limit", "org": big, "base": "", "svc": {},
                                     "anon": {}, "ready_s": 0})

    # The Free plan's limit holds: a Free organization takes 2 projects, not 3.
    free = next((o for o in orgs if o["plan"] == "free"), None)
    if free is not None:
        have = sum(1 for p in projects if p["org"] is free)
        for k in range(have, 2):
            try:
                projects.append(create_project(c, free, f"s100-free-{k}"))
            except Exception as exc:  # noqa: BLE001
                failures.append(f"free plan project {k}: {exc}")
        r = c.call("POST", "/v1/projects", json={"workspace_id": free["ws"], "name": "s100-free-extra"},
                   headers=free["h"], tries=3)
        if r.status_code not in (403, 409, 422, 429):
            failures.append(f"free plan allowed a 3rd project: {r.status_code}")
        else:
            print(f"  Free plan's 3rd project refused ({r.status_code}): ok")

    print("running scenarios ...")
    results: dict[str, list[int]] = {s: [0, 0] for s in SCENARIOS}

    def one(i_p):
        i, p = i_p
        name = SCENARIOS[i % len(SCENARIOS)]
        try:
            RUN[name](c, p, projects)
            return name, None
        except Exception as exc:  # noqa: BLE001
            return name, f"{p['name']} {name}: {exc}"

    with cf.ThreadPoolExecutor(a.workers) as ex:
        for name, err in ex.map(one, enumerate(projects)):
            results[name][0 if err is None else 1] += 1
            if err:
                failures.append(err)
    for name in SCENARIOS:
        print(f"  {name:8s} {results[name][0]:3d} passed  {results[name][1]:3d} failed")

    # Scale to zero: pause one project; its next request must wake it.
    if projects:
        p = projects[0]
        ok(c.call("POST", f"/v1/projects/{p['id']}:suspend", headers=p["org"]["h"]), 202)
        for _ in range(60):
            if c.call("GET", f"/v1/projects/{p['id']}", headers=p["org"]["h"]).json().get("state") == "suspended":
                break
            time.sleep(1)
        t0 = time.monotonic()
        r = c.call("GET", f"{p['base']}/rest/v1/", headers=p["svc"], tries=120)
        if r.status_code == 200:
            print(f"  paused project woke on its next request in {time.monotonic() - t0:.1f}s: ok")
        else:
            failures.append(f"wake after pause: {r.status_code} {r.text[:200]}")

    if not a.keep:
        print("destroying ...")
        for p in projects:
            r = c.call("DELETE", f"/v1/projects/{p['id']}", headers=p["org"]["h"])
            if r.status_code not in (202, 204, 404):
                failures.append(f"delete {p['name']}: {r.status_code} {r.text[:200]}")
        pending = {p["id"]: p for p in projects}
        for _ in range(600):
            for pid, p in list(pending.items()):
                r = c.call("GET", f"/v1/projects/{pid}", headers=p["org"]["h"])
                if r.status_code == 404 or r.json().get("state") == "deleted":
                    pending.pop(pid)
            if not pending:
                break
            time.sleep(2)
        if pending:
            failures.append(f"{len(pending)} projects not deleted after 20 minutes")
        gone = sum(1 for p in projects
                   if c.call("GET", f"{p['base']}/rest/v1/", headers=p["svc"], tries=3).status_code == 404)
        print(f"  {len(projects) - len(pending)} projects deleted; {gone} answer 404 on their API")
        if gone != len(projects):
            failures.append(f"only {gone} of {len(projects)} deleted projects answer 404")

        def offboard(o):
            r = c.call("POST", f"/v1/tenants/{o['id']}:offboard", headers=o["h"])
            return None if r.status_code in (200, 202) else f"offboard {o['id']}: {r.status_code} {r.text[:200]}"

        with cf.ThreadPoolExecutor(a.workers) as ex:
            failures += [e for e in ex.map(offboard, orgs) if e]
        # Every tenant ends deleted; its organization disappears from its account.
        left = {o["id"]: o for o in orgs}
        for _ in range(600):
            for tid, o in list(left.items()):
                r = c.call("GET", f"/v1/tenants/{tid}", headers=o["h"])
                if r.status_code in (401, 403, 404) or r.json().get("state") == "deleted":
                    left.pop(tid)
            if not left:
                break
            time.sleep(2)
        if left:
            failures.append(f"{len(left)} tenants not offboarded after 20 minutes")
        still = sum(len(ok(c.call("GET", "/strata/v1/me", headers=acc["h"])).json()["organizations"])
                    for acc in accounts)
        print(f"  {len(orgs) - len(left)} organizations offboarded; accounts now list {still}")
        if still:
            failures.append(f"accounts still list {still} organizations")

    print(f"done in {time.monotonic() - t_start:.0f}s: {len(failures)} failure(s)")
    for f in failures[:30]:
        print("  FAIL", f)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
