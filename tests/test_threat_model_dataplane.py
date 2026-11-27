"""Threat-model regressions for each Strata project's data plane and its AI tools (TM-DATAPLANE-3..7,
TM-AI-1..4): environment-bound identities, bounded results, read-only tools that can't block
writers, migrations that end their own transaction, the storage quota, end-user auth abuse,
bucket names, a wall-clock deadline, and refresh/access token lifetimes."""
import hashlib
import json
import threading
import time
import uuid
from pathlib import Path

from sqlalchemy import select

from tests.test_strata import account, needs_pg, org, project, run, sapp, sc, sql  # noqa: F401  (fixtures)
from tests.test_strata_ai import FakeClaude, Resp, agent_token, call, mcp  # noqa: F401


import dataclasses

import pytest

from tests.conftest import DATABASE_URL


@pytest.fixture
def settings(settings, tmp_path):
    """A store file instead of an in-memory one. The concurrent-upload test sends requests from
    several threads at once; an in-memory SQLite store is one connection shared by every thread
    (StaticPool), and using one SQLite connection from several threads at the same time can crash
    the interpreter (it did: a segfault in CI). With a file, each thread gets its own connection."""
    if DATABASE_URL:
        return settings
    return dataclasses.replace(settings, database_url=f"sqlite:///{tmp_path}/cp.db")


def _service_identity(sc, sapp, p, env_name="development", tier="development"):
    if env_name != "production":
        r = sc.post(f"/v1/projects/{p['pid']}/environments", headers={**p["h"], "Idempotency-Key": uuid.uuid4().hex},
                    json={"name": env_name, "tier": tier})
        assert r.status_code == 202, r.text
        run(sapp)
    envs = {e["name"]: e for e in sc.get(f"/v1/projects/{p['pid']}/environments", headers=p["h"]).json()["items"]}
    assert envs[env_name]["state"] == "ready", envs
    si = sc.post(f"/v1/projects/{p['pid']}/service-identities", headers=p["h"],
                 json={"name": f"ci-{env_name}", "role": "editor", "environment": env_name})
    assert si.status_code in (200, 201), si.text
    si = si.json()
    assert si["principal"]["environment_id"] == envs[env_name]["id"]
    return {"Authorization": f"Bearer {si['token']}"}, envs


# ---- TM-AI-2: an environment-bound identity can't reach production through Strata -----------------

@needs_pg
def test_environment_bound_identity_cannot_reach_production_through_strata(sc, project, sapp):
    p = project
    sql(sc, p, "create table secrets (v text); insert into secrets values ('prod-only-secret')")
    h, envs = _service_identity(sc, sapp, p)
    fake = FakeClaude(
        Resp([{"type": "tool_use", "id": "t1", "name": "execute_sql", "input": {"query": "select v from secrets"}}],
             "tool_use"),
        Resp([{"type": "text", "text": "done"}], "end_turn"))
    sapp.state.platform.assistant_client = fake
    r = sc.post(f"/strata/v1/projects/{p['pid']}/assistant", json={"prompt": "show secrets"}, headers=h)
    assert r.status_code == 403, r.text
    assert not fake.requests  # never got as far as the model, let alone the tools
    k = sc.get(f"/strata/v1/projects/{p['pid']}/api", headers=h)
    assert k.status_code == 403 and "service_role_key" not in k.text
    assert sc.post(f"/strata/v1/projects/{p['pid']}/api:rotate", headers=h).status_code == 403
    assert sc.post(f"/strata/v1/projects/{p['pid']}/agents", json={"name": "x"}, headers=h).status_code in (401, 403)
    # The project's own (unbound) editor still can.
    assert sc.get(f"/strata/v1/projects/{p['pid']}/api", headers=p["h"]).status_code == 200


@needs_pg
def test_production_bound_identity_keeps_strata_access(sc, project, sapp):
    p = project
    h, _ = _service_identity(sc, sapp, p, "production")
    k = sc.get(f"/strata/v1/projects/{p['pid']}/api", headers=h)
    assert k.status_code == 200 and "service_role_key" in k.json()


@needs_pg
def test_get_logs_is_filtered_to_the_callers_environment(sc, project, sapp):
    from control_plane.models import LogEntry, Resource
    from control_plane.strata import tools as T

    p = project
    _, envs = _service_identity(sc, sapp, p)
    with sapp.state.platform.sessions() as db:
        dev_ep = db.get(Resource, envs["development"]["endpoint_id"])
        prod_ep = db.get(Resource, envs["production"]["endpoint_id"])
        for ep, msg in ((dev_ep, "dev-line"), (prod_ep, "prod-line")):
            db.add(LogEntry(tenant_id=ep.tenant_id, project_id=p["pid"], region=ep.region, service="strata",
                            resource_id=ep.id, level="info", message=msg))
        db.commit()
        msgs = [e["message"] for e in T.get_logs(db, p["pid"], 200, environment_id=envs["development"]["id"])["logs"]]
        assert "dev-line" in msgs and "prod-line" not in msgs
        assert "prod-line" in [e["message"] for e in T.get_logs(db, p["pid"], 200)["logs"]]


# ---- TM-AI-1: a result can't make the API process hold hundreds of MB --------------------------------

@needs_pg
def test_results_are_bounded_in_bytes_and_per_cell(sc, project):
    p = project
    a = agent_token(sc, p)
    big = "select repeat('x', 3000000) as v from generate_series(1, 8)"  # 24 MB if held whole
    r = mcp(sc, p, a["token"], "tools/call", {"name": "execute_sql", "arguments": {"query": big}})
    assert r.status_code == 200 and len(r.content) < 1_000_000, len(r.content)
    res = r.json()["result"]
    assert not res["isError"], res
    sc_ = res["structuredContent"]
    assert sc_["truncated"] and len(json.dumps(sc_)) <= 100_000
    assert len(res["content"][0]["text"]) <= 20_100
    # The SQL editor: at most ~4 MB, oversized cells cut at 64 KB and flagged.
    r = sc.post(f"{p['base']}/pg/v1/query", json={"query": big}, headers=p["service"])
    assert r.status_code == 200 and len(r.content) < 5 * 1024 ** 2, len(r.content)
    out = r.json()
    assert out["truncated"] and out["cells_truncated"]
    assert all(len(row[0]) <= 64 * 1024 for row in out["rows"])
    # Several statements: the last one's rows are shown, as before.
    out = sql(sc, p, "create table t (a int); insert into t values (1), (2); select a from t order by a")
    assert out["rows"] == [[1], [2]] and out["command"].startswith("SELECT") and not out["truncated"]
    out = sql(sc, p, "insert into t values (3)")
    assert out["command"] == "INSERT 0 1" and out["rowcount"] == 1 and "rows" not in out


# ---- TM-AI-3: read-only tools can't take locks that block writers --------------------------------------

@needs_pg
def test_read_only_tools_cannot_lock_tables_but_still_read_everything(sc, project):
    p = project
    sql(sc, p, "create table notes (id serial primary key, body text); alter table notes enable row level security;"
               "insert into notes(body) values ('hi')")  # RLS on, no policies: only the owner reads it
    a = agent_token(sc, p)
    res = call(sc, p, a["token"], "execute_sql",
               query="do $$ begin lock table notes in access exclusive mode; perform pg_sleep(3); end $$")
    assert res["isError"], res
    res = call(sc, p, a["token"], "execute_sql", query="lock table notes in share mode")
    assert res["isError"], res
    assert call(sc, p, a["token"], "execute_sql", query="select body from notes")["structuredContent"]["rows"] == [["hi"]]
    # Tables made later are readable too (default privileges).
    sql(sc, p, "create table later (v int); insert into later values (7)")
    assert call(sc, p, a["token"], "execute_sql", query="select v from later")["structuredContent"]["rows"] == [[7]]
    # Password hashes and refresh tokens aren't for tools.
    assert call(sc, p, a["token"], "execute_sql", query="select encrypted_password from auth.users")["isError"]
    assert not call(sc, p, a["token"], "execute_sql", query="select count(*) from auth.users")["isError"]
    assert call(sc, p, a["token"], "list_tables")["structuredContent"]["tables"]


# ---- TM-AI-4: a migration that ends its own transaction is caught and audited --------------------------

@needs_pg
def test_migration_cannot_commit_partway_and_its_sql_is_audited(sc, project, sapp):
    from control_plane.models import AuditEvent

    p = project
    rw = agent_token(sc, p, mode="read_write")
    q = "create table hidden(a int); commit; select nope"
    res = call(sc, p, rw["token"], "apply_migration", name="sneaky", query=q)
    assert res["isError"] and "transaction" in res["content"][0]["text"], res
    for sneaky in ("create table h2(a int); commit; begin; create table h3(a int)",
                   "create table h4(a int); rollback; create table h5(a int)",
                   "savepoint s; create table h6(a int); release s",
                   "do $x$ begin create table h7(a int); commit; end $x$",
                   "create procedure pc() language plpgsql as $p$ begin commit; end $p$; call pc()"):
        assert call(sc, p, rw["token"], "apply_migration", name="sneaky2", query=sneaky)["isError"], sneaky
    tables = [t["name"] for t in call(sc, p, rw["token"], "list_tables")["structuredContent"]["tables"]]
    assert not {"hidden", "h2", "h3", "h4", "h5", "h6", "h7"} & set(tables), tables
    assert call(sc, p, rw["token"], "list_migrations")["structuredContent"]["migrations"] == []
    # Ordinary migrations still work, with several statements and $$-quoted bodies.
    ok = call(sc, p, rw["token"], "apply_migration", name="fine",
              query="create table t1(a int); insert into t1 values (1); "
                    "create function f1() returns int language sql as $$ select a from t1 $$")
    assert not ok["isError"], ok
    assert [m["name"] for m in call(sc, p, rw["token"], "list_migrations")["structuredContent"]["migrations"]] == ["fine"]
    with sapp.state.platform.sessions() as db:
        ev = db.scalars(select(AuditEvent).where(AuditEvent.project_id == p["pid"],
                                                 AuditEvent.action == "mcp.apply_migration")).all()
        details = {(e.details or {}).get("sql_sha256"): e for e in ev}
        assert details[hashlib.sha256(q.encode()).hexdigest()].result == "error"
        assert all((e.details or {}).get("sql_excerpt") for e in ev) and len(ev) == 7


# ---- TM-DATAPLANE-3: the storage quota counts every user's files, one upload at a time -----------------

@needs_pg
def test_storage_quota_counts_all_users_files(sc, project, monkeypatch):
    import control_plane.strata.dataplane as dp

    monkeypatch.setitem(dp.STORAGE_QUOTA, "free", 100)
    p = project
    b, anon = p["base"], p["anon"]
    sc.post(f"{b}/storage/v1/bucket", json={"name": "up"}, headers=p["service"])
    sql(sc, p, """create policy ins on storage.objects for insert with check (owner = auth.uid());
                  create policy sel on storage.objects for select using (owner = auth.uid());""")
    users = [sc.post(f"{b}/auth/v1/signup", json={"email": f"q{i}@example.com", "password": "secret123"},
                     headers=anon).json() for i in range(3)]
    codes = [sc.post(f"{b}/storage/v1/object/up/{i}.bin", content=b"x" * 90,
                     headers={**anon, "Authorization": f"Bearer {u['access_token']}"}).status_code
             for i, u in enumerate(users)]
    assert codes == [200, 429, 429], codes
    assert int(sql(sc, p, "select sum(size) from storage.objects")["rows"][0][0]) == 90


@needs_pg
def test_storage_quota_holds_under_concurrent_uploads(sc, project, sapp, monkeypatch):
    import control_plane.strata.dataplane as dp

    monkeypatch.setitem(dp.STORAGE_QUOTA, "free", 100)
    blob = dp._blob

    def slow_blob(*a):  # widen the window between the quota check and the commit
        time.sleep(0.3)
        return blob(*a)

    monkeypatch.setattr(dp, "_blob", slow_blob)
    p = project
    b = p["base"]
    sc.post(f"{b}/storage/v1/bucket", json={"name": "up"}, headers=p["service"])
    sc.post(f"{b}/storage/v1/object/up/warm.bin", content=b"", headers=p["service"])
    codes = []

    from fastapi.testclient import TestClient

    def up(i):  # a client per thread: each request gets its own event loop, so they really overlap
        codes.append(TestClient(sapp).post(f"{b}/storage/v1/object/up/c{i}.bin", content=b"x" * 60, headers=p["service"]).status_code)

    ths = [threading.Thread(target=up, args=(i,)) for i in range(6)]
    [t.start() for t in ths]
    [t.join() for t in ths]
    assert sorted(codes).count(200) == 1, codes
    assert int(sql(sc, p, "select sum(size) from storage.objects")["rows"][0][0]) == 60


# ---- TM-DATAPLANE-4: end-user sign-in is rate limited and locks out per email -------------------------

@needs_pg
def test_end_user_auth_is_rate_limited_per_address(sc, project, sapp):
    from control_plane.limits import AnonymousLimiter

    p = project
    b, anon = p["base"], p["anon"]
    sapp.state.strata_anon = AnonymousLimiter(3, 0.001)
    codes = [sc.post(f"{b}/auth/v1/token?grant_type=password", json={"email": "x@example.com", "password": "nopenope"},
                     headers=anon).status_code for _ in range(5)]
    assert codes[:3] == [401, 401, 401] and codes[3:] == [429, 429], codes
    assert sc.post(f"{b}/auth/v1/signup", json={"email": "y@example.com", "password": "secret123"},
                   headers=anon).status_code == 429


def test_end_user_auth_paths_count_as_anonymous():
    from control_plane.limits import is_anonymous_post

    assert is_anonymous_post("/p/prj_abc/auth/v1/signup") and is_anonymous_post("/p/prj_abc/auth/v1/token")
    assert is_anonymous_post("/strata/v1/signin")
    assert not is_anonymous_post("/p/prj_abc/rest/v1/notes") and not is_anonymous_post("/p/x/auth/v1/logout")


@needs_pg
def test_failed_passwords_lock_out_the_email_without_revealing_it(sc, project):
    p = project
    b, anon = p["base"], p["anon"]
    assert sc.post(f"{b}/auth/v1/signup", json={"email": "ann@example.com", "password": "ann-secret"},
                   headers=anon).status_code == 200

    def grant(email, pw):
        return sc.post(f"{b}/auth/v1/token?grant_type=password", json={"email": email, "password": pw}, headers=anon)

    for email in ("ann@example.com", "ghost@example.com"):
        codes = [grant(email, f"wrong{i}xx").status_code for i in range(12)]
        assert codes[:10] == [401] * 10 and codes[10:] == [429, 429], (email, codes)
    locked = grant("ann@example.com", "ann-secret")
    assert locked.status_code == 429  # even the right password, until the lockout ends
    assert locked.json()["error"]["message"] == grant("ghost@example.com", "whatever1").json()["error"]["message"]
    sql(sc, p, "update auth.sign_in_attempts set locked_until = now() - interval '1 second'")
    assert grant("ann@example.com", "ann-secret").status_code == 200


# ---- TM-DATAPLANE-5: bucket names from the URL are validated ------------------------------------------

@needs_pg
def test_bucket_name_in_object_routes_is_validated(sc, project, sapp):
    p = project
    b, svc = p["base"], p["service"]
    sql(sc, p, "insert into storage.buckets (id) values ('..')")
    r = sc.post(f"{b}/storage/v1/object/%2E%2E/escape.txt", content=b"outside", headers=svc)
    assert r.status_code == 422, r.text
    out = Path(sapp.state.platform.settings.data_dir) / "strata" / hashlib.sha256(b"escape.txt").hexdigest()
    assert not out.exists()
    assert sc.get(f"{b}/storage/v1/object/%2E%2E/escape.txt", headers=svc).status_code == 422
    assert sc.delete(f"{b}/storage/v1/object/%2E%2E/escape.txt", headers=svc).status_code == 422
    assert sc.get(f"{b}/storage/v1/object/public/%2E%2E/escape.txt").status_code == 422


# ---- TM-DATAPLANE-6: a wall-clock deadline the session can't lift --------------------------------------

@needs_pg
def test_sql_deadline_cannot_be_lifted_with_set(sc, project, monkeypatch):
    import control_plane.strata.dataplane as dp

    monkeypatch.setattr(dp, "DEADLINE_S", 2.0)
    p = project
    t0 = time.monotonic()
    r = sc.post(f"{p['base']}/pg/v1/query", json={"query": "set statement_timeout = 0; select pg_sleep(6)"},
                headers=p["service"])
    assert r.status_code != 200 and time.monotonic() - t0 < 5, (r.status_code, time.monotonic() - t0)
    a = agent_token(sc, p)
    t0 = time.monotonic()
    res = call(sc, p, a["token"], "execute_sql",
               query="do $$ begin set local statement_timeout = 0; perform pg_sleep(6); end $$")
    assert res["isError"] and time.monotonic() - t0 < 5
    # A function's own SET clause can't lift it for REST callers either.
    sql(sc, p, "create function slow() returns int language sql set statement_timeout = 0 "
               "as $$ select pg_sleep(6); select 1 $$")
    t0 = time.monotonic()
    assert sc.post(f"{p['base']}/rest/v1/rpc/slow", json={}, headers=p["service"]).status_code != 200
    assert time.monotonic() - t0 < 5


# ---- TM-DATAPLANE-7: refresh and access token lifetimes -------------------------------------------------

@needs_pg
def test_refresh_tokens_die_with_key_rotation(sc, project):
    p = project
    b, anon = p["base"], p["anon"]
    s = sc.post(f"{b}/auth/v1/signup", json={"email": "r@example.com", "password": "secret123"}, headers=anon).json()
    rot = sc.post(f"/strata/v1/projects/{p['pid']}/api:rotate", headers=p["h"]).json()
    r = sc.post(f"{b}/auth/v1/token?grant_type=refresh_token", json={"refresh_token": s["refresh_token"]},
                headers={"apikey": rot["anon_key"]})
    assert r.status_code == 401, r.text


@needs_pg
def test_refresh_tokens_expire_and_reuse_revokes_the_family(sc, project):
    p = project
    b, anon = p["base"], p["anon"]

    def refresh(tok):
        return sc.post(f"{b}/auth/v1/token?grant_type=refresh_token", json={"refresh_token": tok}, headers=anon)

    s = sc.post(f"{b}/auth/v1/signup", json={"email": "e@example.com", "password": "secret123"}, headers=anon).json()
    sql(sc, p, "update auth.refresh_tokens set created_at = now() - interval '31 days'")
    assert refresh(s["refresh_token"]).status_code == 401
    s = sc.post(f"{b}/auth/v1/token?grant_type=password", json={"email": "e@example.com", "password": "secret123"},
                headers=anon).json()
    s2 = refresh(s["refresh_token"])
    assert s2.status_code == 200
    assert refresh(s["refresh_token"]).status_code == 401           # reuse of a spent token...
    assert refresh(s2.json()["refresh_token"]).status_code == 401   # ...signs the whole family out


@needs_pg
def test_access_tokens_stop_at_logout_and_user_deletion(sc, project):
    p = project
    b, anon = p["base"], p["anon"]
    sql(sc, p, """create table mine (id serial primary key, owner uuid default auth.uid(), v text);
                  alter table mine enable row level security;
                  create policy o on mine for all using (owner = auth.uid()) with check (owner = auth.uid());""")

    def user(email):
        s = sc.post(f"{b}/auth/v1/signup", json={"email": email, "password": "secret123"}, headers=anon).json()
        return s, {**anon, "Authorization": f"Bearer {s['access_token']}"}

    s, h = user("d@example.com")
    assert sc.post(f"{b}/rest/v1/mine", json={"v": "x"}, headers=h).status_code == 201
    assert sc.delete(f"{b}/auth/v1/admin/users/{s['user']['id']}", headers=p["service"]).status_code == 204
    assert sc.post(f"{b}/rest/v1/mine", json={"v": "after delete"}, headers=h).status_code == 401
    s, h = user("l@example.com")
    time.sleep(1.1)  # access tokens carry whole seconds; one from this second could still pass
    assert sc.post(f"{b}/auth/v1/logout", headers=h).status_code == 204
    assert sc.post(f"{b}/rest/v1/mine", json={"v": "after logout"}, headers=h).status_code == 401
    s = sc.post(f"{b}/auth/v1/token?grant_type=password", json={"email": "l@example.com", "password": "secret123"},
                headers=anon)
    assert s.status_code == 200  # signing in again works at once
    assert sc.get(f"{b}/auth/v1/user", headers={**anon, "Authorization": f"Bearer {s.json()['access_token']}"}).status_code == 200


@needs_pg
def test_environment_bound_identity_cannot_import_production_into_analytics(sc, project, sapp):
    """Found while fixing TM-AI-2: analytics imports read main, so they get the same check."""
    from tests.test_strata_db import analytics_session

    p = project
    sql(sc, p, "create table secrets (v text); insert into secrets values ('prod-only-secret')")
    sid = analytics_session(sc, sapp, p)
    h, _ = _service_identity(sc, sapp, p)
    base = f"/strata/v1/projects/{p['pid']}/analytics/{sid}"
    r = sc.post(f"{base}/import", json={"table": "secrets"}, headers=h)
    assert r.status_code == 403, r.text
    assert sc.post(f"{base}/query", json={"query": "select 1"}, headers=h).status_code == 403
    assert sc.post(f"{base}/import", json={"table": "secrets"}, headers=p["h"]).status_code == 200
