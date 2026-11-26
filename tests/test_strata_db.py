"""Strata phase 2, database features: branches in the SQL editor, waiting for a waking database
over MCP, and deeper advisors."""
from sqlalchemy import select

from tests.test_strata import account, needs_pg, org, project, run, sapp, sc, sql  # noqa: F401  (fixtures)
from tests.test_strata_ai import agent_token, call


def resources(sc, p, kind):
    items = sc.get(f"/v1/projects/{p['pid']}/resources", headers=p["h"]).json()["items"]
    return [r for r in items if r["kind"] == kind and r.get("service", "mercury") == "mercury"]


def make_branch(sc, sapp, p, name):
    """What the dashboard does: a branch of main, then a read-write endpoint on it."""
    main = next(b for b in resources(sc, p, "branch") if b["name"] == "main")
    r = sc.post(f"/v1/projects/{p['pid']}/resources", headers=p["h"],
                json={"service": "mercury", "kind": "branch", "name": name, "parent_id": main["parent_id"],
                      "spec": {"from_branch": main["id"]}})
    assert r.status_code == 202, r.text
    run(sapp, 10)
    br = next(b for b in resources(sc, p, "branch") if b["name"] == name)
    assert br["state"] == "ready", br
    r = sc.post(f"/v1/projects/{p['pid']}/resources", headers=p["h"],
                json={"service": "mercury", "kind": "endpoint", "name": f"{name}-rw", "parent_id": br["id"],
                      "spec": {"mode": "read_write", "min_cu": 0, "max_cu": 1, "suspend_when_idle": True}})
    assert r.status_code == 202, r.text
    run(sapp, 10)
    return br


@needs_pg
def test_the_sql_editor_works_on_a_branch_without_touching_main(sc, project, sapp):
    p = project
    sql(sc, p, "create table notes (id int primary key, body text); insert into notes values (1, 'main')")
    make_branch(sc, sapp, p, "dev")
    q = f"{p['base']}/pg/v1/query?branch=dev"
    r = sc.post(q, json={"query": "select body from notes"}, headers=p["service"])
    assert r.status_code == 200, r.text
    assert r.json()["rows"] == [["main"]]                               # a copy of main's data
    sc.post(q, json={"query": "insert into notes values (2, 'dev only'); alter table notes add column x int"},
            headers=p["service"])
    assert sql(sc, p, "select count(*) from notes")["rows"] == [[1]]    # main untouched
    cols = [c["name"] for c in sc.get(f"{p['base']}/pg/v1/tables?branch=dev", headers=p["service"]).json()
            ["tables"][0]["columns"]]
    assert "x" in cols
    assert sc.post(f"{p['base']}/pg/v1/query?branch=nope", json={"query": "select 1"},
                   headers=p["service"]).status_code == 404


@needs_pg
def test_a_branch_without_an_endpoint_says_how_to_add_one(sc, project, sapp):
    p = project
    main = next(b for b in resources(sc, p, "branch") if b["name"] == "main")
    sc.post(f"/v1/projects/{p['pid']}/resources", headers=p["h"],
            json={"service": "mercury", "kind": "branch", "name": "bare", "parent_id": main["parent_id"],
                  "spec": {"from_branch": main["id"]}})
    run(sapp, 10)
    r = sc.post(f"{p['base']}/pg/v1/query?branch=bare", json={"query": "select 1"}, headers=p["service"])
    assert r.status_code == 409 and "no read-write endpoint" in r.json()["error"]["message"]


@needs_pg
def test_an_agent_waits_for_a_sleeping_database_instead_of_failing(sc, project, sapp, monkeypatch):
    """Staging: Claude Code's first calls failed with "waking up" and it had to retry. The MCP
    server now waits for the database to resume."""
    from control_plane import clock
    from control_plane.strata import dataplane

    p = project
    a = agent_token(sc, p)
    sql(sc, p, "create table t (a int)")
    clock.advance(400)
    run(sapp, 5)
    proj = sc.get(f"/v1/projects/{p['pid']}", headers=p["h"]).json()
    assert proj["state"] == "suspended"
    # While the MCP server waits, the controller (its own process in production) resumes the database.
    monkeypatch.setattr(dataplane, "_sleep", lambda s: run(sapp, 3))
    res = call(sc, p, a["token"], "list_tables")
    assert not res["isError"], res
    assert res["structuredContent"]["tables"][0]["name"] == "t"


@needs_pg
def test_advisors_check_policy_coverage_and_policy_columns_without_an_index(sc, project):
    p = project
    sql(sc, p, """create table posts (id serial primary key, user_id uuid not null default auth.uid(), body text);
                  alter table posts enable row level security;
                  create policy "read own" on posts for select using (user_id = auth.uid())""")
    a = agent_token(sc, p)
    adv = call(sc, p, a["token"], "get_advisors")["structuredContent"]["advisors"]
    titles = {x["title"] for x in adv if x.get("table") == "posts"}
    assert "No policy allows INSERT, UPDATE, DELETE" in titles
    assert "Policy column user_id has no index" in titles
    # Fix both; the findings go away.
    sql(sc, p, """create index on posts (user_id);
                  create policy "write own" on posts for all using (user_id = auth.uid()) with check (user_id = auth.uid())""")
    adv = call(sc, p, a["token"], "get_advisors")["structuredContent"]["advisors"]
    assert not [x for x in adv if x.get("table") == "posts"]


def analytics_session(sc, sapp, p, name="explore"):
    """What the dashboard does: enable analytics, then start a session."""
    r = sc.post(f"/v1/projects/{p['pid']}/services", json={"service": "analytics"}, headers=p["h"])
    assert r.status_code in (202, 409), r.text
    run(sapp, 10)
    items = sc.get(f"/v1/projects/{p['pid']}/resources", headers=p["h"]).json()["items"]
    svc = next(r for r in items if r["service"] == "analytics" and r["kind"] == "service")
    r = sc.post(f"/v1/projects/{p['pid']}/resources", headers=p["h"],
                json={"service": "analytics", "kind": "session", "name": name, "parent_id": svc["id"],
                      "spec": {"ttl_s": 3600}})
    assert r.status_code == 202, r.text
    run(sapp, 10)
    items = sc.get(f"/v1/projects/{p['pid']}/resources", headers=p["h"]).json()["items"]
    s = next(r for r in items if r["kind"] == "session" and r["name"] == name)
    assert s["state"] == "ready", s
    return s["id"]


@needs_pg
def test_analytics_imports_a_table_and_runs_duckdb_sql_in_isolation(sc, project, sapp):
    p = project
    sql(sc, p, "create table orders (id int, region text, amount numeric); "
               "insert into orders select g, (array['eu','us','apac'])[1 + g % 3], g * 1.5 from generate_series(1, 300) g")
    sid = analytics_session(sc, sapp, p)
    base = f"/strata/v1/projects/{p['pid']}/analytics/{sid}"
    r = sc.post(f"{base}/import", json={"table": "orders"}, headers=p["h"])
    assert r.status_code == 200 and r.json() == {"table": "orders", "rows": 300}, r.text
    r = sc.post(f"{base}/query", json={"query": "select region, count(*) n, sum(amount) total from orders "
                                                 "group by region order by region"}, headers=p["h"])
    assert r.status_code == 200, r.text
    assert r.json()["columns"] == ["region", "n", "total"] and [x[0] for x in r.json()["rows"]] == ["apac", "eu", "us"]
    # Tables made in the session stay there.
    sc.post(f"{base}/query", json={"query": "create table big as select region from orders where amount > 300"},
            headers=p["h"])
    names = [t["table_name"] for t in sc.get(f"{base}/tables", headers=p["h"]).json()["tables"]]
    assert names == ["big", "orders"]
    # Nothing outside the session's file can be reached, and the setting can't be turned back on.
    for q in ("select * from read_csv('/etc/passwd')", "attach '/tmp/other.duckdb' as x",
              "copy orders to '/tmp/leak.csv'", "install httpfs", "set enable_external_access = true",
              "select * from read_parquet('https://example.com/x.parquet')"):
        r = sc.post(f"{base}/query", json={"query": q}, headers=p["h"])
        assert r.status_code == 422, (q, r.text)
    import os

    assert not os.path.exists("/tmp/leak.csv")
    # Another organization can't use the session.
    s2 = account(sc, "mallory2@example.com")
    _, _, h2 = org(sc, s2, "Mallory Two")
    assert sc.post(f"{base}/query", json={"query": "select 1"}, headers=h2).status_code in (403, 404)


@needs_pg
def test_a_runaway_analytics_query_is_stopped(sc, project, sapp, monkeypatch):
    from control_plane.strata import analytics

    monkeypatch.setattr(analytics, "QUERY_TIMEOUT_S", 3)
    sid = analytics_session(sc, sapp, project)
    r = sc.post(f"/strata/v1/projects/{project['pid']}/analytics/{sid}/query", headers=project["h"],
                json={"query": "select count(*) from range(10000000000) a, range(1000) b"})
    assert r.status_code == 422 and "longer than" in r.json()["error"]["message"]


@needs_pg
def test_a_free_branch_cant_outlive_the_plans_seven_days(sc, project, sapp):
    """Staging: the dashboard offered "Never" and up to 720 hours on Free; the plan keeps a
    branch 7 days at most, whatever expiry is asked for."""
    from datetime import datetime

    from control_plane import clock

    p = project
    main = next(b for b in resources(sc, p, "branch") if b["name"] == "main")
    r = sc.post(f"/v1/projects/{p['pid']}/resources", headers=p["h"],
                json={"service": "mercury", "kind": "branch", "name": "long", "parent_id": main["parent_id"],
                      "spec": {"from_branch": main["id"], "ttl_s": 30 * 86400}})
    assert r.status_code == 202, r.text
    run(sapp, 10)
    br = next(b for b in resources(sc, p, "branch") if b["name"] == "long")
    left = (datetime.fromisoformat(br["expires_at"]).replace(tzinfo=None) - clock.now().replace(tzinfo=None)).total_seconds()
    assert 6.9 * 86400 < left <= 7 * 86400, left


@needs_pg
def test_advisor_fixes_run_as_written_and_row_counts_follow_a_bulk_load(sc, project):
    """Staging: Claude Code found that the advisor's fix named an "owner" column the table didn't
    have, and list_tables said "about 0 rows" right after 50,000 were inserted."""
    p = project
    sql(sc, p, "create table orders (id bigint generated by default as identity primary key, region text);"
               "alter table orders enable row level security;"
               "insert into orders (region) select 'eu' from generate_series(1, 5000)")
    a = agent_token(sc, p)
    t = call(sc, p, a["token"], "list_tables")["structuredContent"]["tables"][0]
    assert t["rows_estimate"] >= 4000, t

    def fixes():
        adv = call(sc, p, a["token"], "get_advisors")["structuredContent"]["advisors"]
        return [x["fix"] for x in adv if x.get("table") == "orders" and "policy" in x.get("fix", "")]

    [fix] = fixes()                     # no owner column: add one, then the policy
    assert "add column user_id uuid default auth.uid()" in fix
    r = sc.post(f"{p['base']}/pg/v1/query", json={"query": fix}, headers=p["service"])
    assert r.status_code == 200, r.text
    assert not fixes()
    # An existing owner column is used; a missing INSERT gets WITH CHECK, which is what Postgres accepts.
    sql(sc, p, "create table posts (id serial primary key, author_id uuid default auth.uid());"
               "alter table posts enable row level security;"
               "create policy r on posts for select using (author_id = auth.uid());"
               "create policy u on posts for update using (author_id = auth.uid());"
               "create policy d on posts for delete using (author_id = auth.uid())")
    adv = call(sc, p, a["token"], "get_advisors")["structuredContent"]["advisors"]
    [fix] = [x["fix"] for x in adv if x.get("table") == "posts" and "No policy allows" in x["title"]]
    assert fix == 'create policy "own rows insert" on public.posts for insert with check (author_id = auth.uid());'
    assert sc.post(f"{p['base']}/pg/v1/query", json={"query": fix}, headers=p["service"]).status_code == 200
