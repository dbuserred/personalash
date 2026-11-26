"""Strata observability: every data-plane request becomes a project log entry and a series point
(without secrets), alert rules watch error rate and latency, and the Operations page's listing."""
import json

from control_plane import clock
from tests.test_strata import account, needs_pg, org, project, run, sapp, sc, sql  # noqa: F401
from tests.test_strata_ai import agent_token, call


def flush(sapp):
    sapp.state.strata_obs.flush(sapp.state.platform)


def stored_logs(sapp, pid):
    from sqlalchemy import select

    from control_plane.models import LogEntry

    with sapp.state.platform.sessions() as db:
        return [(e.service, e.level, e.message, e.attrs) for e in
                db.scalars(select(LogEntry).where(LogEntry.project_id == pid).order_by(LogEntry.id))]


def strata_logs(sc, p, **params):
    r = sc.get(f"/v1/projects/{p['pid']}/logs", params=params, headers=p["h"])
    assert r.status_code == 200, r.text
    return [e for e in r.json()["items"] if e["service"].startswith("strata-")]


# ---- no engine needed ------------------------------------------------------------------------------

def test_data_plane_paths_and_sources():
    from control_plane.strata.obs import match

    pid = "prj_" + "a" * 20
    assert match(f"/p/{pid}/rest/v1/todos") == (pid, "rest")
    assert match(f"/p/{pid}/auth/v1/token") == (pid, "auth")
    assert match(f"/p/{pid}/storage/v1/object/b/x.png") == (pid, "storage")
    assert match(f"/p/{pid}/pg/v1/query") == (pid, "sql")
    assert match(f"/p/{pid}/mcp") == (pid, "mcp")
    assert match(f"/strata/v1/projects/{pid}/assistant") == (pid, "assistant")
    assert match(f"/strata/v1/projects/{pid}/analytics/res_x/query") == (pid, "analytics")
    assert match(f"/strata/v1/projects/{pid}/api") is None and match(f"/v1/projects/{pid}") is None


def test_the_buffer_is_bounded_and_a_failed_write_is_dropped_not_raised(monkeypatch):
    from control_plane.strata import obs

    r = obs.Recorder(maxlen=3)
    for i in range(5):
        r.observe("prj_" + "0" * 20, "rest", "GET", f"/p/x/rest/v1/t{i}", 200, 1.0)
    assert len(r.buf) == 3 and r.dropped == 2
    monkeypatch.setattr(obs, "write", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("db down")))
    assert r.flush(object()) == 0 and not r.buf  # logged and dropped


def test_operations_are_listed_and_filtered_by_state_and_type(sc, sapp):
    s = account(sc)
    o, t, h = org(sc, s)
    run(sapp, 5)
    r = sc.post("/v1/projects", json={"workspace_id": t["workspace_id"], "name": "ops"}, headers=h)
    pid = r.json()["operation"]["project_id"]
    run(sapp)
    items = sc.get(f"/v1/projects/{pid}/operations", headers=h).json()["items"]
    assert items and all(op["project_id"] == pid for op in items)
    types = {op["type"] for op in items}
    one = sorted(types)[0]
    only = sc.get(f"/v1/projects/{pid}/operations", params={"type": one}, headers=h).json()["items"]
    assert only and {op["type"] for op in only} == {one}
    ok = sc.get(f"/v1/projects/{pid}/operations", params={"state": "succeeded"}, headers=h).json()["items"]
    assert ok and all(op["state"] == "succeeded" for op in ok)
    assert sc.get(f"/v1/projects/{pid}/operations", params={"state": "failed"}, headers=h).json()["items"] == []
    # Each one's steps and timeline, as the page expands it.
    ev = sc.get(f"/v1/operations/{items[0]['id']}/events", headers=h).json()
    assert ev["operation_id"] == items[0]["id"] and isinstance(ev["events"], list)
    # Another organization sees none of it.
    _, _, h2 = org(sc, account(sc, "eve@example.com"), "Eve Co")
    assert sc.get(f"/v1/projects/{pid}/operations", headers=h2).status_code in (403, 404)
    assert sc.get(f"/v1/operations/{items[0]['id']}", headers=h2).status_code in (403, 404)


# ---- on real Postgres ---------------------------------------------------------------------------------

@needs_pg
def test_requests_become_logs_with_source_status_and_role_but_no_secrets(sc, sapp, project):
    p = project
    b, anon, svc = p["base"], p["anon"], p["service"]
    password = "hunter2-very-secret"
    sql(sc, p, "create table notes (id serial primary key, body text)")
    assert sc.get(f"{b}/rest/v1/notes?select=id&id=eq.1", headers=anon).status_code == 200
    r = sc.post(f"{b}/auth/v1/signup", json={"email": "ann@example.com", "password": password}, headers=anon)
    jwt = r.json()["access_token"]
    assert sc.get(f"{b}/auth/v1/user", headers={**anon, "Authorization": f"Bearer {jwt}"}).status_code == 200
    assert sc.post(f"{b}/auth/v1/token?grant_type=password", json={"email": "ann@example.com", "password": "nope"},
                   headers=anon).status_code == 401
    assert sc.get(f"{b}/storage/v1/bucket", headers=svc).status_code == 200
    assert sc.post(f"{b}/pg/v1/query", json={"query": "select nope"}, headers=svc).status_code == 422
    assert sc.get(f"{b}/rest/v1/notes", headers={"apikey": "not-a-key"}).status_code == 401
    tok = agent_token(sc, p)["token"]
    assert call(sc, p, tok, "list_tables")["isError"] is False
    flush(sapp)

    logs = strata_logs(sc, p, limit=200)
    by = {(e["attrs"]["source"], e["attrs"]["status"], e["attrs"].get("role")) for e in logs}
    assert ("rest", 200, "anon") in by
    assert ("auth", 200, "anon") in by and ("auth", 200, "authenticated") in by and ("auth", 401, "anon") in by
    assert ("storage", 200, "service_role") in by and ("sql", 422, "service_role") in by
    assert ("rest", 401, "unauthenticated") in by and ("mcp", 200, "agent") in by
    mcp_entry = next(e for e in logs if e["attrs"]["source"] == "mcp")
    assert mcp_entry["attrs"]["tool"] == "list_tables" and mcp_entry["attrs"]["path"] == f"/p/{p['pid']}/mcp"
    bad_sql = next(e for e in logs if e["attrs"]["source"] == "sql" and e["attrs"]["status"] == 422)
    assert bad_sql["level"] == "warn" and "nope" in bad_sql["attrs"]["error"]
    rest = next(e for e in logs if e["attrs"]["source"] == "rest" and e["attrs"]["status"] == 200)
    assert rest["attrs"]["path"] == f"/p/{p['pid']}/rest/v1/notes" and rest["attrs"]["latency_ms"] >= 0
    assert rest["message"] == f"GET /p/{p['pid']}/rest/v1/notes -> 200"  # no query string
    # Filters the Logs page uses: source, status class (level), text and time.
    assert {e["attrs"]["source"] for e in strata_logs(sc, p, service="strata-auth")} == {"auth"}
    assert all(e["attrs"]["status"] >= 400 for e in strata_logs(sc, p, level="warn"))
    assert all("token" in e["message"] for e in strata_logs(sc, p, q="token"))
    later = clock.now().isoformat()
    assert strata_logs(sc, p, since=later) == []
    # Not a key, a token, a password or an Authorization header anywhere in what was stored.
    everything = json.dumps(stored_logs(sapp, p["pid"]))
    for secret in (p["api"]["anon_key"], p["api"]["service_role_key"], jwt, password, tok, "grant_type"):
        assert secret not in everything


@needs_pg
def test_series_count_requests_and_server_errors(sc, sapp, project, monkeypatch):
    from control_plane import errors
    from control_plane.strata import dataplane

    p = project
    for _ in range(3):
        assert sc.get(f"{p['base']}/pg/v1/tables", headers=p["service"]).status_code == 200

    def broken(conn):
        raise errors.Unavailable("the engine is overloaded")

    monkeypatch.setattr(dataplane, "_tables", broken)
    assert sc.get(f"{p['base']}/pg/v1/tables", headers=p["service"]).status_code == 503
    flush(sapp)
    for metric in ("strata.requests", "strata.sql"):
        pts = sc.get(f"/v1/projects/{p['pid']}/metrics/series", params={"metric": metric, "minutes": 60},
                     headers=p["h"]).json()["points"]
        assert sum(x["count"] for x in pts) >= 4 and sum(x["errors"] for x in pts) == 1, (metric, pts)
        assert any(x["p95_ms"] is not None for x in pts)
    err = [e for e in strata_logs(sc, p, level="error")]
    assert err and err[0]["attrs"]["status"] == 503 and "overloaded" in err[0]["attrs"]["error"]


@needs_pg
def test_a_logging_failure_never_breaks_a_request(sc, sapp, project, monkeypatch):
    from control_plane.strata import obs

    def boom(*a, **k):
        raise RuntimeError("log store down")

    monkeypatch.setattr(obs, "write", boom)
    monkeypatch.setattr(obs, "FLUSH_EVERY_S", 0)  # flush after every response
    r = sc.post(f"{project['base']}/pg/v1/query", json={"query": "select 1 as one"}, headers=project["service"])
    assert r.status_code == 200 and r.json()["rows"] == [[1]]
    monkeypatch.setattr(sapp.state.strata_obs, "observe", boom)
    r = sc.get(f"{project['base']}/pg/v1/tables", headers=project["service"])
    assert r.status_code == 200


@needs_pg
def test_an_error_rate_rule_fires_and_clears(sc, sapp, project, monkeypatch):
    from control_plane import errors
    from control_plane.strata import dataplane

    p = project
    base = f"/v1/projects/{p['pid']}/alert-rules"
    r = sc.post(base, json={"name": "API errors", "metric": "error_rate_pct", "comparator": ">", "threshold": 20,
                            "window_minutes": 5, "severity": "critical"}, headers=p["h"])
    assert r.status_code == 201, r.text
    rule = r.json()
    assert rule["window_minutes"] == 5 and rule["state"] == "ok"
    r = sc.post(base, json={"name": "slow", "metric": "p95_latency_ms", "threshold": 60000}, headers=p["h"])
    assert r.status_code == 201 and r.json()["window_minutes"] == 5
    big = sc.post(base, json={"name": "big", "metric": "database_size_mb", "threshold": 1e6}, headers=p["h"]).json()
    assert big["window_minutes"] is None
    listed = sc.get(base, headers=p["h"]).json()
    assert {x["name"] for x in listed["items"]} == {"API errors", "slow", "big"}
    assert "error_rate_pct" in listed["metrics"] and "database_size_mb" in listed["metrics"]
    assert sc.delete(f"{base}/{big['id']}", headers=p["h"]).json() == {"deleted": True}
    assert len(sc.get(base, headers=p["h"]).json()["items"]) == 2

    sc.get(f"{p['base']}/pg/v1/tables", headers=p["service"])
    monkeypatch.setattr(dataplane, "_tables", lambda conn: (_ for _ in ()).throw(errors.Unavailable("down")))
    sc.get(f"{p['base']}/pg/v1/tables", headers=p["service"])
    flush(sapp)
    run(sapp, 2)
    rules = {x["name"]: x for x in sc.get(base, headers=p["h"]).json()["items"]}
    assert rules["API errors"]["state"] == "firing" and rules["API errors"]["last_value"] == 50.0
    assert rules["slow"]["state"] == "ok"
    tid = p["h"]  # the organization's token
    tenant = sc.get(f"/v1/projects/{p['pid']}", headers=tid).json()["tenant_id"]
    alerts = sc.get(f"/v1/tenants/{tenant}/alerts", params={"project_id": p["pid"]}, headers=p["h"]).json()["items"]
    fired = [a for a in alerts if a["kind"] == "metric"]
    assert len(fired) == 1 and "API errors" in fired[0]["reason"] and "over 5 min" in fired[0]["reason"]
    r = sc.post(f"/v1/alerts/{fired[0]['id']}/actions", json={"action": "acknowledge"}, headers=p["h"])
    assert r.status_code == 200 and r.json()["state"] == "acknowledged"
    # The window moves on: no recent errors, the rule clears and resolves its alert.
    clock.advance(10 * 60)
    run(sapp, 2)
    assert {x["name"]: x for x in sc.get(base, headers=p["h"]).json()["items"]}["API errors"]["state"] == "ok"
    assert sc.get(f"/v1/alerts/{fired[0]['id']}", headers=p["h"]).json()["state"] == "resolved"


@needs_pg
def test_other_organizations_and_viewers_are_refused(sc, sapp, project):
    p = project
    sc.get(f"{p['base']}/pg/v1/tables", headers=p["service"])
    flush(sapp)
    _, _, h2 = org(sc, account(sc, "mallory@example.com"), "Mallory Inc")
    for path in ("logs", "metrics/series", "alert-rules", "operations"):
        assert sc.get(f"/v1/projects/{p['pid']}/{path}", headers=h2).status_code in (403, 404), path
    assert sc.get(f"/strata/v1/projects/{p['pid']}/database", headers=h2).status_code in (403, 404)
    assert sc.post(f"/v1/projects/{p['pid']}/alert-rules", json={"name": "x", "metric": "error_rate_pct",
                                                                   "threshold": 1}, headers=h2).status_code in (403, 404)


@needs_pg
def test_database_size_and_connections_per_branch(sc, project):
    p = project
    r = sc.get(f"/strata/v1/projects/{p['pid']}/database", headers=p["h"])
    assert r.status_code == 200, r.text
    main = next(b for b in r.json()["branches"] if b["name"] == "main")
    assert r.json()["live"] and main["size_bytes"] > 1024 ** 2 and main["connections"] >= 0


@needs_pg
def test_numeric_values_keep_their_exact_text(sc, sapp, project):
    p = project
    sql(sc, p, "create table money (id int primary key, amount numeric(10,2), n bigint, f float8); "
               "insert into money values (1, 806663.00, 9007199254740993, 1.5), (2, 3138163.70, 7, 2)")
    out = sql(sc, p, "select amount, n, f from money order by id")
    assert out["rows"] == [["806663.00", "9007199254740993", 1.5], ["3138163.70", 7, 2.0]]
    assert out["types"] == ["numeric", "int8", "float8"]
    # MCP execute_sql answers the same way.
    tok = agent_token(sc, p)["token"]
    r = call(sc, p, tok, "execute_sql", query="select amount from money order by id")
    assert r["structuredContent"]["rows"] == [["806663.00"], ["3138163.70"]]
    # The REST API keeps JSON numbers (as PostgREST does).
    rows = sc.get(f"{p['base']}/rest/v1/money?select=amount&order=id.asc", headers=p["service"]).json()
    assert [x["amount"] for x in rows] == [806663.0, 3138163.7]


@needs_pg
def test_analytics_keeps_decimal_columns_exact(sc, sapp, project):
    from tests.test_strata_db import analytics_session

    p = project
    sql(sc, p, "create table money (id int, amount numeric(10,2)); insert into money values (1, 806663.00), "
               "(2, 3138163.70)")
    sid = analytics_session(sc, sapp, p)
    base = f"/strata/v1/projects/{p['pid']}/analytics/{sid}"
    assert sc.post(f"{base}/import", json={"table": "money"}, headers=p["h"]).status_code == 200
    r = sc.post(f"{base}/query", json={"query": "select amount from money order by id"}, headers=p["h"]).json()
    assert r["rows"] == [["806663.00"], ["3138163.70"]] and r["types"] == ["DECIMAL(10,2)"]
    flush(sapp)
    a = [e for e in strata_logs(sc, p, service="strata-analytics")]
    assert a and all(e["attrs"]["role"] == "dashboard" for e in a)

