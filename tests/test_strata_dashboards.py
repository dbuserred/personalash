"""Strata dashboards: widgets proposed from a table's profile, refreshed by hand or on a schedule
(one controller replica per refresh, a sleeping database left asleep), read-only, bounded, and
behind the same authorization as the rest of Strata."""
import dataclasses
import json
import threading
import time

import pytest
from sqlalchemy import select

from control_plane import clock
from tests.conftest import DATABASE_URL
from tests.test_strata import account, needs_pg, org, project, run, sapp, sc, sql  # noqa: F401  (fixtures)


@pytest.fixture
def settings(settings, tmp_path):
    """A store file instead of an in-memory one: two controller passes run in parallel threads here,
    each with its own connection."""
    if DATABASE_URL:
        return settings
    return dataclasses.replace(settings, database_url=f"sqlite:///{tmp_path}/cp.db")


def base(p):
    return f"/strata/v1/projects/{p['pid']}/dashboards"


ORDERS = ("create table orders (id bigint generated always as identity primary key, created_at timestamptz not null, "
          "status text, amount numeric(10,2), customer_id int, note text); "
          "insert into orders (created_at, status, amount, customer_id, note) "
          "select timestamptz '2026-10-01' + (g % 30) * interval '1 day', (array['paid','refunded','pending'])[1 + g % 3], "
          "g * 1.25, g % 17, 'note ' || g from generate_series(1, 300) g")


def widgets_by_title(d):
    return {w["title"]: w for w in d["widgets"]}


def controller(sapp):
    from control_plane.controller import Controller

    return Controller(sapp.state.platform)


def due(sapp, did, minutes=6):
    """Make the dashboard due now."""
    from control_plane.models import StrataDashboard

    with sapp.state.platform.sessions() as db:
        d = db.get(StrataDashboard, did)
        d.next_refresh_at = clock.now()
        db.commit()


def logs(sapp, pid):
    from control_plane.models import LogEntry

    with sapp.state.platform.sessions() as db:
        return [(e.level, e.message, e.attrs) for e in db.scalars(
            select(LogEntry).where(LogEntry.project_id == pid, LogEntry.service == "strata-dashboard")
            .order_by(LogEntry.id))]


# ---- no engine needed ---------------------------------------------------------------------------

def test_proposals_cover_time_text_and_numeric_columns():
    from control_plane.strata.dashboards import propose

    profile = {"table": "orders", "rows": 300, "columns": [
        {"name": "id", "kind": "id", "distinct": 300},
        {"name": "created_at", "kind": "time", "distinct": 30, "min": "2026-10-01 00:00:00+00", "max": "2026-10-30 00:00:00+00"},
        {"name": "shipped_on", "kind": "time", "distinct": 30, "min": "2020-01-01", "max": "2026-10-30"},
        {"name": "status", "kind": "text", "distinct": 3},
        {"name": "note", "kind": "text", "distinct": 300},
        {"name": "amount", "kind": "number", "distinct": 300},
        {"name": "customer_id", "kind": "id", "distinct": 17}]}
    ws = propose(profile)
    charts = [(w["chart"], w["title"]) for w in ws]
    assert charts[0] == ("number", "Orders: rows")
    assert ("line", "Orders per day, by created at") in charts
    assert ("line", "Orders per week, by shipped on") in charts  # spans years: weekly
    assert ("bar", "Top status") in charts and not any("note" in t.lower() for _, t in charts)
    assert ("number", "Total amount") in charts and ("number", "Average amount") in charts
    hist = next(w for w in ws if w["title"] == "Distribution of amount")
    assert hist["chart"] == "bar" and hist["options"]["histogram"] and "width_bucket" in hist["query"]
    assert ws[-1]["chart"] == "table" and "ORDER BY \"created_at\" DESC" in ws[-1]["query"]
    assert not any("customer_id" in w["query"] for w in ws)  # identifiers aren't summed or charted


def test_results_are_capped_in_rows_and_bytes():
    from control_plane.strata.dashboards import MAX_BYTES, MAX_ROWS, bound

    out = bound({"columns": ["n"], "types": ["int4"], "rows": [[i] for i in range(10_000)]})
    assert len(out["rows"]) == MAX_ROWS and out["truncated"]
    out = bound({"columns": ["v"], "types": ["text"], "rows": [["x" * 60_000] for _ in range(100)]})
    assert len(json.dumps(out)) <= MAX_BYTES and out["truncated"] and 10 < len(out["rows"]) < 20
    small = bound({"columns": ["n"], "types": ["int4"], "rows": [[1]]})
    assert small == {"columns": ["n"], "types": ["int4"], "rows": [[1]], "truncated": False}


def test_results_count_column_names_and_types_against_the_cap():
    from control_plane.strata.dashboards import MAX_BYTES, MAX_COLUMNS, bound

    huge = {"columns": ["c" * 1000 + str(i) for i in range(2000)], "types": ["t" * 1000] * 2000,
            "rows": [list(range(2000)) for _ in range(50)]}
    out = bound(huge)
    assert len(json.dumps(out)) <= MAX_BYTES and out["truncated"] and out["columns_truncated"]
    assert len(out["columns"]) == len(out["types"]) == MAX_COLUMNS and all(len(c) <= 63 for c in out["columns"])
    assert out["rows"] and all(len(r) == MAX_COLUMNS for r in out["rows"])
    small = bound(huge, max_bytes=2048)
    assert len(json.dumps(small)) <= 2048 and small["rows"] == [] and small["truncated"]


def test_a_chart_is_picked_from_the_result_when_none_was_chosen():
    from control_plane.strata.dashboards import infer_chart

    assert infer_chart({"columns": ["n"], "types": ["int8"], "rows": [[3]]}) == {"chart": "number", "y": "n"}
    assert infer_chart({"columns": ["day", "n"], "types": ["timestamptz", "int8"], "rows": [["x", 1]] * 5})["chart"] == "line"
    assert infer_chart({"columns": ["status", "n"], "types": ["text", "int8"], "rows": [["a", 1]] * 3}) == \
        {"chart": "bar", "x": "status", "y": "n"}
    assert infer_chart({"columns": ["a", "b"], "types": ["text", "text"], "rows": []}) == {"chart": "table"}


# ---- on real Postgres -----------------------------------------------------------------------------

@needs_pg
def test_create_from_table_previews_then_saves_and_refreshes(sc, sapp, project):
    p = project
    sql(sc, p, ORDERS)
    r = sc.post(f"{base(p)}:from-table", json={"table": "orders", "preview": True}, headers=p["h"])
    assert r.status_code == 200, r.text
    prev = r.json()
    cols = {c["name"]: c for c in prev["profile"]["columns"]}
    assert prev["profile"]["rows"] == 300 and not prev["profile"]["rows_estimated"]
    assert cols["created_at"]["kind"] == "time" and cols["status"]["kind"] == "text" and cols["status"]["distinct"] == 3
    assert cols["amount"]["kind"] == "number" and cols["id"]["kind"] == "id" and cols["customer_id"]["kind"] == "id"
    assert cols["note"]["nulls_pct"] == 0 and cols["amount"]["min"] == "1.25"
    titles = [w["title"] for w in prev["widgets"]]
    assert titles == ["Orders: rows", "Orders per day, by created at", "Top status", "Total amount", "Average amount",
                      "Distribution of amount", "Latest orders"]
    assert sc.get(base(p), headers=p["h"]).json()["items"] == []  # a preview saves nothing

    # Keep all but the average; save; it is refreshed at once.
    keep = [w for w in prev["widgets"] if w["title"] != "Average amount"]
    r = sc.post(f"{base(p)}:from-table", json={"table": "orders", "widgets": keep, "refresh": "15m"}, headers=p["h"])
    assert r.status_code == 201, r.text
    d = r.json()
    assert d["title"] == "Orders overview" and d["refresh"] == "15m" and d["status"] == "ok" and d["next_refresh_at"]
    w = widgets_by_title(d)
    assert len(w) == 6 and all(x["error"] is None and x["refreshed_at"] for x in w.values())
    assert w["Orders: rows"]["result"]["rows"] == [[300]]
    assert sorted(r_[0] for r_ in w["Top status"]["result"]["rows"]) == ["paid", "pending", "refunded"]
    assert len(w["Orders per day, by created at"]["result"]["rows"]) == 30
    assert w["Total amount"]["result"]["rows"] == [["56437.50"]]
    hist = w["Distribution of amount"]["result"]["rows"]
    assert len(hist) == 20 and sum(r_[1] for r_ in hist) == 300
    assert len(w["Latest orders"]["result"]["rows"]) == 20
    # The refresh is in the project's logs, as source "dashboard".
    entries = logs(sapp, p["pid"])
    assert entries and entries[-1][2]["source"] == "dashboard" and entries[-1][2]["trigger"] == "manual"
    assert "Refreshed dashboard" in entries[-1][1]
    # Listed, fetched, renamed, reordered, deleted.
    assert [x["id"] for x in sc.get(base(p), headers=p["h"]).json()["items"]] == [d["id"]]
    order = [x["id"] for x in reversed(d["widgets"])]
    r = sc.patch(f"{base(p)}/{d['id']}", json={"title": "Orders", "order": order, "refresh": "off"}, headers=p["h"])
    assert r.status_code == 200, r.text
    assert [x["id"] for x in r.json()["widgets"]] == order and r.json()["next_refresh_at"] is None
    assert sc.patch(f"{base(p)}/{d['id']}", json={"order": order[:2]}, headers=p["h"]).status_code == 422
    assert sc.delete(f"{base(p)}/{d['id']}", headers=p["h"]).status_code == 204
    assert sc.get(f"{base(p)}/{d['id']}", headers=p["h"]).status_code == 404


@needs_pg
def test_from_query_add_edit_and_refresh_a_widget(sc, project):
    p = project
    sql(sc, p, ORDERS)
    r = sc.post(f"{base(p)}:from-query", json={"title": "Daily orders", "query":
                "select date_trunc('day', created_at) as day, status, count(*) as n from orders group by 1, 2"},
                headers=p["h"])
    assert r.status_code == 201, r.text
    d = r.json()
    w = d["widgets"][0]
    assert (w["chart"], w["x"], w["y"], w["group_by"]) == ("line", "day", "n", "status")  # picked from the result
    r = sc.post(f"{base(p)}/{d['id']}/widgets", json={"title": "Paid", "query": "select count(*) as n from orders where status = 'paid'"},
                headers=p["h"])
    assert r.status_code == 201 and r.json()["chart"] == "number" and r.json()["result"]["rows"] == [[100]], r.text
    wid = r.json()["id"]
    r = sc.patch(f"{base(p)}/{d['id']}/widgets/{wid}", json={"query": "select count(*) as n from orders where status = 'refunded'",
                                                            "title": "Refunded"}, headers=p["h"])
    assert r.json()["title"] == "Refunded" and r.json()["result"]["rows"] == [[100]]
    sql(sc, p, "insert into orders (created_at, status) values (now(), 'refunded')")
    r = sc.post(f"{base(p)}/{d['id']}/widgets/{wid}:refresh", headers=p["h"])
    assert r.status_code == 200 and r.json()["result"]["rows"] == [[101]], r.text
    r = sc.post(f"{base(p)}/{d['id']}:refresh", headers=p["h"])
    assert r.status_code == 200 and r.json()["status"] == "ok" and r.json()["last_refreshed_at"]
    assert sc.delete(f"{base(p)}/{d['id']}/widgets/{wid}", headers=p["h"]).status_code == 204
    assert len(sc.get(f"{base(p)}/{d['id']}", headers=p["h"]).json()["widgets"]) == 1


@needs_pg
def test_manual_refresh_keeps_results_within_the_caps(sc, project):
    p = project
    r = sc.post(base(p), json={"title": "Big", "widgets": [
        {"title": "many rows", "query": "select g from generate_series(1, 50000) g", "chart": "table"},
        {"title": "wide rows", "query": "select repeat('x', 60000) as v from generate_series(1, 100)", "chart": "table"},
        {"title": "huge cell", "query": "select repeat('y', 3000000) as v", "chart": "table"}]}, headers=p["h"])
    assert r.status_code == 201, r.text
    w = widgets_by_title(r.json())
    assert len(w["many rows"]["result"]["rows"]) == 2000 and w["many rows"]["result"]["truncated"]
    for t in ("wide rows", "huge cell"):
        res = w[t]["result"]
        assert res["truncated"] and len(json.dumps(res)) <= 1024 ** 2, t
    assert len(w["huge cell"]["result"]["rows"][0][0]) <= 64 * 1024
    assert len(r.content) < 4 * 1024 ** 2


@needs_pg
def test_widgets_are_read_only_and_one_failure_doesnt_stop_the_others(sc, sapp, project):
    p = project
    sql(sc, p, "create table t (v int); insert into t values (1), (2), (3)")
    bad = {"delete": "delete from t", "lock": "lock table t", "update": "update t set v = 0",
           "tail": "select 1; delete from t", "ddl": "create table evil (x int)",
           "fn": "select pg_terminate_backend(pg_backend_pid())", "missing": "select * from nope"}
    widgets = [{"title": k, "query": q, "chart": "table"} for k, q in bad.items()]
    widgets.append({"title": "good", "query": "select count(*) as n from t", "chart": "number"})
    r = sc.post(base(p), json={"title": "RO", "widgets": widgets}, headers=p["h"])
    assert r.status_code == 201, r.text
    d = r.json()
    w = widgets_by_title(d)
    for k in bad:
        assert w[k]["error"] and w[k]["result"] is None, (k, w[k])
    assert "read-only" in w["delete"]["error"] or "permission" in w["delete"]["error"]
    assert w["good"]["error"] is None and w["good"]["result"]["rows"] == [[3]]
    assert d["status"] == "partial" and d["note"] == f"{len(bad)} of {len(bad) + 1} widgets failed"
    assert sql(sc, p, "select count(*) from t")["rows"] == [[3]]
    assert sql(sc, p, "select count(*) from pg_tables where tablename = 'evil'")["rows"] == [[0]]
    # The same in a scheduled refresh: the pass records the errors and carries on.
    sc.patch(f"{base(p)}/{d['id']}", json={"refresh": "5m"}, headers=p["h"])
    due(sapp, d["id"])
    assert controller(sapp).refresh_dashboards() == 1
    w = widgets_by_title(sc.get(f"{base(p)}/{d['id']}", headers=p["h"]).json())
    assert w["good"]["result"]["rows"] == [[3]] and all(w[k]["error"] for k in bad)
    level, msg, attrs = logs(sapp, p["pid"])[-1]
    assert level == "warn" and attrs["trigger"] == "schedule" and attrs["failed"] == len(bad)


@needs_pg
def test_scheduled_refresh_runs_once_with_two_controllers_in_parallel(sc, sapp, project, monkeypatch):
    from control_plane.strata import dashboards as D

    p = project
    sql(sc, p, "create table t (v int); insert into t values (1)")
    r = sc.post(base(p), json={"title": "Sched", "refresh": "5m",
                               "widgets": [{"title": "n", "query": "select count(*) as n from t", "chart": "number"}]},
                headers=p["h"])
    did = r.json()["id"]
    first = r.json()["widgets"][0]["refreshed_at"]
    assert controller(sapp).refresh_dashboards() == 0  # not due yet
    sql(sc, p, "insert into t values (2)")
    calls = []
    real = D.run_widgets

    def slow(run, items, concurrency=1):
        calls.append(items)
        time.sleep(0.5)  # both passes are in flight at once
        return real(run, items, concurrency)

    monkeypatch.setattr(D, "run_widgets", slow)
    clock.advance(6 * 60)
    c1, c2 = controller(sapp), controller(sapp)
    gate = threading.Barrier(2)
    done = []

    def go(c):
        gate.wait()
        done.append(c.refresh_dashboards())

    ts = [threading.Thread(target=go, args=(c,)) for c in (c1, c2)]
    [t.start() for t in ts]
    [t.join(30) for t in ts]
    assert sorted(done) == [0, 1] and len(calls) == 1
    d = sc.get(f"{base(p)}/{did}", headers=p["h"]).json()
    assert d["widgets"][0]["result"]["rows"] == [[2]] and d["widgets"][0]["refreshed_at"] != first
    assert not d["refreshing"] and d["status"] == "ok"
    # Its next slot is a schedule's length away: another pass does nothing.
    assert c1.refresh_dashboards() == 0 and c2.refresh_dashboards() == 0 and len(calls) == 1
    assert logs(sapp, p["pid"])[-1][2]["trigger"] == "schedule"
    # A dead replica's lease runs out, and another replica takes the dashboard over.
    from control_plane.models import StrataDashboard

    with sapp.state.platform.sessions() as db:
        x = db.get(StrataDashboard, did)
        x.lease_owner, x.lease_until, x.next_refresh_at = "dead-replica", clock.now() + D.timedelta(seconds=60), clock.now()
        db.commit()
    assert c1.refresh_dashboards() == 0
    clock.advance(61)
    assert c1.refresh_dashboards() == 1


@needs_pg
def test_a_sleeping_database_is_not_woken_by_a_schedule(sc, sapp, project):
    from control_plane.models import Resource

    p = project
    sql(sc, p, "create table t (v int); insert into t values (1)")
    d = sc.post(base(p), json={"title": "Sleepy", "refresh": "hourly",
                               "widgets": [{"title": "n", "query": "select count(*) as n from t", "chart": "number"}]},
                headers=p["h"]).json()
    before = d["widgets"][0]["refreshed_at"]
    with sapp.state.platform.sessions() as db:
        ep = db.scalars(select(Resource).where(Resource.project_id == p["pid"], Resource.name == "main-rw")).one()
        ep.state = "suspended"
        db.commit()
    due(sapp, d["id"])
    c = controller(sapp)
    assert c.refresh_dashboards() == 0
    got = sc.get(f"{base(p)}/{d['id']}", headers=p["h"]).json()
    assert got["status"] == "paused" and "sleeps" in got["note"] and got["widgets"][0]["refreshed_at"] == before
    with sapp.state.platform.sessions() as db:
        assert db.get(Resource, ep.id).state == "suspended"  # still asleep
    assert "paused while the database sleeps" in logs(sapp, p["pid"])[-1][1]
    n_logs = len(logs(sapp, p["pid"]))
    due(sapp, d["id"])
    assert c.refresh_dashboards() == 0 and len(logs(sapp, p["pid"])) == n_logs  # logged once, not every pass
    # Awake again: the next look refreshes it.
    with sapp.state.platform.sessions() as db:
        db.get(Resource, ep.id).state = "ready"
        db.commit()
    clock.advance(301)
    assert c.refresh_dashboards() == 1
    assert sc.get(f"{base(p)}/{d['id']}", headers=p["h"]).json()["status"] == "ok"


@needs_pg
def test_an_internal_error_in_one_dashboard_never_breaks_the_pass(sc, sapp, project, monkeypatch):
    from control_plane.strata import dashboards as D

    p = project
    a = sc.post(base(p), json={"title": "A", "refresh": "5m", "widgets": [{"title": "n", "query": "select 1 as n"}]},
                headers=p["h"]).json()
    b = sc.post(base(p), json={"title": "B", "refresh": "5m", "widgets": [{"title": "n", "query": "select 2 as n"}]},
                headers=p["h"]).json()
    real = D.scheduled_runner

    def flaky(platform, db, proj, dash, cache, ready):
        if dash.id == a["id"]:
            raise RuntimeError("boom")
        return real(platform, db, proj, dash, cache, ready)

    monkeypatch.setattr(D, "scheduled_runner", flaky)
    due(sapp, a["id"])
    due(sapp, b["id"])
    assert controller(sapp).run_once() >= 1  # the whole pass, which must not raise
    got_a = sc.get(f"{base(p)}/{a['id']}", headers=p["h"]).json()
    got_b = sc.get(f"{base(p)}/{b['id']}", headers=p["h"]).json()
    assert not got_a["refreshing"] and got_a["next_refresh_at"] > clock.now().isoformat()
    assert got_b["status"] == "ok" and got_b["last_refreshed_at"] > b["last_refreshed_at"]


@needs_pg
def test_dashboards_on_an_analytics_session_are_read_only(sc, sapp, project):
    from tests.test_strata_db import analytics_session

    p = project
    sql(sc, p, ORDERS)
    sid = analytics_session(sc, sapp, p)
    assert sc.post(f"/strata/v1/projects/{p['pid']}/analytics/{sid}/import", json={"table": "orders"},
                   headers=p["h"]).status_code == 200
    r = sc.post(base(p), json={"title": "Duck", "source": "analytics", "session_id": sid, "widgets": [
        {"title": "n", "query": "select count(*) as n from orders"},
        {"title": "write", "query": "create table x as select 1"},
        {"title": "file", "query": "select * from read_csv('/etc/passwd')"}]}, headers=p["h"])
    assert r.status_code == 201, r.text
    w = widgets_by_title(r.json())
    assert w["n"]["result"]["rows"] == [[300]] and w["n"]["chart"] == "number"
    assert w["write"]["error"] and w["file"]["error"]
    tables = sc.get(f"/strata/v1/projects/{p['pid']}/analytics/{sid}/tables", headers=p["h"]).json()["tables"]
    assert [t["table_name"] for t in tables] == ["orders"]
    # A session from elsewhere isn't accepted.
    assert sc.post(base(p), json={"title": "x", "source": "analytics", "session_id": "res_00000000000000000000"},
                   headers=p["h"]).status_code == 422


@needs_pg
def test_viewers_see_but_cannot_change_and_other_orgs_see_nothing(sc, sapp, project):
    import uuid

    p = project
    d = sc.post(base(p), json={"title": "Mine", "widgets": [{"title": "n", "query": "select 1 as n"}]}, headers=p["h"]).json()
    si = sc.post(f"/v1/projects/{p['pid']}/service-identities", headers=p["h"],
                 json={"name": f"viewer-{uuid.uuid4().hex[:6]}", "role": "viewer"})
    assert si.status_code in (200, 201), si.text
    v = {"Authorization": f"Bearer {si.json()['token']}"}
    assert sc.get(base(p), headers=v).status_code == 200
    got = sc.get(f"{base(p)}/{d['id']}", headers=v)
    assert got.status_code == 200 and got.json()["widgets"][0]["result"]["rows"] == [[1]]
    for method, path, body in [("post", base(p), {"title": "x"}), ("patch", f"{base(p)}/{d['id']}", {"title": "x"}),
                               ("post", f"{base(p)}/{d['id']}:refresh", None), ("delete", f"{base(p)}/{d['id']}", None),
                               ("post", f"{base(p)}/{d['id']}/widgets", {"title": "x", "query": "select 1"}),
                               ("post", f"{base(p)}:from-table", {"table": "t", "preview": True}),
                               ("post", f"{base(p)}:from-query", {"title": "x", "query": "select 1"})]:
        r = getattr(sc, method)(path, headers=v, **({"json": body} if body is not None else {}))
        assert r.status_code == 403, (method, path, r.status_code, r.text)
    _, _, h2 = org(sc, account(sc, "mallory@example.com"), "Mallory Inc")
    assert sc.get(base(p), headers=h2).status_code == 404
    assert sc.get(f"{base(p)}/{d['id']}", headers=h2).status_code == 404
    assert sc.post(f"{base(p)}/{d['id']}:refresh", headers=h2).status_code == 404
    # Another project's dashboard ID through this project is not found.
    assert sc.get(f"/strata/v1/projects/{p['pid']}/dashboards/dsh_00000000000000000000", headers=p["h"]).status_code == 404


@needs_pg
def test_an_environment_bound_identity_is_refused_like_other_strata_endpoints(sc, sapp, project):
    from tests.test_threat_model_dataplane import _service_identity

    p = project
    sql(sc, p, "create table secrets (v text); insert into secrets values ('prod-only-secret')")
    d = sc.post(base(p), json={"title": "Prod", "widgets": [{"title": "v", "query": "select v from secrets"}]},
                headers=p["h"]).json()
    h, _ = _service_identity(sc, sapp, p)
    for method, path, body in [("get", base(p), None), ("get", f"{base(p)}/{d['id']}", None),
                               ("post", base(p), {"title": "x"}), ("post", f"{base(p)}/{d['id']}:refresh", None),
                               ("post", f"{base(p)}:from-query", {"title": "x", "query": "select v from secrets"})]:
        r = getattr(sc, method)(path, headers=h, **({"json": body} if body is not None else {}))
        assert r.status_code == 403 and "prod-only-secret" not in r.text, (method, path, r.status_code)
    hp, _ = _service_identity(sc, sapp, p, "production")
    assert sc.get(f"{base(p)}/{d['id']}", headers=hp).status_code == 200


@needs_pg
def test_ai_suggestions_are_optional_extras(sc, sapp, project):
    from tests.test_strata_ai import FakeClaude, Resp

    p = project
    sql(sc, p, ORDERS)
    # Not set up: the proposals still come, with a note.
    r = sc.post(f"{base(p)}:from-table", json={"table": "orders", "preview": True, "ai": True}, headers=p["h"])
    assert r.status_code == 200 and len(r.json()["widgets"]) == 7 and r.json()["ai_note"]
    fake = FakeClaude(Resp([{"type": "tool_use", "id": "t1", "name": "propose_widgets", "input": {"widgets": [
        {"title": "Revenue by status", "query": "select status, sum(amount) as revenue from public.orders group by 1",
         "chart": "bar", "x": "status", "y": "revenue"},
        {"title": "bad", "query": "", "chart": "pie"}]}}], "tool_use"))
    sapp.state.platform.assistant_client = fake
    r = sc.post(f"{base(p)}:from-table", json={"table": "orders", "preview": True, "ai": True}, headers=p["h"])
    out = r.json()
    assert r.status_code == 200 and out["ai_note"] is None and len(out["widgets"]) == 8
    assert out["widgets"][-1]["title"] == "Revenue by status" and out["widgets"][-1]["options"] == {"ai": True}
    assert "paid" not in json.dumps(fake.requests[0]["messages"])  # no text values are sent
