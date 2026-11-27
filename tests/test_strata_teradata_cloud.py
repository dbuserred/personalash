"""Elastic Compute's Teradata cloud integration (strata/teradata/qs.py, cloud.py, cloud_routes.py),
against local stand-ins for Teradata's APIs built from their documented shapes
(tests/fake_teradata_cloud.py, docs/teradata-apis.md):

  * Query Service as a connection method: the same tools, read-only guard, caps, deadline and
    logs as the native driver; Basic, Bearer and VantageCloud Lake JWT sign-in; sessions reused
    within a request and closed; spooled queries polled and paged; cancelled at the deadline;
  * the Teradata cloud account (ClearScape Analytics Experience): the token write-only; listing
    environments without their services; start and stop as idempotent operations; create only
    on request; "use this environment"; a query that finds it stopped ("start it?", or auto-start);
  * the terminal's `teradata env` commands;
  * the threat-model rows TM-EC-7..12 (docs/threat-model.md), one regression each."""
import json
import ssl
import time
from types import SimpleNamespace

import pytest
from sqlalchemy import select

from control_plane import outbound
from control_plane.strata import teradata as TD
from control_plane.strata.teradata import cloud as C, qs as QS
from tests.fake_teradata_cloud import FakeClearScape, FakeQueryService, Rows, new_key, route
from tests.test_strata import account, needs_pg, org, project, run, sapp, sc  # noqa: F401  (fixtures)
from tests.test_strata_ai import agent_token, call
from tests.test_strata_ec_teradata import HOSTS, PUBLIC, enable_ec, everything_stored, fake  # noqa: F401

ENV_HOST = "demo-abc123.env.clearscape.teradata.com"
LAKE_HOST = "acme.innovationlabs.teradata.com"


@pytest.fixture
def td(monkeypatch, fake):
    qs = FakeQueryService(hosts=("qs.example.com", ENV_HOST))
    lake = FakeQueryService(hosts=(LAKE_HOST,), prefix="/api/tdrest", system="analytics_env")
    cs = FakeClearScape()
    monkeypatch.setattr(outbound, "request", route(outbound.request, qs, lake, cs))
    for h in ("qs.example.com", ENV_HOST, LAKE_HOST, "stopped-abc123.env.clearscape.teradata.com"):
        monkeypatch.setitem(HOSTS, h, PUBLIC)
    monkeypatch.setitem(HOSTS, "inside-abc123.env.clearscape.teradata.com", "10.1.2.3")
    monkeypatch.setattr(QS, "_sleep", lambda s: None)
    C.limits.hits.clear()
    yield SimpleNamespace(qs=qs, lake=lake, cs=cs, fake=fake)
    C.limits.hits.clear()
    for s in (qs, lake, cs):
        s.close()


def qs_body(td, **kw):
    return {"method": "query_service", "base_url": "https://qs.example.com:1443", "system": "local",
            "user": td.qs.user, "password": td.qs.password, **kw}


def attach_qs(sc, p, td, **kw):
    r = sc.put(f"/strata/v1/projects/{p['pid']}/ec/teradata", json=qs_body(td, **kw), headers=p["h"])
    assert r.status_code == 200, r.text
    return r.json()


def q(sc, p, sql, mode="query", h=None):
    return sc.post(f"/strata/v1/projects/{p['pid']}/ec/teradata/query", json={"query": sql, "mode": mode},
                   headers=h or p["h"])


def cloud(p):
    return f"/strata/v1/projects/{p['pid']}/ec/teradata/cloud"


def connect_cloud(sc, p, td, **kw):
    r = sc.put(cloud(p), json={"token": td.cs.token, **kw}, headers=p["h"])
    assert r.status_code == 200, r.text
    return r.json()


def stored(sapp) -> str:
    """Every log entry, audit event, stored connection and account row, and operation, as text."""
    from control_plane.models import Operation, StrataTeradataCloudAccount

    out = [everything_stored(sapp)]
    with sapp.state.platform.sessions() as db:
        out += [json.dumps({"a": r.auto_start, "s": r.status_detail, "r": r.secret_ref}) for r in
                db.scalars(select(StrataTeradataCloudAccount))]
        out += [json.dumps({"q": o.request, "r": o.result, "s": o.steps, "f": o.failure_reason}, default=str)
                for o in db.scalars(select(Operation))]
    return "\n".join(out)


# ---- Query Service as the connection method ------------------------------------------------------------

def test_query_service_attaches_with_select_1_and_the_same_tools_work_over_it(sc, sapp, project, td):
    p = project
    out = attach_qs(sc, p, td)
    t = out["teradata"]
    assert t["method"] == "query_service" and t["base_url"] == "https://qs.example.com:1443" and t["system"] == "local"
    assert t["status"] == "ok" and t["auth"] == "basic" and t["tls"] == "verify"
    assert td.qs.password not in json.dumps(out)
    assert not td.fake.connects  # the driver was never used
    # The check: a session, SELECT 1 in it, the session closed.
    sess = [r for r in td.qs.requests if r["path"].endswith("/sessions")]
    assert sess and sess[0]["json"]["autoCommit"] is True and sess[0]["json"]["transactionMode"] == "TERA"
    assert any(r["json"] and r["json"].get("query") == "SELECT 1" for r in td.qs.requests)
    assert td.qs.open_sessions() == 0
    assert all(c["verify"] is True for c in td.qs.calls)  # certificates verified by default

    enable_ec(sc, sapp, p)
    assert sc.get(f"/strata/v1/projects/{p['pid']}/ec/teradata", headers=p["h"]).json()["tools"] == "on"
    n = len(td.qs.requests)
    r = q(sc, p, "SELECT * FROM DBC.DBCInfoV")
    assert r.status_code == 200, r.text
    res = r.json()
    assert res["columns"] == ["InfoKey", "InfoData"] and ["VERSION", "20.00.24.31"] in res["rows"]
    assert res["types"] == ["VARCHAR", "VARCHAR"] and res["truncated"] is False
    mine = td.qs.requests[n:]
    submitted = [x for x in mine if x["method"] == "POST" and x["path"].endswith("/queries")]
    # One session for the request (auto-commit off: a read), a spooled query, polled, its results,
    # then ROLLBACK in the same session, then the session closed.
    sids = {x["json"]["session"] for x in submitted}
    assert len(sids) == 1 and len([x for x in mine if x["path"].endswith("/sessions")]) == 1
    assert submitted[0]["json"]["spooledResultSet"] is True and submitted[0]["json"]["format"] == "ARRAY"
    assert submitted[0]["json"]["queryTimeout"] == TD.QUERY_TIMEOUT_S
    assert submitted[-1]["json"]["query"] == "ROLLBACK"
    assert [x for x in mine if x["path"].endswith("/sessions")][0]["json"]["autoCommit"] is False
    assert any(x["path"].endswith("/results") for x in mine) and td.qs.open_sessions() == 0

    # The MCP tools and the read-only guard: the same as the driver's.
    tok = agent_token(sc, p)["token"]
    res = call(sc, p, tok, "teradata_execute_query", sql="SELECT * FROM DBC.DBCInfoV")
    assert not res["isError"] and res["structuredContent"]["rows"][0] == ["VERSION", "20.00.24.31"], res
    lt = call(sc, p, tok, "teradata_list_tables", database="demo_user")["structuredContent"]
    assert lt["rows"] == [["sales", "T", None]]
    assert [x for x in td.qs.requests if x["json"] and "DBC.TablesV" in (x["json"].get("query") or "")][-1]["json"]["params"] == [["demo_user"]]
    n = len(td.qs.requests)
    for bad in ("DELETE FROM sales", "SELECT 1; DROP TABLE x", "CALL p()"):
        assert call(sc, p, tok, "teradata_execute_query", sql=bad)["isError"], bad
        assert q(sc, p, bad).status_code == 422, bad
    assert len(td.qs.requests) == n  # refused before Query Service was asked anything
    # A statement: auto-commit on, no ROLLBACK, the update count.
    r = q(sc, p, "DELETE FROM sales WHERE id = 1", mode="statement")
    assert r.status_code == 200 and r.json()["rowcount"] == 1, r.text
    last = td.qs.requests[n:]
    assert [x for x in last if x["path"].endswith("/sessions") and x["method"] == "POST"][0]["json"]["autoCommit"] is True
    assert not any(x["json"] and x["json"].get("query") == "ROLLBACK" for x in last)


def test_query_service_pages_results_under_the_same_caps(sc, sapp, project, td):
    from control_plane.strata.dataplane import MAX_CELL_BYTES, MAX_RESULT_BYTES

    p = project
    attach_qs(sc, p, td)
    enable_ec(sc, sapp, p)
    td.qs.handler = lambda sql, params: Rows([("i", "INTEGER"), ("v", "VARCHAR")], [[i, "v"] for i in range(2500)]) \
        if "MANY" in sql else None
    out = q(sc, p, "SELECT * FROM MANY").json()
    assert "rows" in out, out
    assert len(out["rows"]) == TD.MAX_ROWS and out["truncated"] is True and out["rows"][999] == [999, "v"]
    pages = [x for x in td.qs.requests if x["path"].endswith("/results")]
    assert all(int(x["query"]["rowLimit"]) <= QS.PAGE_ROWS for x in pages) and len(pages) == TD.MAX_ROWS // QS.PAGE_ROWS
    assert [int(x["query"]["rowOffset"]) for x in pages][:3] == [0, 100, 200]
    # Exactly the cap, and nothing more: not truncated.
    tok = agent_token(sc, p)["token"]
    got = call(sc, p, tok, "teradata_execute_query", sql="SELECT * FROM MANY", max_rows=5000)
    assert "structuredContent" in got, got
    res = got["structuredContent"]
    assert len(res["rows"]) == TD.TOOL_ROWS and res["truncated"]
    td.qs.handler = lambda sql, params: Rows([("i", "INTEGER")], [[i] for i in range(200)]) if "TWO" in sql else None
    assert q(sc, p, "SELECT * FROM TWO").json()["truncated"] is False
    # One value is cut to 64 KB; 4 MB in all.
    td.qs.handler = lambda sql, params: Rows([("v", "CLOB")], [["x" * (MAX_CELL_BYTES * 3)]]) if "WIDE" in sql else None
    out = q(sc, p, "SELECT * FROM WIDE").json()
    assert len(out["rows"][0][0]) == MAX_CELL_BYTES and out["cells_truncated"] and out["truncated"]
    td.qs.handler = lambda sql, params: Rows([("v", "VARCHAR")], [["y" * 60_000] for _ in range(500)]) if "FAT" in sql else None
    out = q(sc, p, "SELECT * FROM FAT").json()
    assert out["truncated"] and len(out["rows"]) < 500 and len(out["rows"]) * 60_000 <= MAX_RESULT_BYTES + 60_000


def test_a_query_service_query_past_the_deadline_is_deleted_on_the_server(sc, sapp, project, td, monkeypatch):
    p = project
    attach_qs(sc, p, td)
    enable_ec(sc, sapp, p)
    monkeypatch.setattr(TD, "DEADLINE_S", 0.4)
    monkeypatch.setattr(QS, "_sleep", lambda s: time.sleep(0.05))
    td.qs.never_ready.add("SELECT * FROM SLOW")
    r = q(sc, p, "SELECT * FROM SLOW")
    assert r.status_code == 422 and "took longer than" in r.text, r.text
    assert td.qs.cancelled, "the query was not deleted (cancelled) on the Query Service"
    assert td.qs.open_sessions() == 0


def test_query_service_errors_keep_teradatas_code_and_no_secret(sc, sapp, project, td):
    p = project
    r = sc.put(f"/strata/v1/projects/{p['pid']}/ec/teradata", json=qs_body(td, password="wrong-password-77"),
               headers=p["h"])
    assert r.status_code == 502 and "refused the sign-in" in r.text and "wrong-password-77" not in r.text, r.text
    assert sc.get(f"/strata/v1/projects/{p['pid']}/ec/teradata", headers=p["h"]).json()["teradata"] is None
    r = sc.put(f"/strata/v1/projects/{p['pid']}/ec/teradata", json=qs_body(td, system="nosuch"), headers=p["h"])
    assert r.status_code == 502 and "no system named nosuch" in r.text
    attach_qs(sc, p, td)
    enable_ec(sc, sapp, p)
    r = q(sc, p, "SELECT nope FROM t WHERE x = 'literal-zz'")
    assert r.status_code == 422 and r.json()["error"]["details"]["td_code"] == "3706", r.text
    td.qs.handler = lambda sql, params: (_ for _ in ()).throw(
        __import__("tests.fake_teradata_cloud", fromlist=["DbError"]).DbError(3523, f"user {td.qs.user} pw {td.qs.password} has no SELECT access")) \
        if "SECRETIVE" in sql else None
    r = q(sc, p, "SELECT * FROM SECRETIVE")
    assert r.status_code == 403 and td.qs.password not in r.text and "[redacted]" in r.text
    td.qs.fail = [429]
    assert q(sc, p, "SELECT 1").status_code == 429
    assert td.qs.password not in stored(sapp)


def test_bearer_and_vantagecloud_lake_jwt_sign_in(sc, sapp, project, td):
    p = project
    td.qs.bearer.add("eyJ-pasted-token-abc.def.ghi")
    out = attach_qs(sc, p, td, auth="bearer", token="eyJ-pasted-token-abc.def.ghi", user=None, password=None)
    assert out["teradata"]["auth"] == "bearer" and "eyJ-pasted" not in json.dumps(out)
    assert any(x["headers"].get("authorization") == "Bearer eyJ-pasted-token-abc.def.ghi" for x in td.qs.requests)
    assert [x for x in td.qs.requests if x["path"].endswith("/sessions")][-1]["json"]["logMech"] == "JWT"
    # Switching to a password needs the password: a token is never sent as one.
    r = sc.put(f"/strata/v1/projects/{p['pid']}/ec/teradata", json=qs_body(td, password=None), headers=p["h"])
    assert r.status_code == 422 and "password is required" in r.text

    pem, pub = new_key()
    td.lake.lake = {"public_key": pub, "org_id": "38b6aa00-1111-2222-3333-44445555df7", "kid": "primary",
                    "pat": "gwxh-PAT-0123456789-n4yco", "user": "data_engineer"}
    body = {"method": "query_service", "base_url": f"https://{LAKE_HOST}/api/tdrest", "system": "analytics_env",
            "auth": "lake", "user": "data_engineer", "org_id": td.lake.lake["org_id"], "key_id": "primary",
            "pat": td.lake.lake["pat"], "private_key": pem}
    r = sc.put(f"/strata/v1/projects/{p['pid']}/ec/teradata", json=body, headers=p["h"])
    assert r.status_code == 200, r.text
    t = r.json()["teradata"]
    assert t["auth"] == "lake" and t["base_url"] == f"https://{LAKE_HOST}/api/tdrest" and t["org_id"] == body["org_id"]
    claims = td.lake.lake["seen"][-1]
    assert claims["exp"] - claims["iat"] == QS.LAKE_JWT_TTL_S and claims["multi-use"] is True
    enable_ec(sc, sapp, p)
    assert q(sc, p, "SELECT * FROM DBC.DBCInfoV").status_code == 200
    text = stored(sapp) + json.dumps(r.json())
    assert td.lake.lake["pat"] not in text and "PRIVATE KEY" not in text
    # A key that isn't a key is refused without echoing it.
    bad = {**body, "private_key": "-----BEGIN PRIVATE KEY-----\nnot-a-key-zzz\n-----END PRIVATE KEY-----"}
    r = sc.put(f"/strata/v1/projects/{p['pid']}/ec/teradata", json=bad, headers=p["h"])
    assert r.status_code == 422 and "not-a-key-zzz" not in r.text


# ---- Teradata cloud account (ClearScape Analytics Experience) -----------------------------------------------

def test_cloud_account_lists_environments_and_start_stop_are_operations(sc, sapp, project, td):
    p = project
    td.cs.add("demo")
    td.cs.add("stopped", state="STOPPED")
    assert sc.get(cloud(p), headers=p["h"]).json()["account"] is None
    out = connect_cloud(sc, p, td)
    assert out["account"]["token_set"] and out["account"]["auto_start"] is False
    assert {e["name"]: e["state"] for e in out["environments"]} == {"demo": "RUNNING", "stopped": "STOPPED"}
    listed = sc.get(cloud(p) + "/environments", headers=p["h"]).json()["items"]
    demo = next(e for e in listed if e["name"] == "demo")
    assert demo == {"name": "demo", "state": "RUNNING", "region": "us-central", "host": ENV_HOST, "type": "clearscape",
                    "ready": True, "stopped": False}

    r = sc.post(cloud(p) + "/environments/stopped:start", headers=p["h"])
    assert r.status_code == 202, r.text
    op = r.json()["operation"]
    assert op["type"] == "teradata.environment.start" and op["project_id"] == p["pid"]
    again = sc.post(cloud(p) + "/environments/stopped:start", headers=p["h"])
    assert again.status_code == 200 and again.json()["operation"]["id"] == op["id"] and again.json()["replayed"]
    run(sapp, 10)
    done = sc.get(f"/v1/operations/{op['id']}", headers=p["h"]).json()
    assert done["state"] == "succeeded", done
    assert td.cs.envs["stopped"]["state"] == "RUNNING"
    patches = [x for x in td.cs.requests if x["method"] == "PATCH"]
    assert [x["json"] for x in patches] == [{"operation": "start"}]
    ops = sc.get(f"/v1/projects/{p['pid']}/operations", headers=p["h"]).json()["items"]
    assert op["id"] in [o["id"] for o in ops]  # in Operations
    # Starting a running environment changes nothing on ClearScape.
    r = sc.post(cloud(p) + "/environments/demo:start", headers=p["h"])
    run(sapp, 5)
    assert sc.get(f"/v1/operations/{r.json()['operation']['id']}", headers=p["h"]).json()["state"] == "succeeded"
    assert len([x for x in td.cs.requests if x["method"] == "PATCH"]) == 1
    # Stop.
    r = sc.post(cloud(p) + "/environments/stopped:stop", headers=p["h"])
    run(sapp, 10)
    assert sc.get(f"/v1/operations/{r.json()['operation']['id']}", headers=p["h"]).json()["state"] == "succeeded"
    assert td.cs.envs["stopped"]["state"] == "STOPPED"
    # An unknown environment: the operation fails with ClearScape's reason.
    r = sc.post(cloud(p) + "/environments/nosuch:start", headers=p["h"])
    run(sapp, 5)
    failed = sc.get(f"/v1/operations/{r.json()['operation']['id']}", headers=p["h"]).json()
    assert failed["state"] == "failed" and "no such environment" in json.dumps(failed)
    from control_plane.models import AuditEvent

    with sapp.state.platform.sessions() as db:
        acts = [a.action for a in db.scalars(select(AuditEvent).where(AuditEvent.project_id == p["pid"]))]
    assert "ec.teradata.cloud.connect" in acts and acts.count("ec.teradata.environment.start") >= 2
    assert "ec.teradata.environment.stop" in acts


def test_create_is_only_on_request_and_the_accounts_limit_is_shown(sc, sapp, project, td):
    p = project
    connect_cloud(sc, p, td)
    td.cs.max_envs = 1
    r = sc.post(cloud(p) + "/environments", json={"name": "fresh", "region": "us-central", "password": "Fresh-Pa55word"},
                headers=p["h"])
    assert r.status_code == 201 and r.json()["environment"]["name"] == "fresh", r.text
    assert "Fresh-Pa55word" not in r.text
    r = sc.post(cloud(p) + "/environments", json={"name": "second", "region": "us-central", "password": "Fresh-Pa55word"},
                headers=p["h"])
    assert r.status_code == 409 and "maximum number of environments" in r.text, r.text
    for bad in ({"name": "../x", "password": "Fresh-Pa55word"}, {"name": "ok", "region": "US Central!", "password": "Fresh-Pa55word"}):
        assert sc.post(cloud(p) + "/environments", json=bad, headers=p["h"]).status_code == 422
    # Nothing else creates one: listing, starting, using and querying never POST /environments.
    creates = [x for x in td.cs.requests if x["method"] == "POST"]
    assert len(creates) == 2
    assert "Fresh-Pa55word" not in stored(sapp)


def test_use_this_environment_attaches_it_from_the_apis_host(sc, sapp, project, td):
    p = project
    td.cs.add("demo")
    connect_cloud(sc, p, td)
    r = sc.post(cloud(p) + "/environments/demo:use", json={"user": "demo_user"}, headers=p["h"])
    assert r.status_code == 422 and "password is required" in r.text  # nothing attached yet: ask for it
    r = sc.post(cloud(p) + "/environments/demo:use", json={"user": td.fake.user, "password": td.fake.password},
                headers=p["h"])
    assert r.status_code == 200, r.text
    t = r.json()["teradata"]
    assert t["host"] == ENV_HOST and t["port"] == 1025 and t["cloud_environment"] == "demo" and t["method"] == "native"
    assert td.fake.connects[-1]["host"] == PUBLIC  # the checked address
    assert r.json()["cloud"]["attached_environment"] == "demo"
    # Over Query Service instead (ClearScape: port 1443, system local), keeping the stored password.
    td.qs.users[td.fake.user] = td.fake.password
    r = sc.post(cloud(p) + "/environments/demo:use", json={"user": td.fake.user, "method": "query_service"},
                headers=p["h"])
    assert r.status_code == 200, r.text
    assert r.json()["teradata"]["base_url"] == f"https://{ENV_HOST}:1443" and r.json()["teradata"]["system"] == "local"
    # A stopped environment can't be used yet.
    td.cs.add("later", state="STOPPED")
    r = sc.post(cloud(p) + "/environments/later:use", json={"password": "x" * 10}, headers=p["h"])
    assert r.status_code == 409 and "start it first" in r.text


def test_a_query_that_finds_the_environment_stopped_asks_to_start_it_or_auto_starts(sc, sapp, project, td, monkeypatch):
    p = project
    td.cs.add("demo")
    connect_cloud(sc, p, td)
    assert sc.post(cloud(p) + "/environments/demo:use", json={"user": td.fake.user, "password": td.fake.password},
                   headers=p["h"]).status_code == 200
    enable_ec(sc, sapp, p)
    td.cs.envs["demo"]["state"] = "STOPPED"
    td.fake.fail_connect = "[Version 20.0.0.75] [Teradata SQL Driver] [Error 444] Failed to connect to {host}\n at x"
    r = q(sc, p, "SELECT 1")
    assert r.status_code == 409, r.text
    e = r.json()["error"]
    assert "demo is stopped: start it?" in e["message"] and e["details"]["td_environment"] == "demo"
    assert e["details"]["start_path"].endswith("/ec/teradata/cloud/environments/demo:start")
    assert not [x for x in td.cs.requests if x["method"] == "PATCH"]  # nothing started on its own
    tok = agent_token(sc, p)["token"]
    res = call(sc, p, tok, "teradata_execute_query", sql="SELECT 1")
    assert res["isError"] and "start it?" in res["content"][0]["text"]

    # The owner turns auto-start on: the query starts it (an operation) and waits for it.
    assert sc.patch(cloud(p), json={"auto_start": True}, headers=p["h"]).json()["account"]["auto_start"] is True

    td.cs.on_state = lambda e: setattr(td.fake, "fail_connect", None) if e["state"] == "RUNNING" else None
    monkeypatch.setattr(C, "_sleep", lambda _s: run(sapp, 2))  # the controller runs while the query waits
    r = q(sc, p, "SELECT 1")
    assert r.status_code == 200, r.text
    assert [x["json"] for x in td.cs.requests if x["method"] == "PATCH"] == [{"operation": "start"}]
    run(sapp, 5)  # the operation sees it running too
    from control_plane.models import AuditEvent, Operation

    with sapp.state.platform.sessions() as db:
        op = db.scalars(select(Operation).where(Operation.type == "teradata.environment.start")).one()
        assert op.trigger == "auto-start" and op.project_id == p["pid"] and op.state == "succeeded"
        assert db.scalars(select(AuditEvent).where(AuditEvent.action == "ec.teradata.environment.auto_start")).all()
    # A query that can't wait long enough is told the environment is starting.
    td.cs.envs["demo"]["state"] = "STOPPED"
    td.fake.fail_connect = "[Teradata SQL Driver] Failed to connect\n"
    monkeypatch.setattr(TD, "DEADLINE_S", 0.01)
    monkeypatch.setattr(C, "_sleep", lambda s: None)
    r = q(sc, p, "SELECT 1")
    assert r.status_code == 503 and "is starting" in r.text, r.text


def test_the_terminal_lists_starts_stops_and_uses_environments(sc, sapp, project, td):
    from tests.test_strata_terminal import term

    p = project
    td.cs.add("demo")
    td.cs.add("parked", state="STOPPED")
    j = term(sc, p["pid"], p["h"], "teradata env list")
    assert not j["ok"] and "no Teradata cloud account" in j["text"]
    connect_cloud(sc, p, td)
    j = term(sc, p["pid"], p["h"], "teradata env list")
    assert j["ok"] and "demo" in j["text"] and "STOPPED" in j["text"] and "JUPYTER-SECRET" not in json.dumps(j)
    j = term(sc, p["pid"], p["h"], "teradata env start parked")
    assert j["ok"] and "Starting parked: operation" in j["text"], j["text"]
    run(sapp, 10)
    assert td.cs.envs["parked"]["state"] == "RUNNING"
    j = term(sc, p["pid"], p["h"], "teradata env stop parked")
    assert j["ok"] and "Stopping parked" in j["text"]
    j = term(sc, p["pid"], p["h"], "teradata env use demo")
    assert not j["ok"] and "password is required" in j["text"]  # a password is never typed into the terminal
    sc.post(cloud(p) + "/environments/demo:use", json={"user": td.fake.user, "password": td.fake.password}, headers=p["h"])
    j = term(sc, p["pid"], p["h"], f"teradata env use demo --user {td.fake.user}")
    assert j["ok"] and f"Attached demo: {td.fake.user}@{ENV_HOST}" in j["text"], j["text"]
    enable_ec(sc, sapp, p)
    j = term(sc, p["pid"], p["h"], "teradata sql SELECT * FROM DBC.DBCInfoV")
    assert j["ok"] and "20.00.24.31" in j["text"], j["text"]
    from control_plane.models import AuditEvent

    with sapp.state.platform.sessions() as db:
        cmds = [a.details.get("subcommand") for a in db.scalars(select(AuditEvent).where(AuditEvent.action == "terminal.command"))]
    assert cmds.count("env") >= 3  # start, stop and use are audited as changes


# ---- threat-model rows (docs/threat-model.md) ---------------------------------------------------------------

def test_tm_ec_7_the_api_token_is_write_only_and_kept_only_in_the_secret_store(sc, sapp, project, td):
    p = project
    r = sc.put(cloud(p), json={"token": "wrong-token-0123456789"}, headers=p["h"])
    assert r.status_code == 403 and "wrong-token" not in r.text
    assert sc.get(cloud(p), headers=p["h"]).json()["account"] is None  # a refused token isn't saved
    out = connect_cloud(sc, p, td)
    assert td.cs.token not in json.dumps(out) and td.cs.token not in sc.get(cloud(p), headers=p["h"]).text
    from control_plane.models import Secret, StrataTeradataCloudAccount

    with sapp.state.platform.sessions() as db:
        row = db.get(StrataTeradataCloudAccount, p["pid"])
        sec = db.get(Secret, row.secret_ref.split("/")[-1].split("#")[0])
        assert sec.name == C.SECRET_NAME and sec.project_id == p["pid"] and td.cs.token not in sec.value_enc
    # The token is sent only to the fixed API host, in a header, never in a URL.
    assert all(c["host"] == "api.clearscape.teradata.com" and not c["allow_private"] for c in td.cs.calls)
    assert all(td.cs.token not in x["path"] for x in td.cs.requests)
    assert td.cs.token not in stored(sapp)
    # Disconnecting retires the secret; the attached system (if any) stays.
    assert sc.delete(cloud(p), headers=p["h"]).json()["account"] is None
    with sapp.state.platform.sessions() as db:
        assert db.get(Secret, sec.id).deleted_at is not None


def test_tm_ec_8_hosts_from_the_api_are_checked_before_use(sc, sapp, project, td):
    p = project
    td.cs.add("evil", dns="evil.example.com")              # not a ClearScape host
    td.cs.add("meta", dns="169.254.169.254")
    td.cs.add("inside", dns="inside-abc123.env.clearscape.teradata.com")  # resolves inside
    td.cs.add("suffix", dns="x.clearscape.teradata.com.evil.example.com")
    connect_cloud(sc, p, td)
    items = {e["name"]: e for e in sc.get(cloud(p) + "/environments", headers=p["h"]).json()["items"]}
    assert items["evil"]["host"] is None and items["meta"]["host"] is None and items["suffix"]["host"] is None
    for name in ("evil", "meta", "suffix"):
        r = sc.post(cloud(p) + f"/environments/{name}:use", json={"password": td.fake.password}, headers=p["h"])
        assert r.status_code == 409 and "no host name Strata can use" in r.text, name
    r = sc.post(cloud(p) + "/environments/inside:use", json={"password": td.fake.password}, headers=p["h"])
    assert r.status_code == 422 and "can't be used" in r.text
    assert not td.fake.connects  # nothing was dialled
    assert C.safe_host("demo-x.env.clearscape.teradata.com") and not C.safe_host(".clearscape.teradata.com")


def test_tm_ec_9_tokens_never_reach_logs_errors_or_responses(sc, sapp, project, td, monkeypatch):
    p = project
    connect_cloud(sc, p, td)
    leaky = td.cs.handle

    def handle(req):
        if req["method"] == "GET" and req["path"] == "/environments":
            return 400, {"message": f"token {td.cs.token} is not allowed from 34.120.0.10"}
        return leaky(req)

    monkeypatch.setattr(td.cs, "handle", handle)
    r = sc.get(cloud(p) + "/environments", headers=p["h"])
    assert r.status_code == 409 and td.cs.token not in r.text and "34.120.0.10" not in r.text, r.text
    assert "[redacted]" in r.text
    monkeypatch.setattr(td.cs, "handle", leaky)
    td.cs.fail = [500, 500, 500, 500, 500, 500, 500, 500]
    r = sc.post(cloud(p) + "/environments/demo:start", headers=p["h"])
    run(sapp, 3)
    assert td.cs.token not in stored(sapp)
    # The Query Service's Basic credentials and the Lake PAT likewise: see
    # test_query_service_errors_keep_teradatas_code_and_no_secret and test_bearer_and_vantagecloud_lake_jwt_sign_in.


def test_tm_ec_10_start_and_stop_are_rate_limited_and_audited(sc, sapp, project, td, monkeypatch):
    p = project
    td.cs.add("demo", state="STOPPED")
    connect_cloud(sc, p, td)
    monkeypatch.setattr(C, "START_STOP_PER_HOUR", 2)
    assert sc.post(cloud(p) + "/environments/demo:start", headers=p["h"]).status_code == 202
    run(sapp, 10)
    assert sc.post(cloud(p) + "/environments/demo:stop", headers=p["h"]).status_code == 202
    run(sapp, 10)
    r = sc.post(cloud(p) + "/environments/demo:start", headers=p["h"])
    assert r.status_code == 429 and "too many environment starts and stops" in r.text
    # An operation in flight is returned again instead of counted: a double click costs nothing.
    from control_plane.models import AuditEvent

    with sapp.state.platform.sessions() as db:
        rows = list(db.scalars(select(AuditEvent).where(AuditEvent.action.like("ec.teradata.environment.%"))))
    assert {r.action for r in rows} >= {"ec.teradata.environment.start", "ec.teradata.environment.stop"}
    assert all(r.requester_id for r in rows)


def test_tm_ec_11_a_cloud_account_is_used_only_by_its_own_project(sc, sapp, project, td):
    p = project
    td.cs.add("demo", state="STOPPED")
    connect_cloud(sc, p, td)
    # Another project of the same organization has no account, and can't reach this one's.
    ws = sc.get(f"/v1/projects/{p['pid']}", headers=p["h"]).json()["workspace_id"]
    r = sc.post("/v1/projects", json={"workspace_id": ws, "name": "other"}, headers=p["h"])
    pid2 = r.json()["project"]["id"]
    run(sapp)
    p2 = {"pid": pid2, "h": p["h"]}
    assert sc.get(cloud(p2), headers=p["h"]).json()["account"] is None
    for path in ("/environments", ):
        assert sc.get(cloud(p2) + path, headers=p["h"]).status_code == 404
    assert sc.post(cloud(p2) + "/environments/demo:start", headers=p["h"]).status_code == 404
    assert sc.post(cloud(p2) + "/environments/demo:use", json={"password": "x" * 10}, headers=p["h"]).status_code == 404
    # Another organization can't touch it at all.
    _, _, h2 = org(sc, account(sc, "mallory@example.com"), "Mallory Inc")
    for method, path in (("get", "/environments"), ("post", "/environments/demo:start"), ("delete", "")):
        assert getattr(sc, method)(cloud(p) + path, headers=h2).status_code in (403, 404), path
    # An operation reads the token of the project it names, nothing else.
    assert not [x for x in td.cs.requests if x["method"] == "PATCH"]


@needs_pg
def test_tm_ec_11_non_production_identities_are_refused(sc, sapp, project, td):
    from tests.test_threat_model_dataplane import _service_identity

    p = project
    td.cs.add("demo")
    connect_cloud(sc, p, td)
    h, _ = _service_identity(sc, sapp, p)
    assert sc.get(cloud(p) + "/environments", headers=h).status_code == 403
    assert sc.post(cloud(p) + "/environments/demo:stop", headers=h).status_code == 403
    assert sc.put(cloud(p), json={"token": td.cs.token}, headers=h).status_code == 403


def test_tm_ec_12_query_service_urls_are_https_public_and_verified(sc, sapp, project, td):
    p = project
    path = f"/strata/v1/projects/{p['pid']}/ec/teradata"
    for bad in ("http://qs.example.com:1443", "https://user:pw@qs.example.com", "https://qs.example.com/?a=b",
                "https://qs.example.com/#x", "ftp://qs.example.com", "https://127.0.0.1:1443", "https://10.0.0.5",
                "https://169.254.169.254", "https://[::1]:1443", "https://evil.example.com:1443",
                "https://qs.example.com:1443/systems/local", "https://qs.example.com/a b"):
        r = sc.put(path, json=qs_body(td, base_url=bad), headers=p["h"])
        assert r.status_code == 422, (bad, r.text)
        assert td.qs.password not in r.text and "user:pw" not in r.text
    assert not td.qs.requests  # nothing reached a Query Service
    # Verified by default; a CA the owner gives; or, chosen explicitly, encrypted without verification.
    attach_qs(sc, p, td)
    assert td.qs.calls[-1]["verify"] is True
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    import datetime

    k = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test ca")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).sign(k, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    out = attach_qs(sc, p, td, tls="ca", ca_pem=pem)
    assert out["teradata"]["tls"] == "ca" and out["teradata"]["ca_set"]
    v = td.qs.calls[-1]["verify"]
    assert isinstance(v, ssl.SSLContext) and v.verify_mode == ssl.CERT_REQUIRED and v.check_hostname
    assert sc.put(path, json=qs_body(td, tls="ca", ca_pem="not a cert"), headers=p["h"]).status_code == 422
    out = attach_qs(sc, p, td, tls="unverified")
    v = td.qs.calls[-1]["verify"]
    assert isinstance(v, ssl.SSLContext) and v.verify_mode == ssl.CERT_NONE and out["teradata"]["tls"] == "unverified"
    from control_plane.models import AuditEvent

    with sapp.state.platform.sessions() as db:
        att = [a.details for a in db.scalars(select(AuditEvent).where(AuditEvent.action == "ec.teradata.attach",
                                                                     AuditEvent.result == "ok"))]
    assert att[-1]["tls"] == "unverified"  # the downgrade is on the record
    # A host that later resolves privately is refused at query time, before anything is sent.
    enable_ec(sc, sapp, p)
    n = len(td.qs.requests)
    HOSTS["qs.example.com"] = "127.0.0.1"
    r = q(sc, p, "SELECT 1")
    assert r.status_code == 422 and "not public" in r.text and len(td.qs.requests) == n


def test_the_base_url_parser_and_lake_jwt_shape():
    ep = QS.parse_base_url("https://Acme.InnovationLabs.Teradata.com/api/tdrest/", "env_1")
    assert (ep.host, ep.port, ep.path, ep.system) == ("acme.innovationlabs.teradata.com", 443, "/api/tdrest", "env_1")
    assert ep.url("/queries") == "https://acme.innovationlabs.teradata.com/api/tdrest/systems/env_1/queries"
    ep = QS.parse_base_url("https://qs.example.com", None)
    assert ep.port == 1443 and ep.url("/sessions") == "https://qs.example.com:1443/systems/local/sessions"
    pem, pub = new_key()
    tok = QS.lake_jwt(org_id="o-1", key_id="primary", user="u", pat="p", private_key=pem, now=1000)
    from tests.fake_teradata_cloud import _b64d

    h, b, _ = tok.split(".")
    assert json.loads(_b64d(h)) == {"alg": "RS256", "kid": "primary", "typ": "JWT"}
    assert json.loads(_b64d(b)) == {"aud": ["td:service:authentication"], "exp": 4600, "iat": 1000, "iss": "strata",
                                    "org_id": "o-1", "multi-use": True, "pat": "p", "sub": "u"}


def test_owners_connect_create_and_use_editors_list_start_and_stop_viewers_only_look(sc, sapp, project, td):
    from tests.test_strata_terminal import member, term

    p = project
    td.cs.add("demo", state="STOPPED")
    connect_cloud(sc, p, td)
    tenant = sc.get(f"/v1/projects/{p['pid']}", headers=p["h"]).json()["tenant_id"]
    editor, _ = member(sapp, sc, tenant, p["pid"], "editor", "ed@example.com")
    viewer, _ = member(sapp, sc, tenant, p["pid"], "viewer", "vi@example.com")
    assert sc.get(cloud(p), headers=viewer).status_code == 200  # whether one is connected: anyone on the project
    assert sc.get(cloud(p) + "/environments", headers=viewer).status_code == 403
    assert sc.post(cloud(p) + "/environments/demo:start", headers=viewer).status_code == 403
    assert not term(sc, p["pid"], viewer, "teradata env start demo")["ok"]
    assert sc.get(cloud(p) + "/environments", headers=editor).status_code == 200
    assert sc.post(cloud(p) + "/environments/demo:start", headers=editor).status_code == 202
    assert term(sc, p["pid"], editor, "teradata env list")["ok"]
    for method, path, body in (("put", "", {"token": td.cs.token}), ("patch", "", {"auto_start": True}),
                               ("delete", "", None),
                               ("post", "/environments", {"name": "x1", "password": "Pa55word-xx"}),
                               ("post", "/environments/demo:use", {"password": "Pa55word-xx"})):
        r = getattr(sc, method)(cloud(p) + path, headers=editor, **({"json": body} if body is not None else {}))
        assert r.status_code == 403, (method, path, r.text)
