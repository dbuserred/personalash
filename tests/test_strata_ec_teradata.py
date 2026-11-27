"""Elastic Compute on Teradata Vantage (strata/teradata, strata/ec.py), against a fake teradatasql
driver: attaching a system (checked with SELECT 1, password write-only), the readiness check when
EC is enabled, private-address refusals, the teradata_* tools on the MCP server and the assistant
(hidden without a connection, read-only by default, statements only for read-write agents and
editors, refused to non-production identities), result caps, logs without secrets or literals,
the per-project concurrency cap, and the syntax library."""
import dataclasses
import json
import socket
import sys
import threading

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from control_plane import create_app
from control_plane.strata import teradata as TD
from tests.fake_teradatasql import FakeTeradata, Result, db_error
from tests.test_strata import account, needs_pg, org, project, run, sapp, sc  # noqa: F401  (fixtures)
from tests.test_strata_ai import FakeClaude, Resp, agent_token, call, mcp

PUBLIC = "34.120.0.10"
HOSTS = {"td.example.com": PUBLIC, "evil.example.com": "127.0.0.1", "inside.example.com": "10.1.2.3",
         "meta.example.com": "169.254.169.254", "v6.example.com": "::1"}


@pytest.fixture
def fake(monkeypatch):
    """The fake driver as `teradatasql`, and DNS answers for the test host names."""
    f = FakeTeradata()
    monkeypatch.setitem(sys.modules, "teradatasql", f.module())
    real = socket.getaddrinfo

    def getaddrinfo(host, port, *a, **kw):
        if host in HOSTS:
            fam = socket.AF_INET6 if ":" in HOSTS[host] else socket.AF_INET
            return [(fam, socket.SOCK_STREAM, 6, "", (HOSTS[host], port))]
        if host.endswith(".example.com") or host.endswith(".invalid"):
            raise socket.gaierror("no such host")
        return real(host, port, *a, **kw)

    monkeypatch.setattr("control_plane.outbound.socket.getaddrinfo", getaddrinfo)
    return f


def td_body(fake, **kw):
    return {"host": "td.example.com", "user": fake.user, "password": fake.password, "database": "demo_user", **kw}


def attach(sc, p, fake, **kw):
    r = sc.put(f"/strata/v1/projects/{p['pid']}/ec/teradata", json=td_body(fake, **kw), headers=p["h"])
    assert r.status_code == 200, r.text
    return r.json()


def enable_ec(sc, sapp, p):
    r = sc.post(f"/v1/projects/{p['pid']}/services", json={"service": "ec"}, headers=p["h"])
    assert r.status_code == 202, r.text
    run(sapp, 12)
    return sc.get(f"/v1/operations/{r.json()['operation']['id']}", headers=p["h"]).json()


def services(sc, p):
    items = sc.get(f"/v1/projects/{p['pid']}/resources", headers=p["h"]).json()["items"]
    return {r["service"]: r for r in items if r["kind"] == "service"}


def tool_names(sc, p, token):
    return {t["name"] for t in mcp(sc, p, token, "tools/list").json()["result"]["tools"]}


def everything_stored(sapp) -> str:
    """Every log entry, audit event and secret row, as text: for "the password is nowhere"."""
    from control_plane.models import AuditEvent, LogEntry, StrataTeradataConnection

    sapp.state.strata_obs.flush(sapp.state.platform)
    with sapp.state.platform.sessions() as db:
        out = [json.dumps({"m": e.message, "a": e.attrs}, default=str) for e in db.scalars(select(LogEntry))]
        out += [json.dumps({"a": e.action, "d": getattr(e, "details", None)}, default=str)
                for e in db.scalars(select(AuditEvent))]
        out += [json.dumps({"p": r.params, "h": r.host, "s": r.status_detail}, default=str)
                for r in db.scalars(select(StrataTeradataConnection))]
    return "\n".join(out)


def ec_logs(sapp, pid):
    from control_plane.models import LogEntry

    sapp.state.strata_obs.flush(sapp.state.platform)
    with sapp.state.platform.sessions() as db:
        return [(e.message, e.attrs, e.level) for e in db.scalars(
            select(LogEntry).where(LogEntry.project_id == pid, LogEntry.service == "strata-ec").order_by(LogEntry.id))]


# ---- attaching a system -----------------------------------------------------------------------------

def test_attaching_checks_select_1_and_keeps_the_password_write_only(sc, sapp, project, fake):
    p = project
    out = attach(sc, p, fake)
    t = out["teradata"]
    assert t["status"] == "ok" and t["host"] == "td.example.com" and t["port"] == 1025 and t["user"] == "demo_user"
    assert out["tools"] == "syntax" or out["ec"] is None
    assert fake.password not in json.dumps(out) and "secret_ref" not in json.dumps(out)
    got = sc.get(f"/strata/v1/projects/{p['pid']}/ec/teradata", headers=p["h"]).json()
    assert got["teradata"]["status"] == "ok" and fake.password not in json.dumps(got)
    assert got["starter_query"] == "SELECT * FROM DBC.DBCInfoV"
    # The check signed in to the address it vetted, with no COP discovery or revocation fetches.
    kw = fake.connects[-1]
    assert kw["host"] == PUBLIC and kw["dbs_port"] == "1025" and kw["cop"] == "false" and kw["sslcrc"] == "DISABLE"
    assert kw["logon_timeout"] == str(TD.LOGON_TIMEOUT_S) and kw["request_timeout"] == str(TD.QUERY_TIMEOUT_S)
    assert kw["database"] == "demo_user" and kw["logmech"] == "TD2" and kw["sslmode"] == "PREFER"
    assert ("SELECT 1", None, True) in fake.requests
    # The password is in the secret store, encrypted; nowhere else.
    from control_plane.models import Secret, StrataTeradataConnection

    with sapp.state.platform.sessions() as db:
        row = db.get(StrataTeradataConnection, p["pid"])
        sec = db.get(Secret, row.secret_ref.split("/")[-1].split("#")[0])
        assert sec.name == "strata-teradata-password" and fake.password not in sec.value_enc
    assert fake.password not in everything_stored(sapp)

    # A change without a password keeps the stored one; a new one replaces it.
    out = attach(sc, p, fake, password=None, database="other")
    assert out["teradata"]["database"] == "other" and fake.connects[-1]["password"] == fake.password
    fake.password = "N3w-passw0rd"
    assert sc.put(f"/strata/v1/projects/{p['pid']}/ec/teradata", json=td_body(fake, password=None),
                  headers=p["h"]).status_code == 502  # the stored password no longer signs in
    attach(sc, p, fake)
    assert fake.connects[-1]["password"] == "N3w-passw0rd"

    # Removing it forgets the connection and retires the secret.
    r = sc.delete(f"/strata/v1/projects/{p['pid']}/ec/teradata", headers=p["h"])
    assert r.status_code == 200 and r.json()["teradata"] is None
    with sapp.state.platform.sessions() as db:
        assert db.get(StrataTeradataConnection, p["pid"]) is None
        assert db.get(Secret, sec.id).deleted_at is not None


def test_a_failed_check_saves_nothing_and_echoes_no_password_or_address(sc, sapp, project, fake):
    p = project
    r = sc.put(f"/strata/v1/projects/{p['pid']}/ec/teradata", json=td_body(fake, password="wrong-password-1"),
               headers=p["h"])
    assert r.status_code == 502, r.text
    err = r.json()["error"]
    assert "8017" in err["message"] and "wrong-password-1" not in r.text and err["details"]["td_code"] == "8017"
    assert sc.get(f"/strata/v1/projects/{p['pid']}/ec/teradata", headers=p["h"]).json()["teradata"] is None
    # A driver error that quotes the password and the address it dialled.
    fake.fail_connect = ("[Version 20.0.0.75] [Session 0] [Teradata SQL Driver] Failure: dial tcp {host}:1025 "
                         "logon password={password} refused\n at gosqldriver/teradatasql.(*teradataConnection)")
    r = sc.put(f"/strata/v1/projects/{p['pid']}/ec/teradata", json=td_body(fake), headers=p["h"])
    assert r.status_code == 502
    assert fake.password not in r.text and PUBLIC not in r.text and "gosqldriver" not in r.text
    assert "[redacted]" in r.text and "[address]" in r.text
    assert fake.password not in everything_stored(sapp)


def test_only_an_owner_attaches_and_the_driver_is_optional(sc, sapp, project, fake, monkeypatch):
    p = project
    for bad in ({"host": "https://td.example.com/x"}, {"logmech": "BROWSER"}, {"sslmode": "WHATEVER"}, {"port": 0}):
        r = sc.put(f"/strata/v1/projects/{p['pid']}/ec/teradata", json=td_body(fake, **bad), headers=p["h"])
        assert r.status_code == 422, (bad, r.text)
    assert not fake.connects
    s2 = account(sc, "mallory@example.com")
    _, _, h2 = org(sc, s2, "Mallory Inc")
    assert sc.put(f"/strata/v1/projects/{p['pid']}/ec/teradata", json=td_body(fake), headers=h2).status_code in (403, 404)
    # Without the driver installed the app still runs, and says so.
    monkeypatch.setitem(sys.modules, "teradatasql", None)
    r = sc.put(f"/strata/v1/projects/{p['pid']}/ec/teradata", json=td_body(fake), headers=p["h"])
    assert r.status_code == 503 and "driver isn't installed" in r.text
    assert sc.get(f"/strata/v1/projects/{p['pid']}/ec/teradata", headers=p["h"]).json()["driver_installed"] is False


# ---- private addresses (TM-EC-1) ----------------------------------------------------------------------

def test_private_loopback_link_local_and_metadata_hosts_are_refused(sc, project, fake):
    p = project
    for host in ("127.0.0.1", "10.0.0.5", "192.168.1.1", "169.254.169.254", "::1", "[fd00:ec2::254]", "100.64.0.1",
                 "evil.example.com", "inside.example.com", "meta.example.com", "v6.example.com", "nowhere.invalid",
                 "localhost", "0.0.0.0"):
        r = sc.put(f"/strata/v1/projects/{p['pid']}/ec/teradata", json=td_body(fake, host=host), headers=p["h"])
        assert r.status_code == 422, (host, r.text)
        assert "can't be used" in r.json()["error"]["message"], host
    assert not fake.connects  # nothing was dialled


def test_private_addresses_follow_the_platform_setting_but_metadata_never(settings, fake):
    app = create_app(dataclasses.replace(settings, strata_show_links=True, allow_private_webhooks=True))
    with TestClient(app) as c:
        s = account(c)
        o, t, h = org(c, s)
        run(app, 5)
        pid = c.post("/v1/projects", json={"workspace_id": t["workspace_id"], "name": "app"}, headers=h).json()["project"]["id"]
        run(app)
        path = f"/strata/v1/projects/{pid}/ec/teradata"
        assert c.put(path, json=td_body(fake, host="10.1.2.3"), headers=h).status_code == 200
        assert fake.connects[-1]["host"] == "10.1.2.3"
        for host in ("169.254.169.254", "meta.example.com"):
            assert c.put(path, json=td_body(fake, host=host), headers=h).status_code == 422, host


def test_a_host_that_later_resolves_privately_is_refused_at_query_time(sc, sapp, project, fake):
    p = project
    attach(sc, p, fake)
    enable_ec(sc, sapp, p)
    q = f"/strata/v1/projects/{p['pid']}/ec/teradata/query"
    assert sc.post(q, json={"query": "SELECT 1"}, headers=p["h"]).status_code == 200
    n = len(fake.connects)
    HOSTS["td.example.com"] = "127.0.0.1"  # DNS now points the name inside
    try:
        r = sc.post(q, json={"query": "SELECT 1"}, headers=p["h"])
        assert r.status_code == 422 and "not public" in r.text, r.text
        assert len(fake.connects) == n  # refused before dialling
    finally:
        HOSTS["td.example.com"] = PUBLIC


# ---- enabling EC ----------------------------------------------------------------------------------------

def test_enabling_ec_runs_the_teradata_readiness_check(sc, sapp, project, fake):
    p = project
    attach(sc, p, fake)
    fake.fail_connect = "[Version 20.0.0.75] [Teradata SQL Driver] Hostname lookup failed for {host}\n at go"
    op = enable_ec(sc, sapp, p)
    assert op["state"] == "failed", op
    text = json.dumps(op)
    assert "Teradata readiness check failed" in text and "could not connect" in text and fake.password not in text
    assert services(sc, p)["ec"]["state"] == "failed"
    st = sc.get(f"/strata/v1/projects/{p['pid']}/ec/teradata", headers=p["h"]).json()
    assert st["tools"] == "syntax"
    # Fixed: a retry of the same operation passes the check.
    fake.fail_connect = None
    before = len(fake.connects)
    r = sc.post(f"/v1/operations/{op['id']}:retry", headers=p["h"])
    assert r.status_code in (200, 202), r.text
    run(sapp, 12)
    assert sc.get(f"/v1/operations/{op['id']}", headers=p["h"]).json()["state"] == "succeeded"
    assert services(sc, p)["ec"]["state"] == "ready" and len(fake.connects) > before
    st = sc.get(f"/strata/v1/projects/{p['pid']}/ec/teradata", headers=p["h"]).json()
    assert st["tools"] == "on" and st["teradata"]["status"] == "ok"


def test_without_teradata_ec_stays_an_allocation_and_vector_never_needs_it(sc, sapp, project, monkeypatch):
    monkeypatch.setitem(sys.modules, "teradatasql", None)  # no driver at all
    p = project
    r = sc.post(f"/v1/projects/{p['pid']}/services", json={"service": "vector"}, headers=p["h"])
    assert r.status_code == 202, r.text
    run(sapp, 12)
    svc = services(sc, p)
    assert svc["ec"]["state"] == "ready" and svc["vector"]["state"] == "ready"
    assert svc["ec"]["outputs"]["allocation_id"].startswith("eca_")
    st = sc.get(f"/strata/v1/projects/{p['pid']}/ec/teradata", headers=p["h"]).json()
    assert st["teradata"] is None and st["tools"] == "syntax"


# ---- the tools --------------------------------------------------------------------------------------------

def test_tools_are_offered_only_with_ec_and_a_connection(sc, sapp, project, fake):
    p = project
    ro, rw = agent_token(sc, p), agent_token(sc, p, mode="read_write", name="Cursor")
    assert not [n for n in tool_names(sc, p, ro["token"]) if n.startswith("teradata_")]
    assert mcp(sc, p, ro["token"], "resources/list").json()["result"]["resources"] == []
    r = mcp(sc, p, ro["token"], "tools/call", {"name": "teradata_execute_query", "arguments": {"sql": "SELECT 1"}})
    assert "error" in r.json()
    enable_ec(sc, sapp, p)
    assert {n for n in tool_names(sc, p, ro["token"]) if n.startswith("teradata_")} == {"teradata_get_syntax_help"}
    attach(sc, p, fake)
    read = {"teradata_get_syntax_help", "teradata_execute_query", "teradata_explain_query", "teradata_describe_table",
            "teradata_list_tables", "teradata_list_databases"}
    assert {n for n in tool_names(sc, p, ro["token"]) if n.startswith("teradata_")} == read
    assert {n for n in tool_names(sc, p, rw["token"]) if n.startswith("teradata_")} == read | {"teradata_execute_statement"}
    specs = {t["name"]: t for t in mcp(sc, p, rw["token"], "tools/list").json()["result"]["tools"]}
    assert specs["teradata_execute_statement"]["annotations"]["destructiveHint"] is True
    assert specs["teradata_execute_query"]["annotations"]["readOnlyHint"] is True
    init = mcp(sc, p, ro["token"], "initialize").json()["result"]
    assert "teradata_get_syntax_help" in init["instructions"] and "resources" in init["capabilities"]

    res = call(sc, p, ro["token"], "teradata_execute_query", sql="SELECT * FROM DBC.DBCInfoV")
    assert not res["isError"], res
    sc_ = res["structuredContent"]
    assert sc_["columns"] == ["InfoKey", "InfoData"] and ["VERSION", "20.00.24.31"] in sc_["rows"]
    assert call(sc, p, ro["token"], "teradata_list_databases")["structuredContent"]["rows"][0] == ["DBC", None]
    t = call(sc, p, ro["token"], "teradata_list_tables", database="demo_user")
    assert t["structuredContent"]["rows"] == [["sales", "T", None]]
    assert fake.requests[-1][1] == ["demo_user"]  # a bound parameter, not spliced into the SQL
    d = call(sc, p, ro["token"], "teradata_describe_table", table_name="sales")
    assert d["structuredContent"]["rows"][0] == ["id", "I"] and fake.requests[-1][1] == ["demo_user", "sales"]
    e = call(sc, p, ro["token"], "teradata_explain_query", sql="SELECT * FROM sales")
    assert e["structuredContent"]["valid"] is True and "First, we lock" in e["structuredContent"]["plan"][0]
    assert fake.requests[-1][0] == "EXPLAIN SELECT * FROM sales"
    bad = call(sc, p, ro["token"], "teradata_explain_query", sql="SELECT nope")
    assert bad["structuredContent"]["valid"] is False and "3706" in bad["structuredContent"]["error"]
    # Audited as the agent, like every MCP tool.
    from control_plane.models import AuditEvent

    with sapp.state.platform.sessions() as db:
        assert db.scalars(select(AuditEvent).where(AuditEvent.action == "mcp.teradata_execute_query")).all()


@pytest.mark.parametrize("sql", [
    "DELETE FROM sales", "DEL FROM sales ALL", "INS INTO sales VALUES (1)", "UPDATE sales SET a = 1",
    "SELECT 1; DELETE FROM sales", "SELECT 1;DELETE FROM sales;", "WITH x (a) AS (SELECT 1) DELETE FROM sales",
    "CREATE TABLE t2 (a INT)", "DROP TABLE sales", "CALL demo_user.p()", "EXEC my_macro", "MERGE INTO sales USING x",
    "SELECT * FROM TD_KMeans(ON sales AS InputTable OUT TABLE ModelTable(demo_user.km) USING NumClusters(2)) AS d",
    "SELECT * FROM TD_KMeans(ON sales OUT PERMANENT TABLE ModelTable(km) USING K(2)) d",
    "SELECT * FROM WRITE_NOS (ON (SELECT * FROM sales) USING LOCATION('/s3/x/')) AS d",
    "LOCKING TABLE sales FOR WRITE SELECT * FROM sales", "LOCKING sales FOR EXCLUSIVE SELECT 1",
    "GRANT SELECT ON sales TO public", "COLLECT STATISTICS ON sales COLUMN a", "BT", "ROLLBACK", "COMMENT ON sales 'x'",
    "/* SELECT */ DELETE FROM sales", "SELECT 'x' /* unterminated", "SELECT 'unterminated",
])
def test_read_only_tools_refuse_writes_however_dressed(sc, sapp, project, fake, sql):
    p = project
    enable_ec(sc, sapp, p)
    attach(sc, p, fake)
    tok = agent_token(sc, p, mode="read_write")["token"]  # even a read-write agent's query tool is read-only
    n = len(fake.requests)
    res = call(sc, p, tok, "teradata_execute_query", sql=sql)
    assert res["isError"], sql
    assert len(fake.requests) == n, sql  # it never reached Teradata


def test_reads_that_look_like_writes_still_run_and_are_rolled_back(sc, sapp, project, fake):
    p = project
    enable_ec(sc, sapp, p)
    attach(sc, p, fake)
    tok = agent_token(sc, p)["token"]
    for sql in ("SELECT 'delete from sales; drop table x' AS s", "-- DELETE FROM sales\nSELECT 1",
                "LOCKING ROW FOR ACCESS SELECT * FROM sales", "SEL * FROM sales", "HELP TABLE sales",
                "SHOW TABLE sales", "EXPLAIN DELETE FROM sales", "SELECT \"delete\" FROM sales;",
                "WITH x (a) AS (SELECT 1) SELECT a FROM x"):
        rb = fake.rollbacks
        res = call(sc, p, tok, "teradata_execute_query", sql=sql)
        assert not res["isError"], (sql, res)
        assert fake.requests[-1][0] == sql and fake.requests[-1][2] is False  # auto-commit off
        assert fake.rollbacks == rb + 1  # and rolled back, whatever it did


def test_statements_need_a_read_write_agent_or_an_editor(sc, sapp, project, fake):
    p = project
    enable_ec(sc, sapp, p)
    attach(sc, p, fake)
    ro, rw = agent_token(sc, p)["token"], agent_token(sc, p, mode="read_write", name="w")["token"]
    r = mcp(sc, p, ro, "tools/call", {"name": "teradata_execute_statement", "arguments": {"sql": "DELETE FROM sales"}})
    assert "error" in r.json() and not any(q[0] == "DELETE FROM sales" for q in fake.requests)
    res = call(sc, p, rw, "teradata_execute_statement", sql="DELETE FROM sales WHERE id = 1")
    assert not res["isError"] and res["structuredContent"]["rowcount"] == 1, res
    assert fake.requests[-1][2] is True  # committed by the driver's auto-commit
    multi = call(sc, p, rw, "teradata_execute_statement", sql="DELETE FROM a; DELETE FROM b")
    assert multi["isError"]
    # A procedure's result sets come back, under the same caps.
    fake.handler = lambda sql, params: Result([("status", str)], [("ok",)], rowcount=0,
                                              more=[Result([("n", int)], [(1,), (2,)])]) if sql.startswith("CALL") else None
    out = call(sc, p, rw, "teradata_execute_statement", sql="CALL demo_user.p()")["structuredContent"]
    assert out["rows"] == [["ok"]] and out["additional_result_sets"][0]["rows"] == [[1], [2]]
    # The dashboard: statements only when asked for.
    q = f"/strata/v1/projects/{p['pid']}/ec/teradata/query"
    r = sc.post(q, json={"query": "INSERT INTO sales VALUES (1)"}, headers=p["h"])
    assert r.status_code == 422 and "read-only" in r.text
    r = sc.post(q, json={"query": "INSERT INTO sales VALUES (1)", "mode": "statement"}, headers=p["h"])
    assert r.status_code == 200 and r.json()["rowcount"] == 1, r.text
    from control_plane.models import AuditEvent

    with sapp.state.platform.sessions() as db:
        assert db.scalars(select(AuditEvent).where(AuditEvent.action == "mcp.teradata_execute_statement")).all()
        assert db.scalars(select(AuditEvent).where(AuditEvent.action == "ec.teradata.statement")).all()


@needs_pg
def test_environment_bound_identities_are_refused(sc, sapp, project, fake):
    from tests.test_threat_model_dataplane import _service_identity

    p = project
    enable_ec(sc, sapp, p)
    attach(sc, p, fake)
    h, _ = _service_identity(sc, sapp, p)
    base = f"/strata/v1/projects/{p['pid']}/ec/teradata"
    n = len(fake.requests)
    for mode in ("query", "statement"):
        r = sc.post(base + "/query", json={"query": "SELECT 1", "mode": mode}, headers=h)
        assert r.status_code == 403, r.text
    assert sc.post(base + ":check", headers=h).status_code == 403
    assert sc.put(base, json=td_body(fake), headers=h).status_code == 403
    assert sc.delete(base, headers=h).status_code == 403
    assert len(fake.requests) == n
    # A production-bound one keeps access.
    hp, _ = _service_identity(sc, sapp, p, "production")
    assert sc.post(base + "/query", json={"query": "SELECT 1"}, headers=hp).status_code == 200


# ---- caps, timeouts, concurrency -----------------------------------------------------------------------

def test_results_are_capped_like_postgres(sc, sapp, project, fake):
    from control_plane.strata.dataplane import MAX_CELL_BYTES, MAX_RESULT_BYTES

    p = project
    enable_ec(sc, sapp, p)
    attach(sc, p, fake)
    q = f"/strata/v1/projects/{p['pid']}/ec/teradata/query"

    def rows(n, width=10):
        return (( i, "v" * width) for i in range(n))  # a generator: the fake counts what is read

    fake.handler = lambda sql, params: Result([("i", int), ("v", str)], rows(50_000)) if "MANY" in sql else None
    fake.rows_read = 0
    out = sc.post(q, json={"query": "SELECT * FROM MANY"}, headers=p["h"]).json()
    assert len(out["rows"]) == TD.MAX_ROWS and out["truncated"] is True and out["cells_truncated"] is False
    assert fake.rows_read <= TD.MAX_ROWS + 1  # stopped reading at the cap
    tok = agent_token(sc, p)["token"]
    res = call(sc, p, tok, "teradata_execute_query", sql="SELECT * FROM MANY", max_rows=5000)
    assert len(res["structuredContent"]["rows"]) == TD.TOOL_ROWS and res["structuredContent"]["truncated"]

    # One huge value is cut to 64 KB.
    fake.handler = lambda sql, params: Result([("v", str)], [("x" * (MAX_CELL_BYTES * 3),)]) if "WIDE" in sql else None
    out = sc.post(q, json={"query": "SELECT * FROM WIDE"}, headers=p["h"]).json()
    assert len(out["rows"][0][0]) == MAX_CELL_BYTES and out["cells_truncated"] and out["truncated"]
    # 4 MB in all.
    fake.handler = lambda sql, params: Result([("v", str)], (("y" * 60_000,) for _ in range(500))) if "FAT" in sql else None
    out = sc.post(q, json={"query": "SELECT * FROM FAT"}, headers=p["h"]).json()
    assert out["truncated"] and len(out["rows"]) * 60_000 <= MAX_RESULT_BYTES + 60_000 and len(out["rows"]) < 500


def test_a_query_past_its_deadline_is_cancelled(sc, sapp, project, fake, monkeypatch):
    p = project
    enable_ec(sc, sapp, p)
    attach(sc, p, fake)
    monkeypatch.setattr(TD, "DEADLINE_S", 0.2)
    monkeypatch.setattr(TD, "QUERY_TIMEOUT_S", 1)
    gate = threading.Event()

    def slow(sql, params):
        if "SLOW" not in sql:
            return None
        deadline = threading.Event()
        for _ in range(100):  # wait for the watchdog's cancel
            if fake.cancels:
                break
            deadline.wait(0.05)
        gate.set()
        raise db_error(2646, "The request was aborted by the user.")

    fake.handler = slow
    r = sc.post(f"/strata/v1/projects/{p['pid']}/ec/teradata/query", json={"query": "SELECT * FROM SLOW"}, headers=p["h"])
    assert gate.is_set() and fake.cancels >= 1
    assert r.status_code == 422 and "took longer than" in r.text, r.text


def test_each_project_runs_a_few_queries_at_once(sc, sapp, project, fake, monkeypatch):
    p = project
    enable_ec(sc, sapp, p)
    attach(sc, p, fake)
    monkeypatch.setattr(TD, "SLOT_WAIT_S", 0.05)
    with TD.slot(p["pid"]), TD.slot(p["pid"]):  # the project's PER_PROJECT slots are taken
        r = sc.post(f"/strata/v1/projects/{p['pid']}/ec/teradata/query", json={"query": "SELECT 1"}, headers=p["h"])
        assert r.status_code == 429 and "already has 2 Teradata queries running" in r.text
        tok = agent_token(sc, p)["token"]
        res = call(sc, p, tok, "teradata_execute_query", sql="SELECT 1")
        assert res["isError"] and "already has" in res["content"][0]["text"]
    assert sc.post(f"/strata/v1/projects/{p['pid']}/ec/teradata/query", json={"query": "SELECT 1"},
                   headers=p["h"]).status_code == 200
    assert fake.open == 0  # every connection was closed


# ---- logs ----------------------------------------------------------------------------------------------

def test_every_query_is_logged_redacted_and_without_secrets(sc, sapp, project, fake):
    p = project
    enable_ec(sc, sapp, p)
    attach(sc, p, fake)
    q = f"/strata/v1/projects/{p['pid']}/ec/teradata/query"
    sc.post(q, json={"query": "SELECT * FROM sales WHERE card = '4111-1111-1111-1111' AND n = 42"}, headers=p["h"])
    sc.post(q, json={"query": "SELECT nope FROM t WHERE x = 'quoted-literal-zz'"}, headers=p["h"])
    sc.post(q, json={"query": "DELETE FROM sales"}, headers=p["h"])  # refused: read-only
    tok = agent_token(sc, p)["token"]
    call(sc, p, tok, "teradata_execute_query", sql="SELECT 'agent-literal-qq'")
    logs = ec_logs(sapp, p["pid"])
    assert len(logs) >= 4
    text = json.dumps(logs, default=str)
    for secret in ("4111-1111-1111-1111", "quoted-literal-zz", "agent-literal-qq", fake.password):
        assert secret not in text, secret
    first = logs[0][1]
    assert first["sql"] == "SELECT * FROM sales WHERE card = ? AND n = ?" and len(first["sql_sha256"]) == 64
    assert first["role"] == "dashboard" and first["rows"] == 1 and first["mode"] == "read" and first["tool"]
    err = logs[1]
    assert err[2] == "warn" and "Teradata error 3706" in err[0] and "nope" not in err[0]
    assert any(a.get("role") == "agent" and a.get("tool") == "teradata_execute_query" for _, a, _ in logs)
    assert fake.password not in everything_stored(sapp)


# ---- the syntax library ---------------------------------------------------------------------------------

def test_syntax_help_and_resources_work_without_a_connection(sc, sapp, project, monkeypatch):
    monkeypatch.setitem(sys.modules, "teradatasql", None)
    assert "Native" in TD.syntax_help("guidelines") and "not found" in TD.syntax_help("../../etc/passwd")
    assert {"guidelines", "index", "sql-basics", "ml-functions"} <= set(TD.topics()) and len(TD.topics()) >= 40
    assert (TD.SYNTAX_DIR / "NOTICE").read_text().count("MIT") >= 1
    p = project
    enable_ec(sc, sapp, p)
    tok = agent_token(sc, p)["token"]
    res = call(sc, p, tok, "teradata_get_syntax_help", topic="guidelines")
    assert not res["isError"] and res["content"][0]["text"] == TD.read_topic("guidelines")
    assert len(res["content"][0]["text"]) > 10_000  # a whole page, not clipped
    missing = call(sc, p, tok, "teradata_get_syntax_help", topic="no-such-topic")["content"][0]["text"]
    assert "not found" in missing and "  - guidelines" in missing
    listed = mcp(sc, p, tok, "resources/list").json()["result"]["resources"]
    assert {"uri": "teradata://syntax/index", "name": "Teradata SQL: index", "mimeType": "text/markdown"} in listed
    tmpl = mcp(sc, p, tok, "resources/templates/list").json()["result"]["resourceTemplates"]
    assert tmpl[0]["uriTemplate"] == "teradata://syntax/{topic}"
    got = mcp(sc, p, tok, "resources/read", {"uri": "teradata://syntax/index"}).json()["result"]["contents"][0]
    assert got["text"] == TD.read_topic("index")
    for uri in ("teradata://syntax/../NOTICE", "teradata://syntax/NOTICE", "file:///etc/passwd"):
        assert "error" in mcp(sc, p, tok, "resources/read", {"uri": uri}).json(), uri


# ---- the assistant ----------------------------------------------------------------------------------------

@needs_pg
def test_the_assistant_gets_teradata_tools_once_attached_and_statements_wait_for_approval(sc, sapp, project, fake):
    p = project
    fake_claude = FakeClaude(Resp([{"type": "text", "text": "hi"}], "end_turn"))
    sapp.state.platform.assistant_client = fake_claude
    sc.post(f"/strata/v1/projects/{p['pid']}/assistant", json={"prompt": "x"}, headers=p["h"])
    assert not [t for t in fake_claude.requests[0]["tools"] if t["name"].startswith("teradata_")]
    enable_ec(sc, sapp, p)
    attach(sc, p, fake)
    fake_claude = FakeClaude(
        Resp([{"type": "tool_use", "id": "t1", "name": "teradata_execute_query", "input": {"sql": "SELECT * FROM DBC.DBCInfoV"}},
              {"type": "tool_use", "id": "t2", "name": "teradata_execute_statement", "input": {"sql": "DROP TABLE sales"}},
              {"type": "tool_use", "id": "t3", "name": "teradata_get_syntax_help", "input": {"topic": "index"}}], "tool_use"),
        Resp([{"type": "text", "text": "Your system runs 20.00."}], "end_turn"))
    sapp.state.platform.assistant_client = fake_claude
    r = sc.post(f"/strata/v1/projects/{p['pid']}/assistant", json={"prompt": "what version?"}, headers=p["h"])
    assert r.status_code == 200, r.text
    names = {t["name"] for t in fake_claude.requests[0]["tools"]}
    assert {"teradata_execute_query", "teradata_get_syntax_help", "teradata_execute_statement"} <= names
    assert "approval" in next(t for t in fake_claude.requests[0]["tools"]
                              if t["name"] == "teradata_execute_statement")["description"]
    assert "Teradata Database" in fake_claude.requests[0]["system"][0]["text"]
    out = r.json()
    assert [s["tool"] for s in out["steps"]] == ["teradata_execute_query", "teradata_execute_statement",
                                                 "teradata_get_syntax_help"]
    # The statement waits for the person: it hasn't reached Teradata.
    assert out["state"] == "awaiting_approval" and [a["detail"] for a in out["actions"]] == ["DROP TABLE sales"]
    assert not any(q[0] == "DROP TABLE sales" for q in fake.requests)
    r = sc.post(f"/strata/v1/projects/{p['pid']}/assistant/conversations/{out['conversation_id']}/actions/"
                f"{out['actions'][0]['id']}/decision", json={"decision": "reject"}, headers=p["h"])
    assert r.status_code == 200 and r.json()["reply"] == "Your system runs 20.00.", r.text
    assert not any(q[0] == "DROP TABLE sales" for q in fake.requests)
    results = fake_claude.requests[1]["messages"][-1]["content"]
    assert results[1]["is_error"] and "rejected" in results[1]["content"]
    assert results[2]["content"] == TD.read_topic("index")


# ---- the pieces, on their own -------------------------------------------------------------------------

def test_driver_errors_are_reduced_to_a_safe_first_line():
    # As the real driver words them (teradatasql 20.0.0.75).
    driver = Exception("[Version 20.0.0.75] [Session 0] [Teradata SQL Driver] [Error 444] [SQLState 08001] Failed to "
                       "connect to 34.120.0.10\n at gosqldriver/teradatasql.formatError ErrorUtil.go:84\n at main")
    assert TD.describe_error(driver) == ("Failed to connect to [address]", None)
    db = Exception("[Version 20.0.0.75] [Session 1234] [Teradata Database] [Error 3807] Object 'x' does not exist.\n at")
    assert TD.describe_error(db) == ("Object 'x' does not exist.", "3807")
    leak = Exception("[Teradata SQL Driver] logon as demo_user/hunter2-pass to [2001:db8::1]:1025 failed")
    msg, _ = TD.describe_error(leak, ("hunter2-pass",))
    assert "hunter2-pass" not in msg and "2001:db8" not in msg


def test_sql_is_redacted_for_the_logs():
    assert TD.redact_sql("SELECT a FROM t WHERE b = 'x''y' AND c = 12.5 -- note\n AND d IN (1, 2)") == \
        "SELECT a FROM t WHERE b = ? AND c = ? AND d IN (?, ?)"
    assert TD.redact_sql("SELECT /* secret */ col1 FROM t2") == "SELECT col1 FROM t2"
    assert TD.redact_sql("SELECT 'unterminated") == "(unparseable)"
