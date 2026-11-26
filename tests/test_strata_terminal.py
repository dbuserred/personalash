"""Strata's developer terminal (control_plane/strata/terminal): a command interpreter on the server
over the project's own API, with the caller's identity; and its defences (TM-TERM-* in
docs/threat-model.md).

The commands that reach the project's database need a real Postgres (CP_TEST_MERCURY_URL)."""
import base64
import dataclasses
import json
import time

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from starlette.websockets import WebSocketDisconnect

from control_plane import create_app
from control_plane.models import (AuditEvent, Principal, RoleBinding, StrataAccount, StrataMembership,
                                  StrataTerminalHistory)
from control_plane.strata.terminal import routes as R, session as S, text as TX
from tests.conftest import MERCURY_URL
from tests.test_strata import account, org, run

needs_pg = pytest.mark.skipif(not MERCURY_URL, reason="needs a real Postgres engine (CP_TEST_MERCURY_URL)")
WS_ORIGIN = {"origin": "http://testserver"}


@pytest.fixture(autouse=True)
def _limits():
    R.rate.hits.clear()
    R._open.clear()
    yield
    R.rate.hits.clear()
    R._open.clear()


@pytest.fixture
def tapp(settings):
    return create_app(dataclasses.replace(settings, strata_show_links=True))


@pytest.fixture
def tc(tapp):
    with TestClient(tapp) as c:
        yield c


def term(c, pid, h, line, state=None, file=None):
    body = {"line": line, "state": state or {}}
    if file:
        body["file"] = file
    r = c.post(f"/strata/v1/projects/{pid}/terminal/exec", json=body, headers=h)
    assert r.status_code == 200, r.text
    j = r.json()
    j["text"] = "\n".join(e.get("text", "") for e in j["events"] if e["type"] == "out")
    return j


def audits(app, action):
    with app.state.platform.sessions() as db:
        return list(db.scalars(select(AuditEvent).where(AuditEvent.action == action)))


def member(app, c, org_id, pid, role, email):
    """Another person in the organization, with `role` on the project."""
    s = account(c, email)
    with app.state.platform.sessions() as db:
        acc = db.scalars(select(StrataAccount).where(StrataAccount.email == email)).one()
        p = Principal(tenant_id=org_id, kind="user", name=email, email=email, auth_source="email")
        db.add(p)
        db.flush()
        db.add(RoleBinding(tenant_id=org_id, principal_id=p.id, scope_type="project", scope_id=pid, role=role))
        db.add(StrataMembership(account_id=acc.id, tenant_id=org_id, principal_id=p.id, role="member"))
        db.commit()
    t = c.post(f"/strata/v1/orgs/{org_id}/token", headers=s).json()["token"]
    return {"Authorization": f"Bearer {t}"}, s


@pytest.fixture
def proj(tc, tapp):
    s = account(tc)
    o, t, h = org(tc, s)
    run(tapp, 5)
    r = tc.post("/v1/projects", json={"workspace_id": t["workspace_id"], "name": "todo-app"}, headers=h)
    assert r.status_code == 202, r.text
    pid = r.json()["project"]["id"]
    run(tapp)
    return {"pid": pid, "h": h, "org": o, "s": s, "token": t["token"]}


# ---- text handling (no engine needed) ---------------------------------------------------------------

def test_lines_are_split_like_words_never_run_by_a_shell():
    assert TX.split("""a "b c" 'd e' $(id) `id` x|y > z && w ; v""") == \
        ["a", "b c", "d e", "$(id)", "`id`", "x|y", ">", "z", "&&", "w", ";", "v"]
    assert S.substitute("echo ${NAME} $NAME ${OTHER}x", {"NAME": "n", "OTHER": "o"}) == "echo n $NAME ox"
    with pytest.raises(S.CommandError):
        S.substitute("echo ${MISSING}", {})


def test_secrets_are_redacted():
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.c2lnbmF0dXJlc2lnbmF0dXJl"
    anon = "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.YW5vbnNpZ25hdHVyZWFub24"
    text = (f"svc {jwt} anon {anon} AKIAABCDEFGHIJKLMNOP cpk_0123456789ab_abcdefghijklmnopqrstuv "
            "postgresql://user:hunter2@db:5432/x {\"password\": \"hunter2\"} Bearer abcdefghijklmnop "
            "aws_secret_access_key=abcdEFGHijklMNOPqrstUVWXyz0123456789ABCD")
    out = TX.redact(text, allow=(anon,))
    for secret in (jwt, "AKIAABCDEFGHIJKLMNOP", "cpk_0123456789ab", "hunter2", "abcdefghijklmnop",
                   "abcdEFGHijklMNOPqrstUVWXyz0123456789ABCD"):
        assert secret not in out, (secret, out)
    assert anon in out


def test_tables_and_formats():
    t = TX.table(["id", "name"], [[1, "a"], [22, None]], numeric=[True, False])
    assert t.splitlines() == [" id | name", "----+------", "  1 | a", " 22 | NULL"]
    assert TX.as_csv(["a", "b"], [[1, "x,y"]]) == 'a,b\n1,"x,y"'
    assert json.loads(TX.as_json(["a"], [[1]])) == [{"a": 1}]
    assert "-[ RECORD 1 ]" in TX.expanded(["a"], [[1]])


# ---- commands over the API -----------------------------------------------------------------------------

@needs_pg
def test_commands_run_through_the_projects_api(tc, tapp, proj):
    pid, h = proj["pid"], proj["h"]
    assert term(tc, pid, h, "sql create table todos (id int primary key, title text)")["ok"]
    j = term(tc, pid, h, "sql insert into todos values (1, 'a'), (2, 'b')")
    assert j["ok"] and "INSERT 0 2" in j["text"]
    j = term(tc, pid, h, "sql select * from todos order by id")
    assert " id | title" in j["text"] and "(2 rows" in j["text"]
    assert json.loads(term(tc, pid, h, "sql --json select id from todos order by id")["text"]) == [{"id": 1}, {"id": 2}]
    assert term(tc, pid, h, "sql select id, title from todos order by id --csv")["text"] == "id,title\n1,a\n2,b"
    j = term(tc, pid, h, "\\x")
    assert j["state"]["expanded"]
    assert "-[ RECORD 1 ]" in term(tc, pid, h, "sql select 1 as one", state=j["state"])["text"]
    assert "todos" in term(tc, pid, h, "tables")["text"]
    assert "title  | text" in term(tc, pid, h, "describe todos")["text"]
    j = term(tc, pid, h, 'rest post /todos {"id": 3, "title": "c"}')
    assert j["ok"] and "HTTP 201" in j["text"]
    j = term(tc, pid, h, "rest get /todos?select=title&id=eq.3")
    assert '"title": "c"' in j["text"]
    # RLS is off on todos, so even anon reads it; with it on, anon sees nothing.
    term(tc, pid, h, "sql alter table todos enable row level security")
    assert "[]" in term(tc, pid, h, "rest get /todos --anon")["text"]
    assert "main" in term(tc, pid, h, "branch list")["text"]
    assert "project.create" in term(tc, pid, h, "ops")["text"]
    assert term(tc, pid, h, "logs --limit 5")["ok"]
    assert "owner" in term(tc, pid, h, "whoami")["text"]
    assert "todo-app" in term(tc, pid, h, "project")["text"]
    assert "(0 users)" in term(tc, pid, h, "auth users")["text"]
    j = term(tc, pid, h, "ls -la")
    assert not j["ok"] and "command not found" in j["text"]


@needs_pg
def test_branch_use_switches_where_sql_runs(tc, tapp, proj):
    pid, h = proj["pid"], proj["h"]
    term(tc, pid, h, "sql create table t (v text); insert into t values ('main')")
    j = term(tc, pid, h, "branch create dev --no-wait")
    assert j["ok"], j["text"]
    run(tapp)
    with tapp.state.platform.sessions() as db:
        from control_plane.models import Resource

        br = db.scalars(select(Resource).where(Resource.kind == "branch", Resource.name == "dev")).one()
    r = tc.post(f"/v1/projects/{pid}/resources", headers=h, json={
        "service": "mercury", "kind": "endpoint", "name": "dev-rw", "parent_id": br.id,
        "spec": {"mode": "read_write", "min_cu": 0, "max_cu": 1, "suspend_when_idle": True}})
    assert r.status_code == 202, r.text
    run(tapp)
    j = term(tc, pid, h, "branch use dev")
    assert j["ok"] and j["state"]["branch"] == "dev" and j["prompt"].endswith("@dev$ ")
    term(tc, pid, h, "sql update t set v = 'dev'", state=j["state"])
    assert "dev" in term(tc, pid, h, "sql select v from t", state=j["state"])["text"]
    assert "main" in term(tc, pid, h, "sql select v from t")["text"]
    j = term(tc, pid, h, "branch delete dev")
    assert not j["ok"] and "--yes" in j["text"]
    assert not term(tc, pid, h, "branch use nope")["ok"]
    try:
        tapp.state.platform.registry.get("mercury").backend.drop_database(__import__(
            "control_plane.adapters.mercury", fromlist=["db_name"]).db_name(br.id))
    except Exception:  # noqa: BLE001 - best effort
        pass


@needs_pg
def test_storage_files_through_the_browser(tc, tapp, proj):
    pid, h = proj["pid"], proj["h"]
    term(tc, pid, h, "rest get /")  # wakes the database
    api = tc.get(f"/strata/v1/projects/{pid}/api", headers=h).json()
    assert tc.post(f"/p/{pid}/storage/v1/bucket", json={"name": "docs"}, headers={"apikey": api["service_role_key"]}).status_code == 201
    f = {"name": "hello.txt", "type": "text/plain", "b64": base64.b64encode(b"hello terminal").decode()}
    j = term(tc, pid, h, "storage put docs/notes/", file=f)
    assert j["ok"] and "docs/notes/hello.txt" in j["text"], j["text"]
    assert "notes/hello.txt" in term(tc, pid, h, "storage ls docs/notes")["text"]
    j = term(tc, pid, h, "storage get docs/notes/hello.txt")
    dl = next(e for e in j["events"] if e["type"] == "download")
    assert base64.b64decode(dl["b64"]) == b"hello terminal" and dl["name"] == "hello.txt"
    # Without a file, put asks for one; too big a file is refused.
    assert not term(tc, pid, h, "storage put docs/x")["ok"]
    big = {"name": "b", "b64": base64.b64encode(b"x" * (S.MAX_FILE + 1)).decode()}
    r = tc.post(f"/strata/v1/projects/{pid}/terminal/exec", json={"line": "storage put docs/b", "file": big}, headers=h)
    assert r.status_code == 422 or not r.json()["ok"]


@needs_pg
def test_assistant_reads_only_and_proposals_are_not_run(tc, tapp, proj):
    from tests.test_strata_ai import FakeClaude, Resp

    pid, h = proj["pid"], proj["h"]
    term(tc, pid, h, "sql create table notes (body text)")
    fake = FakeClaude(
        Resp([{"type": "tool_use", "id": "t1", "name": "propose_sql",
               "input": {"title": "Drop it", "sql": "drop table notes"}}], "tool_use"),
        Resp([{"type": "text", "text": "Here is a proposal."}], "end_turn"))
    tapp.state.platform.assistant_client = fake
    j = term(tc, pid, h, "ai drop my notes table")
    assert j["ok"] and "Here is a proposal." in j["text"] and "drop table notes" in j["text"]
    assert "notes" in term(tc, pid, h, "tables")["text"]  # not run


# ---- TM-TERM-2: what the terminal refuses, the API refuses ---------------------------------------------

@needs_pg
def test_every_command_is_refused_when_its_api_would_be(tc, tapp, proj):
    """A viewer can read the project through the terminal exactly as through the API, and is refused
    exactly what the API refuses them: the parity is by construction (the terminal calls the API as
    them), and this checks each command against its route."""
    pid, owner = proj["pid"], proj["h"]
    term(tc, pid, owner, "sql create table todos (id int)")
    term(tc, pid, owner, "var set GREETING hello")
    tc.put(f"/strata/v1/projects/{pid}/terminal/scripts/hello", json={"body": "echo hi"}, headers=owner)
    viewer, _ = member(tapp, tc, proj["org"]["id"], pid, "viewer", "viewer@example.com")
    allowed = {"whoami": None, "project": f"/v1/projects/{pid}", "branch list": f"/v1/projects/{pid}/resources",
               "logs": f"/v1/projects/{pid}/logs", "ops": f"/v1/projects/{pid}/operations",
               "var ls": f"/strata/v1/projects/{pid}/terminal/variables",
               "script ls": f"/strata/v1/projects/{pid}/terminal/scripts", "dashboards": f"/strata/v1/projects/{pid}/dashboards",
               "aws status": f"/strata/v1/projects/{pid}/aws"}
    for line, path in allowed.items():
        assert term(tc, pid, viewer, line)["ok"], line
        if path:
            assert tc.get(path, headers=viewer).status_code == 200, path
    refused = {
        "sql select 1": ("get", f"/strata/v1/projects/{pid}/api", None),
        "tables": ("get", f"/strata/v1/projects/{pid}/api", None),
        "describe todos": ("get", f"/strata/v1/projects/{pid}/api", None),
        "rest get /todos": ("get", f"/strata/v1/projects/{pid}/api", None),
        "auth users": ("get", f"/strata/v1/projects/{pid}/api", None),
        "storage ls": ("get", f"/strata/v1/projects/{pid}/api", None),
        "keys": ("get", f"/strata/v1/projects/{pid}/api", None),
        "keys --reveal": ("get", f"/strata/v1/projects/{pid}/api", None),
        "ai hello": ("post", f"/strata/v1/projects/{pid}/assistant", {"prompt": "hello"}),
        "teradata sql select 1": ("post", f"/strata/v1/projects/{pid}/ec/teradata/query", {"query": "select 1"}),
        "dashboards refresh dsh_00000000000000000000": ("post", f"/strata/v1/projects/{pid}/dashboards/dsh_00000000000000000000:refresh", None),
        "branch create dev": ("post", f"/v1/projects/{pid}/resources", {"service": "mercury", "kind": "branch", "name": "dev", "parent_id": "x"}),
        "var set X y": ("put", f"/strata/v1/projects/{pid}/terminal/variables/X", {"value": "y"}),
        "var rm GREETING": ("delete", f"/strata/v1/projects/{pid}/terminal/variables/GREETING", None),
        "script rm hello": ("delete", f"/strata/v1/projects/{pid}/terminal/scripts/hello", None),
        "aws sts get-caller-identity": ("post", f"/strata/v1/projects/{pid}/aws/call", {"service": "sts", "operation": "get-caller-identity"}),
        "aws link arn:aws:s3:::b": ("post", f"/strata/v1/projects/{pid}/aws/resources", {"arn": "arn:aws:s3:::bucket"}),
    }
    for line, (method, path, body) in refused.items():
        j = term(tc, pid, viewer, line)
        assert not j["ok"], line
        r = getattr(tc, method)(path, headers=viewer, **({"json": body} if body is not None else {}))
        assert r.status_code in (403, 503, 409, 404), (line, path, r.status_code, r.text)
        assert r.status_code == 403 or "forbidden" not in j["text"], (line, r.status_code)
        if r.status_code == 403:
            assert r.json()["error"]["message"] in j["text"], (line, j["text"])
    # Their history has the commands; the data they couldn't reach isn't anywhere.
    assert "service_role" not in json.dumps(term(tc, pid, viewer, "history 200"))


@needs_pg
def test_other_organizations_and_non_people_cant_open_a_terminal(tc, tapp, proj):
    pid = proj["pid"]
    _, _, other = org(tc, account(tc, "mallory@example.com"), "Mallory Inc")
    r = tc.post(f"/strata/v1/projects/{pid}/terminal/exec", json={"line": "whoami"}, headers=other)
    assert r.status_code == 404
    r = tc.post(f"/strata/v1/projects/{pid}/terminal/exec", json={"line": "whoami"}, headers={"Authorization": "Bearer nope"})
    assert r.status_code == 401
    si = tc.post(f"/v1/projects/{pid}/service-identities", headers=proj["h"], json={"name": "ci", "role": "editor"})
    sh = {"Authorization": f"Bearer {si.json()['token']}"}
    assert tc.post(f"/strata/v1/projects/{pid}/terminal/exec", json={"line": "whoami"}, headers=sh).status_code == 403
    from tests.conftest import ADMIN

    adm = {"Authorization": f"Bearer {ADMIN}"}
    assert tc.post(f"/strata/v1/projects/{pid}/terminal/exec", json={"line": "whoami"}, headers=adm).status_code == 403


@needs_pg
def test_an_organizations_mfa_rule_applies_to_the_terminal(tc, tapp, proj):
    """TM-ACCOUNTS-11 for the terminal: a member without MFA can't open one, even with a long-lived
    token made before the rule."""
    from control_plane.api.tenancy import _token_for
    from tests.test_strata_mfa import enrol

    pid, o = proj["pid"], proj["org"]
    mh, ms = member(tapp, tc, o["id"], pid, "editor", "member@example.com")
    with tapp.state.platform.sessions() as db:
        mp = db.scalars(select(StrataMembership).join(StrataAccount, StrataAccount.id == StrataMembership.account_id)
                        .where(StrataAccount.email == "member@example.com")).one()
        long_lived = _token_for(db, db.get(Principal, mp.principal_id), "cli")
        db.commit()
    assert term(tc, pid, mh, "whoami")["ok"]
    enrol(tc, proj["s"])
    assert tc.patch(f"/strata/v1/orgs/{o['id']}/settings", json={"require_mfa": True}, headers=proj["s"]).status_code == 200
    r = tc.post(f"/strata/v1/projects/{pid}/terminal/exec", json={"line": "whoami"}, headers=mh)
    assert r.status_code == 401  # the org token ended with the rule
    r = tc.post(f"/strata/v1/projects/{pid}/terminal/exec", json={"line": "whoami"},
                headers={"Authorization": f"Bearer {long_lived}"})
    assert r.status_code == 403 and r.json()["error"]["details"].get("mfa_enrollment_required")
    with pytest.raises(WebSocketDisconnect) as e:
        with tc.websocket_connect(f"/strata/v1/projects/{pid}/terminal", headers=WS_ORIGIN) as ws:
            ws.send_json({"type": "auth", "token": long_lived})
            ws.receive_json()
            ws.receive_json()
    assert e.value.code == 4403


# ---- TM-TERM-1: no shell ---------------------------------------------------------------------------------

@needs_pg
def test_nothing_reaches_a_subprocess_or_a_shell(tc, tapp, proj, monkeypatch):
    import os
    import subprocess

    calls = []

    def boom(*a, **k):
        calls.append(a)
        raise AssertionError("a subprocess was started")

    for name in ("Popen", "run", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, name, boom)
    for name in ("system", "popen", "execv", "execve", "execvp", "spawnv", "posix_spawn"):
        if hasattr(os, name):
            monkeypatch.setattr(os, name, boom)
    pid, h = proj["pid"], proj["h"]
    for line in ["echo $(id) `whoami` ; rm -rf / && cat /etc/passwd | nc evil 1",
                 "sh -c id", "bash", "/bin/sh", "id", "!ls", "sql select 1; select pg_sleep(0)",
                 "rest get /todos;id", "storage ls ../../etc", "run ../../etc/passwd", "describe x;id",
                 "aws sts get-caller-identity --region $(id)", "var set X $(id)"]:
        j = term(tc, pid, h, line)
        assert "uid=" not in j["text"] and "root:" not in j["text"], line
    assert term(tc, pid, h, "echo $(id) `id`")["text"] == "$(id) `id`"
    assert not calls


# ---- TM-TERM-3: the WebSocket --------------------------------------------------------------------------

def _ws(tc, pid, token, origin=WS_ORIGIN):
    ws = tc.websocket_connect(f"/strata/v1/projects/{pid}/terminal", headers=origin).__enter__()
    ws.send_json({"type": "auth", "token": token})
    return ws


def _close(ws):
    try:
        ws.__exit__(None, None, None)
    except Exception:  # noqa: BLE001 - already closed by the server
        pass


def _until_done(ws, cid):
    evs = []
    while True:
        ev = ws.receive_json()
        evs.append(ev)
        if ev["type"] == "done" and ev.get("id") == cid:
            return evs


@needs_pg
def test_websocket_checks_origin_and_takes_the_token_in_the_first_message(tc, tapp, proj):
    pid, token = proj["pid"], proj["token"]
    for bad in ({"origin": "https://evil.example"}, {}, {"origin": "http://testserver.evil.example"}, {"origin": "null"}):
        with pytest.raises(WebSocketDisconnect) as e:
            with tc.websocket_connect(f"/strata/v1/projects/{pid}/terminal", headers=bad):
                pass
        assert e.value.code == 4403, bad
    # No auth message, or a bad token: closed.
    with pytest.raises(WebSocketDisconnect) as e:
        with tc.websocket_connect(f"/strata/v1/projects/{pid}/terminal", headers=WS_ORIGIN) as ws:
            ws.send_json({"type": "exec", "id": 1, "line": "whoami"})
            ws.receive_json()
            ws.receive_json()
    assert e.value.code == 4401
    with pytest.raises(WebSocketDisconnect) as e:
        with tc.websocket_connect(f"/strata/v1/projects/{pid}/terminal?token={token}", headers=WS_ORIGIN) as ws:
            ws.send_json({"type": "auth", "token": "cpk_000000000000_notarealtoken0000000000"})
            ws.receive_json()
            ws.receive_json()
    assert e.value.code == 4401
    ws = _ws(tc, pid, token)
    ready = ws.receive_json()
    assert ready["type"] == "ready" and "help" in ready["commands"]
    ws.send_json({"type": "exec", "id": 7, "line": "sql select 40 + 2 as answer"})
    evs = _until_done(ws, 7)
    assert any("42" in e.get("text", "") for e in evs) and evs[-1]["ok"]
    ws.send_json({"type": "complete", "id": 8, "line": "hel"})
    # completions of command names are local in the browser; the server answers too
    while True:
        ev = ws.receive_json()
        if ev["type"] == "completions":
            assert "help" in ev["items"]
            break
    # A fresh token for someone else is refused, and closes the terminal.
    _, _, other = org(tc, account(tc, "eve@example.com"), "Eve Inc")
    ws.send_json({"type": "auth", "token": other["Authorization"][7:]})
    with pytest.raises(WebSocketDisconnect):
        for _ in range(5):
            ws.receive_json()
    _close(ws)


@needs_pg
def test_ctrl_c_stops_a_command_and_caps_hold(tc, tapp, proj, monkeypatch):
    pid, token = proj["pid"], proj["token"]
    ws = _ws(tc, pid, token)
    assert ws.receive_json()["type"] == "ready"
    t0 = time.monotonic()
    ws.send_json({"type": "exec", "id": 1, "line": "sleep 20"})
    time.sleep(0.2)
    ws.send_json({"type": "cancel", "id": 1})
    evs = _until_done(ws, 1)
    assert evs[-1].get("cancelled") and time.monotonic() - t0 < 5
    ws.send_json({"type": "exec", "id": 2, "line": "echo still here"})
    assert any(e.get("text") == "still here" for e in _until_done(ws, 2))
    # A message over the cap closes the terminal.
    ws.send_text(json.dumps({"type": "exec", "id": 3, "line": "echo " + "x" * (R.MAX_EXEC + 10)}))
    with pytest.raises(WebSocketDisconnect) as e:
        for _ in range(5):
            ws.receive_json()
    assert e.value.code == 1009
    _close(ws)
    # At most MAX_TERMINALS at once per person.
    open_ = []
    for _ in range(R.MAX_TERMINALS):
        w = _ws(tc, pid, token)
        assert w.receive_json()["type"] == "ready"
        open_.append(w)
    w = _ws(tc, pid, token)
    with pytest.raises(WebSocketDisconnect) as e:
        for _ in range(3):
            w.receive_json()
    assert e.value.code == 4429
    _close(w)
    for w in open_:
        _close(w)
    # Idle terminals close.
    monkeypatch.setattr(R, "IDLE_S", 0.3)
    w = _ws(tc, pid, token)
    assert w.receive_json()["type"] == "ready"
    with pytest.raises(WebSocketDisconnect) as e:
        for _ in range(3):
            w.receive_json()
    assert e.value.code == 4408
    _close(w)


# ---- TM-TERM-4: secrets in output and history --------------------------------------------------------

@needs_pg
def test_reveal_is_audited_and_secrets_stay_out_of_history_and_output(tc, tapp, proj):
    pid, h = proj["pid"], proj["h"]
    import re

    def role(jwt):
        return json.loads(base64.urlsafe_b64decode(jwt.split(".")[1] + "==="))["role"]

    jwts = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
    j = term(tc, pid, h, "keys")
    assert [role(k) for k in jwts.findall(j["text"])] == ["anon"]  # the anon key, unredacted; no other
    j = term(tc, pid, h, "keys --reveal")
    shown = jwts.findall(j["text"])
    assert [role(k) for k in shown] == ["anon", "service_role"]
    api = {"service_role_key": shown[1]}
    assert any(a.details.get("command") == "keys" for a in audits(tapp, "terminal.command"))
    # A secret selected from the database, or typed into a command, is redacted.
    j = term(tc, pid, h, f"sql select '{api['service_role_key']}' as k, 'AKIAABCDEFGHIJKLMNOP' as a")
    assert api["service_role_key"] not in j["text"] and "AKIAABCDEFGHIJKLMNOP" not in j["text"]
    term(tc, pid, h, "sql create table creds (body jsonb)")
    term(tc, pid, h, """rest post /creds {"body": {"password": "hunter2-secret"}}""")
    term(tc, pid, h, " echo this line starts with a space")
    with tapp.state.platform.sessions() as db:
        hist = [r.command for r in db.scalars(select(StrataTerminalHistory))]
    joined = "\n".join(hist)
    assert "keys --reveal" in joined
    assert api["service_role_key"] not in joined and "hunter2-secret" not in joined
    assert "AKIAABCDEFGHIJKLMNOP" not in joined
    assert "starts with a space" not in joined
    # Script variables refuse secrets.
    for v in (api["service_role_key"], "AKIAABCDEFGHIJKLMNOP", "postgres://u:pw@h/d"):
        r = tc.put(f"/strata/v1/projects/{pid}/terminal/variables/K", json={"value": v}, headers=h)
        assert r.status_code == 422, v
    r = tc.put(f"/strata/v1/projects/{pid}/terminal/variables/PASSWORD", json={"value": "hunter2"}, headers=h)
    assert r.status_code == 422


@needs_pg
def test_history_is_per_person_and_capped(tc, tapp, proj, monkeypatch):
    pid, h = proj["pid"], proj["h"]
    monkeypatch.setattr(R, "HISTORY_KEEP", 5)
    for i in range(8):
        term(tc, pid, h, f"echo {i}")
    items = tc.get(f"/strata/v1/projects/{pid}/terminal/history", headers=h).json()["items"]
    assert items == [f"echo {i}" for i in range(3, 8)]
    editor, _ = member(tapp, tc, proj["org"]["id"], pid, "editor", "ed@example.com")
    assert tc.get(f"/strata/v1/projects/{pid}/terminal/history", headers=editor).json()["items"] == []
    assert tc.delete(f"/strata/v1/projects/{pid}/terminal/history", headers=h).status_code == 200
    assert tc.get(f"/strata/v1/projects/{pid}/terminal/history", headers=h).json()["items"] == []


# ---- TM-TERM-5: size, time and rate ----------------------------------------------------------------------

@needs_pg
def test_output_deadline_and_rate_caps(tc, tapp, proj, monkeypatch):
    pid, h = proj["pid"], proj["h"]
    monkeypatch.setattr(S, "MAX_OUTPUT_LINES", 50)
    j = term(tc, pid, h, "sql select generate_series(1, 500) as n")
    assert "output stopped" in j["text"] and len(j["text"].splitlines()) <= 52
    monkeypatch.setattr(S, "DEADLINES", {**S.DEADLINES, "sleep": 0.3})
    j = term(tc, pid, h, "sleep 5")
    assert not j["ok"] and "took longer" in j["text"]
    monkeypatch.setattr(R, "COMMANDS_PER_MINUTE", 3)
    R.rate.hits.clear()
    oks = [term(tc, pid, h, "echo x")["ok"] for _ in range(4)]
    assert oks == [True, True, True, False]
    r = tc.post(f"/strata/v1/projects/{pid}/terminal/exec", json={"line": "x" * 120_000}, headers=h)
    assert r.status_code == 422


@needs_pg
def test_rest_paths_stay_under_the_rest_api(tc, tapp, proj):
    pid, h = proj["pid"], proj["h"]
    for path in ("/../../strata/v1/projects", "/%2e%2e/%2e%2e/v1/tenants", "//evil.example/x", "/a/../../b",
                 "/x\\..\\y", "/%2F..%2Fv1"):
        j = term(tc, pid, h, f"rest get {path}")
        assert not j["ok"] and "under the REST API" in j["text"], path


# ---- scripts ---------------------------------------------------------------------------------------

@needs_pg
def test_scripts_variables_and_stop_on_error(tc, tapp, proj):
    pid, h = proj["pid"], proj["h"]
    base = f"/strata/v1/projects/{pid}/terminal/scripts"
    assert tc.put(f"{base}/seed", json={"body": "# make a table\nsql create table if not exists t (v text)\n"
                                                "sql insert into t values ('${GREETING}-${WHO}')\n"
                                                "echo done ${PROJECT_ID}"}, headers=h).status_code == 200
    assert term(tc, pid, h, "var set GREETING hello")["ok"]
    j = term(tc, pid, h, "run seed WHO=world")
    assert j["ok"] and "seed finished" in j["text"] and f"done {pid}" in j["text"]
    assert "hello-world" in term(tc, pid, h, "sql select v from t")["text"]
    # set -e (the default) stops at the first failure; set +e carries on.
    tc.put(f"{base}/strict", json={"body": "echo one\nsql select nope\necho three"}, headers=h)
    j = term(tc, pid, h, "run strict")
    assert not j["ok"] and "one" in j["text"] and "three" not in j["text"] and "stopped at line 2" in j["text"]
    tc.put(f"{base}/lenient", json={"body": "set +e\necho one\nsql select nope\necho three"}, headers=h)
    j = term(tc, pid, h, "run lenient")
    assert j["ok"] and "three" in j["text"] and "1 failed" in j["text"]
    j = term(tc, pid, h, "run seed")  # WHO unset
    assert not j["ok"] and "unset variable ${WHO}" in j["text"]
    # Scripts call scripts, but not forever.
    tc.put(f"{base}/loop", json={"body": "run loop"}, headers=h)
    j = term(tc, pid, h, "run loop")
    assert not j["ok"] and "deep at most" in j["text"]
    # From a file, without saving it.
    f = {"name": "x.strata", "b64": base64.b64encode(b"echo from a file\n").decode()}
    assert "from a file" in term(tc, pid, h, "run --file", file=f)["text"]
    assert tc.put(f"{base}/big", json={"body": "#" * (S.SCRIPT_MAX_BYTES + 1)}, headers=h).status_code == 422
    assert tc.put(f"{base}/Bad Name", json={"body": "x"}, headers=h).status_code in (404, 422)
    assert "seed" in term(tc, pid, h, "script ls")["text"]
    assert "edit" in [e["type"] for e in term(tc, pid, h, "script edit seed")["events"]]
    assert term(tc, pid, h, "script rm lenient")["ok"]
    assert audits(tapp, "terminal.script.save") and audits(tapp, "terminal.script.delete")


@needs_pg
def test_mutating_commands_are_audited(tc, tapp, proj):
    pid, h = proj["pid"], proj["h"]
    term(tc, pid, h, "tables")
    term(tc, pid, h, "sql create table a (x int)")
    term(tc, pid, h, 'rest post /a {"x": 1}')
    ev = audits(tapp, "terminal.command")
    cmds = [(e.details["command"], e.details.get("subcommand"), e.client) for e in ev]
    assert ("sql", "create", "terminal") in cmds and ("rest", "post", "terminal") in cmds
    assert not any(c[0] == "tables" for c in cmds)
    assert all("line_sha256" in e.details for e in ev)
