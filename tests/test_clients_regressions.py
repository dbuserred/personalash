"""Regressions in the clients and their edges: cpctl, the management and Strata MCP servers, the API
paths Terraform relies on, operations cancelled before their first step, approvals, and OpenAPI.

The Terraform provider's own tests for the same review are in
terraform-provider-cp/internal/provider/resources_test.go."""
import collections
import io
import json
import uuid

from control_plane import cli, clock
from tests.conftest import auth
from tests.test_agents_mcp import _exchange, _setup_agent
from tests.test_strata import needs_pg, project, sapp, sc  # noqa: F401  (fixtures)
from tests.test_strata_ai import agent_token, call, mcp


# ---- cpctl ---------------------------------------------------------------------------------------------

def _cli(client, argv, monkeypatch, tmp_path, token):
    """Run cpctl against the test app with `--token` only (no saved config). Returns the exit code and
    the JSON it printed, if any."""
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "cpctl.json")
    out = io.StringIO()
    code = cli.run(["--token", token] + argv, client=client, out=out)
    text = out.getvalue()
    return code, (json.loads(text[text.index("{"):]) if "{" in text else None)


def test_cli_dry_run_suspend_does_not_suspend(client, dev, run, monkeypatch, tmp_path):
    pid, _ = dev.create_project(run=run)
    code, body = _cli(client, ["--dry-run", "projects", "suspend", pid], monkeypatch, tmp_path, dev.token)
    run()
    state = client.get(f"/v1/projects/{pid}", headers=dev.h).json()["state"]
    assert "operation" not in (body or {}), body
    assert state == "ready", state


def test_cli_dry_run_delete_does_not_delete(client, dev, run, monkeypatch, tmp_path):
    pid, _ = dev.create_project(run=run)
    code, body = _cli(client, ["--dry-run", "projects", "delete", pid], monkeypatch, tmp_path, dev.token)
    run()
    assert client.get(f"/v1/projects/{pid}", headers=dev.h).status_code == 200


def test_cli_dry_run_services_enable_does_not_enable(client, dev, run, monkeypatch, tmp_path):
    pid, _ = dev.create_project(run=run)
    code, body = _cli(client, ["--dry-run", "services", "enable", pid, "auth"], monkeypatch, tmp_path, dev.token)
    assert "operation" not in (body or {}), body
    run()
    assert not [s for s in client.get(f"/v1/projects/{pid}/services", headers=dev.h).json()["items"]
                if s["service"] == "auth"]


def test_cli_dry_run_branches_create_does_not_create(client, dev, run, monkeypatch, tmp_path):
    pid, _ = dev.create_project(run=run)
    code, body = _cli(client, ["--dry-run", "branches", "create", pid, "--name", "feat"], monkeypatch, tmp_path,
                      dev.token)
    assert code == 0, body
    assert "operation" not in (body or {}), body
    run()
    assert not [b for b in dev.resources(pid, kind="branch") if b["name"] == "feat"]


def test_cli_dry_run_refuses_commands_without_a_preview(client, dev, run, monkeypatch, tmp_path):
    pid, _ = dev.create_project(run=run)
    r = client.post(f"/v1/projects/{pid}:suspend", headers=dev.headers(key=uuid.uuid4().hex))
    op = r.json()["operation"]["id"]
    code, _ = _cli(client, ["--dry-run", "ops", "cancel", op], monkeypatch, tmp_path, dev.token)
    assert code != 0
    assert client.get(f"/v1/operations/{op}", headers=dev.h).json()["state"] != "cancelled"


def test_cli_ops_wait_exits_nonzero_on_cancelled(client, dev, run, monkeypatch, tmp_path):
    pid, _ = dev.create_project(run=run)
    r = client.post(f"/v1/projects/{pid}:suspend", headers=dev.headers(key=uuid.uuid4().hex))
    op = r.json()["operation"]["id"]
    assert client.post(f"/v1/operations/{op}:cancel", headers=dev.h).json()["state"] == "cancelled"
    code, body = _cli(client, ["ops", "wait", op], monkeypatch, tmp_path, dev.token)
    assert body["state"] == "cancelled"
    assert code != 0


def test_cli_ops_wait_exits_nonzero_on_timeout(client, dev, run, monkeypatch, tmp_path):
    pid, _ = dev.create_project(run=run)
    r = client.post(f"/v1/projects/{pid}:suspend", headers=dev.headers(key=uuid.uuid4().hex))
    op = r.json()["operation"]["id"]
    code, body = _cli(client, ["ops", "wait", op, "--timeout", "0"], monkeypatch, tmp_path, dev.token)
    assert body["state"] not in ("succeeded",)
    assert code != 0


def test_cli_ops_wait_exits_zero_on_success(client, dev, run, monkeypatch, tmp_path):
    pid, _ = dev.create_project(run=run)
    r = client.post(f"/v1/projects/{pid}:suspend", headers=dev.headers(key=uuid.uuid4().hex))
    op = r.json()["operation"]["id"]
    run()
    code, body = _cli(client, ["ops", "wait", op], monkeypatch, tmp_path, dev.token)
    assert body["state"] == "succeeded" and code == 0


def test_cli_branches_create_without_database_is_clean_error(client, dev, run, monkeypatch, tmp_path):
    code, body = _cli(client, ["branches", "create", "prj_" + "0" * 20, "--name", "feat"], monkeypatch, tmp_path,
                      dev.token)
    assert code == 1


def test_cli_limits_with_token_flag_only(client, dev, run, monkeypatch, tmp_path):
    code, body = _cli(client, ["limits"], monkeypatch, tmp_path, dev.token)
    assert code == 0, body


# ---- management MCP server ------------------------------------------------------------------------------

def _mcp_token(client, dev, pid=None, role="owner"):
    agent, _ = _setup_agent(client, dev, pid, agent_role=role)
    client.post(f"/v1/workspaces/{dev.workspace_id}/grants", json={"principal_id": agent["principal"]["id"],
                                                                   "role": "owner"}, headers=dev.h)
    return _exchange(client, dev.token, agent["token"], "cp-mcp")


def test_mcp_missing_required_argument_is_a_jsonrpc_error(client, dev, run):
    tok = _mcp_token(client, dev)
    r = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                  "params": {"name": "get_project", "arguments": {}}},
                    headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200, r.status_code
    body = r.json()
    assert "error" in body or body["result"]["isError"]
    assert body["error"]["code"] == -32602, body


def test_mcp_create_branch_missing_database_id(client, dev, run):
    pid, _ = dev.create_project(run=run)
    tok = _mcp_token(client, dev, pid)
    r = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                  "params": {"name": "create_branch", "arguments": {"project_id": pid, "name": "b"}}},
                    headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200, r.status_code
    assert r.json()["error"]["code"] == -32602, r.json()


def test_mcp_parse_error(client, dev, run):
    tok = _mcp_token(client, dev)
    r = client.post("/mcp", content=b"{not json", headers={"Authorization": f"Bearer {tok}",
                                                            "content-type": "application/json"})
    assert r.status_code in (200, 400), r.status_code
    assert r.json()["error"]["code"] == -32700


def test_mcp_batch_with_notification_returns_no_entry_for_it(client, dev, run):
    tok = _mcp_token(client, dev)
    r = client.post("/mcp", json=[{"jsonrpc": "2.0", "method": "notifications/initialized"},
                                  {"jsonrpc": "2.0", "id": 7, "method": "ping"}],
                    headers={"Authorization": f"Bearer {tok}"})
    body = r.json()
    assert [m.get("id") for m in body] == [7], body


def test_mcp_batch_of_only_notifications_gets_no_body(client, dev, run):
    tok = _mcp_token(client, dev)
    r = client.post("/mcp", json=[{"jsonrpc": "2.0", "method": "notifications/initialized"}],
                    headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 202 and not r.content


# ---- environments: an idempotent replay ---------------------------------------------------------------

def test_environment_create_replay_includes_environment(client, dev, run):
    pid, _ = dev.create_project(run=run)
    key = uuid.uuid4().hex
    first = client.post(f"/v1/projects/{pid}/environments", json={"name": "dev"}, headers=dev.headers(key=key))
    assert first.status_code == 202, first.text
    again = client.post(f"/v1/projects/{pid}/environments", json={"name": "dev"}, headers=dev.headers(key=key))
    assert again.status_code == 200 and again.json()["replayed"] is True
    assert again.json().get("environment", {}).get("id") == first.json()["environment"]["id"], again.json().keys()


# ---- what Terraform's cp_service reads ------------------------------------------------------------------

def test_disabled_service_reads_as_deleted_for_terraform(client, dev, run):
    """cp_service.Read GETs /resources/{id}. The API keeps a deleted resource's lineage readable (200,
    state "deleted"), so the provider must treat that state as gone, not only a 404 (its Go test)."""
    pid, _ = dev.create_project(run=run)
    r = client.post(f"/v1/projects/{pid}/services", json={"service": "auth"}, headers=dev.headers(key=uuid.uuid4().hex))
    rid = r.json()["resource"]["id"]
    run()
    d = client.delete(f"/v1/projects/{pid}/services/auth?confirm=true", headers=dev.headers(key=uuid.uuid4().hex))
    assert d.status_code == 202, d.text
    run()
    g = client.get(f"/v1/projects/{pid}/resources/{rid}", headers=dev.h)
    assert g.status_code == 200, g.status_code
    assert g.json()["state"] == "deleted" and g.json()["deleted_at"], g.json()


# ---- operations cancelled before their first step -----------------------------------------------------

def _ready_backup(client, dev, run, pid):
    br = dev.one(pid, "branch")
    r = client.post(f"/v1/projects/{pid}/backups", json={"resource_id": br["id"]},
                    headers=dev.headers(key=uuid.uuid4().hex))
    assert r.status_code == 202, r.text
    run()
    b = r.json()["backup"]["id"]
    assert [x for x in client.get(f"/v1/projects/{pid}/backups", headers=dev.h).json()["items"]
            if x["id"] == b][0]["state"] == "ready"
    return br, b


def test_cancel_backup_create_before_start_leaves_no_pending_backup(client, dev, run):
    pid, _ = dev.create_project(run=run)
    br = dev.one(pid, "branch")
    r = client.post(f"/v1/projects/{pid}/backups", json={"resource_id": br["id"]},
                    headers=dev.headers(key=uuid.uuid4().hex))
    op, b = r.json()["operation"]["id"], r.json()["backup"]["id"]
    assert client.post(f"/v1/operations/{op}:cancel", headers=dev.h).json()["state"] == "cancelled"
    run()
    items = [x for x in client.get(f"/v1/projects/{pid}/backups", headers=dev.h).json()["items"] if x["id"] == b]
    assert not items or items[0]["state"] not in ("pending", "creating"), items


def test_cancel_restore_new_branch_before_start_leaves_no_creating_branch(client, dev, run):
    pid, _ = dev.create_project(run=run)
    br, b = _ready_backup(client, dev, run, pid)
    r = client.post(f"/v1/projects/{pid}/backups/{b}:restore", json={"name": "rb"},
                    headers=dev.headers(key=uuid.uuid4().hex))
    assert r.status_code == 202, r.text
    op = r.json()["operation"]["id"]
    assert client.post(f"/v1/operations/{op}:cancel", headers=dev.h).json()["state"] == "cancelled"
    run()
    left = [x for x in dev.resources(pid, kind="branch") if x["name"] == "rb"]
    assert not left, [(x["name"], x["state"]) for x in left]


def test_cancel_restore_overwrite_before_start_reverts_source(client, dev, run):
    pid, _ = dev.create_project(run=run)
    br, b = _ready_backup(client, dev, run, pid)
    r = client.post(f"/v1/projects/{pid}/backups/{b}:restore", json={"target": "overwrite", "confirm": True},
                    headers=dev.headers(key=uuid.uuid4().hex))
    assert r.status_code == 202, r.text
    op = r.json()["operation"]["id"]
    assert client.post(f"/v1/operations/{op}:cancel", headers=dev.h).json()["state"] == "cancelled"
    run()
    st = client.get(f"/v1/projects/{pid}/resources/{br['id']}", headers=dev.h).json()["state"]
    assert st == "ready", st


def test_cancel_environment_create_before_start_frees_the_name(client, dev, run):
    pid, _ = dev.create_project(run=run)
    r = client.post(f"/v1/projects/{pid}/environments", json={"name": "dev"}, headers=dev.headers(key=uuid.uuid4().hex))
    op = r.json()["operation"]["id"]
    assert client.post(f"/v1/operations/{op}:cancel", headers=dev.h).json()["state"] == "cancelled"
    run()
    envs = {e["name"]: e["state"] for e in client.get(f"/v1/projects/{pid}/environments", headers=dev.h).json()["items"]}
    assert "dev" not in envs, envs
    again = client.post(f"/v1/projects/{pid}/environments", json={"name": "dev"}, headers=dev.headers(key=uuid.uuid4().hex))
    assert again.status_code == 202, (envs, again.json())


def test_cancel_workspace_resource_delete_before_start_keeps_it(client, dev, run):
    r = client.post(f"/v1/workspaces/{dev.workspace_id}/resources", json={"kind": "sql_file", "name": "q", "content": "select 1"},
                    headers=dev.headers(key=uuid.uuid4().hex))
    assert r.status_code == 202, r.text
    run()
    rid = r.json()["resource"]["id"]
    d = client.delete(f"/v1/workspaces/{dev.workspace_id}/resources/{rid}", headers=dev.headers(key=uuid.uuid4().hex))
    assert d.status_code == 202, d.text
    op = d.json()["operation"]["id"]
    assert client.post(f"/v1/operations/{op}:cancel", headers=dev.h).json()["state"] == "cancelled"
    run()
    items = {x["id"]: x["state"] for x in client.get(f"/v1/workspaces/{dev.workspace_id}/resources",
                                                      headers=dev.h).json()["items"]}
    assert items.get(rid) == "ready", items


# ---- approvals ----------------------------------------------------------------------------------------

def test_demoted_delegator_cannot_approve_delete_they_could_not_do(client, dev, run):
    m = client.post(f"/v1/tenants/{dev.tenant_id}/members", json={"email": "p@x.example", "name": "p"},
                    headers=dev.h).json()
    pid_, ptok, pws = m["principal"]["id"], m["token"], m["default_workspace"]["id"]
    r = client.post("/v1/projects", json={"workspace_id": pws, "name": "mine"},
                    headers={**auth(ptok), "Idempotency-Key": uuid.uuid4().hex})
    assert r.status_code == 202, r.text
    run()
    pid = r.json()["project"]["id"]
    assert client.patch(f"/v1/projects/{pid}", json={"require_approval": ["project.delete"]},
                        headers=auth(ptok)).status_code == 200
    agent = client.post(f"/v1/tenants/{dev.tenant_id}/agents", json={"name": "a"}, headers=dev.h).json()
    aid = agent["principal"]["id"]
    client.post(f"/v1/projects/{pid}/grants", json={"principal_id": aid, "role": "owner"}, headers=dev.h)
    client.post("/v1/delegations", json={"agent_id": aid}, headers=auth(ptok))
    h = auth(_exchange(client, ptok, agent["token"], "cp-management"))
    d = client.delete(f"/v1/projects/{pid}", headers=h)
    assert d.status_code == 202, d.text
    op = d.json()["operation"]
    assert op["state"] == "awaiting_approval"
    # The person is now only an editor: they could no longer delete the project themselves.
    g = client.post(f"/v1/workspaces/{pws}/grants", json={"principal_id": pid_, "role": "editor"}, headers=dev.h)
    assert g.status_code == 201, g.text
    assert client.delete(f"/v1/projects/{pid}", headers=auth(ptok)).status_code == 403
    a = client.post(f"/v1/operations/{op['id']}:approve", headers=auth(ptok))
    assert a.status_code == 403, a.json()
    # A project owner still can.
    assert client.post(f"/v1/operations/{op['id']}:approve", headers=dev.h).status_code == 200


# ---- OpenAPI ------------------------------------------------------------------------------------------

def test_openapi_operation_ids_are_unique(client):
    spec = client.get("/openapi.json").json()
    ids = collections.Counter(op["operationId"] for p in spec["paths"].values() for m, op in p.items()
                              if isinstance(op, dict) and "operationId" in op)
    assert not [k for k, v in ids.items() if v > 1], [k for k, v in ids.items() if v > 1]


# ---- Strata agents MCP server -------------------------------------------------------------------------

@needs_pg
def test_agent_token_expires(sc, project):
    p = project
    r = sc.post(f"/strata/v1/projects/{p['pid']}/agents", json={"name": "x", "expires_in_days": 1}, headers=p["h"])
    tok = r.json()["token"]
    assert mcp(sc, p, tok, "tools/list").status_code == 200
    clock.advance(86400 + 5)
    assert mcp(sc, p, tok, "tools/list").status_code == 401


@needs_pg
def test_execute_sql_row_limit(sc, project):
    p = project
    a = agent_token(sc, p)
    res = call(sc, p, a["token"], "execute_sql", query="select g from generate_series(1, 500) g")
    sc_ = res["structuredContent"]
    assert len(sc_["rows"]) == 200 and sc_.get("truncated") is True, {k: v for k, v in sc_.items() if k != "rows"}


@needs_pg
def test_get_logs_bad_limit_is_a_tool_error(sc, project):
    p = project
    a = agent_token(sc, p)
    r = mcp(sc, p, a["token"], "tools/call", {"name": "get_logs", "arguments": {"limit": "lots"}})
    assert r.status_code == 200, r.status_code
    res = r.json()["result"]
    assert res["isError"] and "limit" in res["content"][0]["text"], res


@needs_pg
def test_get_logs_level_and_limit(sc, project):
    p = project
    a = agent_token(sc, p)
    res = call(sc, p, a["token"], "get_logs", limit=500)
    assert not res["isError"]
    assert len(res["structuredContent"]["logs"]) <= 200


@needs_pg
def test_strata_mcp_batch_notification_gets_no_reply(sc, project):
    p = project
    a = agent_token(sc, p)
    r = sc.post(f"{p['base']}/mcp", json=[{"jsonrpc": "2.0", "method": "notifications/initialized"},
                                          {"jsonrpc": "2.0", "id": 3, "method": "ping"}],
                headers={"Authorization": f"Bearer {a['token']}"})
    assert [m.get("id") for m in r.json()] == [3], r.json()


@needs_pg
def test_read_only_token_tools_annotations(sc, project):
    p = project
    a = agent_token(sc, p)
    tools = mcp(sc, p, a["token"], "tools/list").json()["result"]["tools"]
    for t in tools:
        assert t["annotations"]["readOnlyHint"] is True, t["name"]
