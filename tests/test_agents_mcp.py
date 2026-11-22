"""Agents and the management MCP server: TEN-03, API-05, CX-01."""
import uuid

import pytest

from tests.conftest import auth


def _setup_agent(client, dev, pid=None, agent_role="editor"):
    agent = client.post(f"/v1/tenants/{dev.tenant_id}/agents", json={"name": "tera"}, headers=dev.h).json()
    aid = agent["principal"]["id"]
    if pid:
        client.post(f"/v1/projects/{pid}/grants", json={"principal_id": aid, "role": agent_role}, headers=dev.h)
    dlg = client.post("/v1/delegations", json={"agent_id": aid}, headers=dev.h).json()
    return agent, dlg


def _exchange(client, person_token, agent_token, audience):
    r = client.post("/v1/oauth/token", json={"subject_token": person_token, "actor_token": agent_token,
                                             "audience": audience})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def _mcp(client, token, method, params=None, id_=1):
    return client.post("/mcp", json={"jsonrpc": "2.0", "id": id_, "method": method, "params": params or {}},
                       headers={"Authorization": f"Bearer {token}"})


def test_delegated_call_needs_both_grants(client, dev, run):
    """TEN-03: a call the person may make but the agent may not is denied, and the reverse."""
    def member(name):
        m = client.post(f"/v1/tenants/{dev.tenant_id}/members", json={"email": f"{name}@x.example", "name": name},
                        headers=dev.h).json()
        return m["principal"]["id"], m["token"], m["default_workspace"]["id"]

    person_id, person_tok, person_ws = member("person")  # an ordinary member, not a tenant admin
    other_id, other_tok, other_ws = member("other")
    pa = client.post("/v1/projects", json={"workspace_id": person_ws, "name": "mine"}, headers=auth(person_tok))
    pb = client.post("/v1/projects", json={"workspace_id": other_ws, "name": "theirs"}, headers=auth(other_tok))
    run()
    pa, pb = pa.json()["project"]["id"], pb.json()["project"]["id"]
    agent = client.post(f"/v1/tenants/{dev.tenant_id}/agents", json={"name": "tera"}, headers=dev.h).json()
    aid = agent["principal"]["id"]
    client.post(f"/v1/projects/{pa}/grants", json={"principal_id": aid, "role": "viewer"}, headers=auth(person_tok))
    client.post(f"/v1/projects/{pb}/grants", json={"principal_id": aid, "role": "editor"}, headers=auth(other_tok))
    client.post("/v1/delegations", json={"agent_id": aid}, headers=auth(person_tok))
    h = auth(_exchange(client, person_tok, agent["token"], "cp-management"))
    # The person may suspend their project; the agent (viewer) may not: denied.
    assert client.get(f"/v1/projects/{pa}", headers=h).status_code == 200
    r = client.post(f"/v1/projects/{pa}:suspend", headers=h)
    assert r.status_code == 403 and "delegation:min" in r.json()["error"]["details"]["policy"]
    assert client.post(f"/v1/projects/{pa}:suspend", headers=auth(person_tok)).status_code == 202
    # The reverse: the agent may edit the other project; the person may not reach it: denied.
    assert client.get(f"/v1/projects/{pb}", headers=auth(agent["token"])).status_code == 200
    assert client.get(f"/v1/projects/{pb}", headers=h).status_code == 404


def test_audit_names_both_identities_and_token_names_both(client, dev, run):
    """TEN-03: every action records agent and person; the credential names the person as subject and the agent as actor."""
    pid, _ = dev.create_project(run=run)
    agent, dlg = _setup_agent(client, dev, pid)
    tok = _exchange(client, dev.token, agent["token"], "cp-management")
    who = client.get("/v1/whoami", headers=auth(tok)).json()
    assert who["person_id"] == dev.user_id and who["agent_id"] == agent["principal"]["id"]
    r = client.post(f"/v1/projects/{pid}/services", json={"service": "auth"}, headers=auth(tok))
    op = r.json()["operation"]
    assert op["on_behalf_of"] == dev.user_id and op["actor_id"] == agent["principal"]["id"]
    assert op["delegation_id"] == dlg["id"]
    ev = [e for e in client.get(f"/v1/tenants/{dev.tenant_id}/audit", headers=dev.h).json()["items"]
          if e["operation_id"] == op["id"]][0]
    assert ev["on_behalf_of"] == dev.user_id and ev["actor_id"] == agent["principal"]["id"]


def test_policy_requiring_approval_waits(client, dev, run):
    """TEN-03: an action whose policy requires approval waits for it; the agent cannot approve itself."""
    pid, _ = dev.create_project(run=run)
    client.patch(f"/v1/projects/{pid}", json={"require_approval": ["project.delete"]}, headers=dev.h)
    agent, _ = _setup_agent(client, dev, pid, agent_role="owner")
    h = auth(_exchange(client, dev.token, agent["token"], "cp-management"))
    r = client.delete(f"/v1/projects/{pid}", headers=h)
    op = r.json()["operation"]
    assert op["state"] == "awaiting_approval" and "approval" in r.json()["message"]
    run()
    assert client.get(f"/v1/projects/{pid}", headers=dev.h).json()["state"] == "ready"  # nothing happened yet
    assert client.post(f"/v1/operations/{op['id']}:approve", headers=h).status_code == 403
    assert client.post(f"/v1/operations/{op['id']}:approve", headers=dev.h).json()["state"] == "accepted"
    run()
    assert client.get(f"/v1/projects/{pid}", headers=dev.h).status_code == 404


def test_revoking_delegation_blocks_agent_not_person(client, dev, run):
    """TEN-03 + brief use case 'revoke a delegation': the next agent call is denied before execution;
    the person's next call succeeds."""
    pid, _ = dev.create_project(run=run)
    agent, dlg = _setup_agent(client, dev, pid)
    tok = _exchange(client, dev.token, agent["token"], "cp-management")
    assert client.get(f"/v1/projects/{pid}", headers=auth(tok)).status_code == 200
    mcp_tok = _exchange(client, dev.token, agent["token"], "cp-mcp")
    client.delete(f"/v1/delegations/{dlg['id']}", headers=dev.h)
    assert client.get(f"/v1/projects/{pid}", headers=auth(tok)).status_code == 401
    r = _mcp(client, mcp_tok, "tools/call", {"name": "suspend_project", "arguments": {"project_id": pid}})
    assert r.status_code == 401
    assert client.get(f"/v1/projects/{pid}", headers=dev.h).status_code == 200
    assert client.post("/v1/oauth/token", json={"subject_token": dev.token, "actor_token": agent["token"],
                                                "audience": "cp-mcp"}).status_code == 403


def test_mcp_accepts_only_tokens_issued_for_it(client, dev, run):
    """API-05: a token issued for any other service is rejected; API tokens are not accepted."""
    agent, _ = _setup_agent(client, dev)
    mgmt = _exchange(client, dev.token, agent["token"], "cp-management")
    for bad in (mgmt, dev.token, agent["token"], "garbage"):
        r = _mcp(client, bad, "initialize")
        assert r.status_code == 401 and "resource_metadata" in r.headers["www-authenticate"]
    # ...and the management API rejects MCP-audience tokens (no passthrough either way).
    mcp_tok = _exchange(client, dev.token, agent["token"], "cp-mcp")
    assert client.get("/v1/whoami", headers=auth(mcp_tok)).status_code == 401
    init = _mcp(client, mcp_tok, "initialize").json()["result"]
    assert init["protocolVersion"] and init["capabilities"]["tools"] is not None


def test_mcp_advertises_only_permitted_tools_with_hints(client, dev, run):
    """API-05: the server advertises only actions the caller may perform; each tool declares owner,
    schema, grants, side effects, approval and meter, plus the standard hints."""
    pid, _ = dev.create_project(run=run)
    viewer_agent = client.post(f"/v1/tenants/{dev.tenant_id}/agents", json={"name": "reader"}, headers=dev.h).json()
    client.post(f"/v1/projects/{pid}/grants", json={"principal_id": viewer_agent["principal"]["id"], "role": "viewer"},
                headers=dev.h)
    client.post("/v1/delegations", json={"agent_id": viewer_agent["principal"]["id"]}, headers=dev.h)
    tok = _exchange(client, dev.token, viewer_agent["token"], "cp-mcp")
    tools = {t["name"]: t for t in _mcp(client, tok, "tools/list").json()["result"]["tools"]}
    assert "delete_project" not in tools and "create_project" not in tools and "get_project" in tools
    t = tools["get_project"]
    assert t["annotations"]["readOnlyHint"] is True and t["inputSchema"]["required"] == ["project_id"]
    assert set(t["_meta"]) == {"owner", "required_grant", "side_effects", "approval", "meter"}
    owner_agent, _ = _setup_agent(client, dev, pid, agent_role="owner")
    tok2 = _exchange(client, dev.token, owner_agent["token"], "cp-mcp")
    tools2 = {t["name"]: t for t in _mcp(client, tok2, "tools/list").json()["result"]["tools"]}
    assert tools2["delete_project"]["annotations"]["destructiveHint"] is True


def test_same_create_through_mcp_and_console_same_decision_and_fields(client, dev, run):
    """API-05, CX-01: the same create through MCP and the console yields the same decision,
    operation and audit fields; MCP calls the API with its own credential naming both identities."""
    agent, dlg = _setup_agent(client, dev)
    client.post(f"/v1/workspaces/{dev.workspace_id}/grants", json={"principal_id": agent["principal"]["id"],
                                                                   "role": "editor"}, headers=dev.h)
    tok = _exchange(client, dev.token, agent["token"], "cp-mcp")
    key = uuid.uuid4().hex
    res = _mcp(client, tok, "tools/call", {"name": "create_project", "arguments": {
        "workspace_id": dev.workspace_id, "name": "via-mcp", "idempotency_key": key}}).json()["result"]
    assert res["isError"] is False and res["_meta"]["http_status"] == 202
    op_mcp = res["structuredContent"]["operation"]
    assert op_mcp["client"] == "mcp" and op_mcp["actor_id"] == agent["principal"]["id"]
    assert op_mcp["on_behalf_of"] == dev.user_id
    # The console reads the very same operation, with identical fields.
    assert client.get(f"/v1/operations/{op_mcp['id']}", headers=dev.headers("console")).json() == op_mcp
    # Retrying through MCP with the same key returns the original operation.
    again = _mcp(client, tok, "tools/call", {"name": "create_project", "arguments": {
        "workspace_id": dev.workspace_id, "name": "via-mcp", "idempotency_key": key}}).json()["result"]
    assert again["structuredContent"]["operation"]["id"] == op_mcp["id"] and again["structuredContent"]["replayed"]
    run()
    # Denials come back as the API's decision too.
    pid = res["structuredContent"]["project"]["id"]
    denied = _mcp(client, tok, "tools/call", {"name": "delete_project", "arguments": {"project_id": pid}}).json()["result"]
    assert denied["isError"] and denied["structuredContent"]["error"]["code"] == "forbidden"


def test_resume_through_other_client_after_lost_reply(client, dev, run):
    """Brief use case 'resume a suspended engine': lose the reply after an authorized resume, retry
    through the other client with the same key: one resume, one billing effect."""
    pid, _ = dev.create_project(run=run)
    client.post(f"/v1/projects/{pid}:suspend", headers=dev.h)
    run()
    agent, _ = _setup_agent(client, dev, pid)
    tok = _exchange(client, dev.token, agent["token"], "cp-mcp")
    first = _mcp(client, tok, "tools/call", {"name": "resume_project",
                                             "arguments": {"project_id": pid, "idempotency_key": "resume-1"}})
    op1 = first.json()["result"]["structuredContent"]["operation"]["id"]
    r = client.post(f"/v1/projects/{pid}:resume", headers=dev.headers("console", "resume-1"))
    assert r.status_code == 200 and r.json()["operation"]["id"] == op1
    run()
    ops = [o for o in client.get(f"/v1/projects/{pid}/operations", headers=dev.h).json()["items"]
           if o["type"] == "project.resume"]
    assert len(ops) == 1 and ops[0]["state"] == "succeeded"


def test_agent_needs_a_data_grant_to_read_rows(client, dev, run, platform):
    """Brief use case 'read Mercury Postgres': management access alone does not read data; with a scoped
    data grant the agent gets exactly the rows its database principal can read."""
    if not platform.registry.get("mercury").real:
        pytest.skip("needs the Postgres backend (set CP_TEST_MERCURY_URL)")
    import psycopg

    pid, _ = dev.create_project(run=run)
    br = dev.one(pid, "branch")
    rw = dev.one(pid, "endpoint")
    creds = client.post(f"/v1/projects/{pid}/resources/{rw['id']}/credentials:reveal", headers=dev.h).json()
    with psycopg.connect(creds["connection_uri"]) as c:
        c.execute("CREATE TABLE notes (id int, body text)")
        c.execute("INSERT INTO notes VALUES (1, 'a'), (2, 'b')")
    ro = client.post(f"/v1/projects/{pid}/resources", headers=dev.h, json={
        "service": "mercury", "kind": "endpoint", "name": "ro", "parent_id": br["id"],
        "spec": {"mode": "read_only", "max_cu": 1}}).json()["resource"]
    run()
    agent, _ = _setup_agent(client, dev, pid)
    tok = _exchange(client, dev.token, agent["token"], "cp-mcp")
    q = {"name": "query_database", "arguments": {"project_id": pid, "endpoint_id": ro["id"],
                                                 "sql": "select id, body from notes order by id"}}
    denied = _mcp(client, tok, "tools/call", q).json()["result"]
    assert denied["isError"] and "data grant" in denied["structuredContent"]["error"]
    for principal in (dev.user_id, agent["principal"]["id"]):
        client.post(f"/v1/projects/{pid}/resources/{ro['id']}/data-grants", json={"principal_id": principal},
                    headers=dev.h)
    rows = _mcp(client, tok, "tools/call", q).json()["result"]["structuredContent"]["rows"]
    assert rows == [{"id": 1, "body": "a"}, {"id": 2, "body": "b"}]
    write = _mcp(client, tok, "tools/call", {"name": "query_database", "arguments": {
        "project_id": pid, "endpoint_id": ro["id"], "sql": "delete from notes"}}).json()["result"]
    assert write["isError"] and "read-only" in write["structuredContent"]["error"]


def test_mcp_shows_estimate_and_admission_before_chargeable_action(client, dev, run):
    """CX-05: the estimate and admission outcome appear through MCP before a chargeable action starts."""
    agent, _ = _setup_agent(client, dev)
    client.post(f"/v1/workspaces/{dev.workspace_id}/grants", json={"principal_id": agent["principal"]["id"],
                                                                   "role": "editor"}, headers=dev.h)
    tok = _exchange(client, dev.token, agent["token"], "cp-mcp")
    res = _mcp(client, tok, "tools/call", {"name": "create_project", "arguments": {
        "workspace_id": dev.workspace_id, "name": "preview", "dry_run": True}}).json()["result"]["structuredContent"]
    assert res["estimate"]["label"] == "estimate" and res["admission"]["allowed"] is True
    assert client.get("/v1/projects", headers=dev.h).json()["items"] == []
