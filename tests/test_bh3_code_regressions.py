"""Bug hunt 3, customer code and integrations: regressions for what was found and fixed.

  * TM-IAM-12  writes in the customer's AWS account (aws call, storage put, aws verify, a function's
               invoke and logs) and Enterprise MCP tools that aren't read-only were authorized as
               viewer-level reads: a read-only guardrail stopped none of them;
  * TM-AWS-10  a function's environment (and other secret-bearing fields) came back unmasked
               through `aws call`;
  * TM-AWS-11  `aws call` reached other projects' functions and logs in a shared AWS account, and
               the Functions preset was account-wide;
  * TM-FN-9    every function ran as the one execution role that may read the service_role key;
  * TM-AI-6    every AWS session through one trust binding shared the private assistant data;
  * TM-STORAGE-1  deleting a bucket checked emptiness under the caller's row-level security;
  * TM-CONSOLE-1  the console pages allowed inline script.

AWS is never called (the fakes of tests/test_strata_aws.py and tests/test_strata_functions.py)."""
import base64
import dataclasses
import io
import json
import pathlib
import re

import pytest
from botocore.response import StreamingBody
from fastapi.testclient import TestClient
from sqlalchemy import select

from control_plane import create_app
from control_plane.iam import catalog as C
from control_plane.models import Principal
from control_plane.strata.aws import confine, core
from control_plane.strata.functions import core as F
from control_plane.strata.functions.templates import SOURCES
from tests.test_strata import account, needs_pg, org, project, run, sapp, sc, sql  # noqa: F401  (fixtures)
from tests.test_strata_aws import ACCOUNT, aapp, ac, connect, setup, world  # noqa: F401
from tests.test_strata_aws import project as new_project
from tests.test_strata_functions import aws, cfg, connected, create, stub_create  # noqa: F401
from tests.test_strata_iam import ACCT, ROLE_ARN, bearer, login, role_creds, sts  # noqa: F401
from tests.test_strata_ec_teradata import fake  # noqa: F401  (fixture)
from tests.test_strata_terminal import member
from tests.test_strata_teradata_emcp import em  # noqa: F401  (fixture)

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _guardrail(ac, oid, h, *actions):
    """The documented ReadOnlyOrg guardrail (plus `actions`), attached to the organization."""
    r = ac.post(f"/strata/v1/orgs/{oid}/iam/policies", headers=h, json={"name": "ReadOnlyOrg", "document": {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["strata:Get*", "strata:List*", "strata:Describe*", *actions],
                       "Resource": "*"}]}})
    assert r.status_code == 201, r.text
    r = ac.post(f"/strata/v1/orgs/{oid}/iam/attachments", headers=h, json={
        "policy_id": r.json()["id"], "target_type": "org", "target_id": oid, "purpose": "guardrail"})
    assert r.status_code == 201, r.text


def _principal(app, email):
    with app.state.platform.sessions() as db:
        return db.scalars(select(Principal).where(Principal.email == email)).one().id


# ---- TM-IAM-12: writes in the customer's account are their own IAM actions ------------------------------------

def test_read_only_guardrail_refuses_writes_in_the_customers_aws_account(ac, aapp, world, aws):
    """BH3-CODE-1: with the ReadOnlyOrg guardrail, s3 put-object and lambda invoke through `aws call`,
    `storage put`, `aws verify` and a function's invoke and logs are refused (403, naming their
    action) and nothing is sent to AWS; reads go on working."""
    pid, h = connected(ac, aws, world)
    stub_create(aws, pid, "hello")
    assert create(ac, pid, h).json()["operation"]["state"] == "succeeded"
    ac.post(f"/strata/v1/projects/{pid}/aws/resources", headers=h, json={"arn": "arn:aws:s3:::victim-data"})
    _guardrail(ac, world["o"]["id"], h)
    assert ac.put(f"/strata/v1/projects/{pid}/aws", json={"widened": True}, headers=h).status_code == 403  # control
    assert ac.get(f"/strata/v1/projects/{pid}/functions", headers=h).status_code == 200                  # reads work
    sent = len(aws.sent)
    aws.stub("s3").add_response("put_object", {"ETag": '"x"'})
    aws.stub("lambda").add_response("invoke", {"StatusCode": 200, "Payload": StreamingBody(io.BytesIO(b"1"), 1)})
    tries = {
        "strata:CallAws": [
            ("post", "/aws/call", {"service": "s3", "operation": "put-object",
                                   "args": ["--bucket", "victim-data", "--key", "planted.txt"],
                                   "body_b64": base64.b64encode(b"planted").decode()}),
            ("post", "/aws/call", {"service": "lambda", "operation": "invoke",
                                   "args": ["--function-name", F.aws_name(pid, "hello")]}),
            ("post", "/aws/call", {"service": "sts", "operation": "get-caller-identity"}),
            ("post", "/aws:verify", None)],
        "strata:WriteAwsStorage": [("post", "/aws/storage", {"action": "put", "uri": "s3://victim-data/planted.txt",
                                                            "body_b64": base64.b64encode(b"x").decode()})],
        "strata:InvokeFunction": [("post", "/functions/hello:invoke", {"payload": {}})],
        "strata:ReadFunctionLogs": [("get", "/functions/hello/logs", None)],
    }
    for action, calls in tries.items():
        for method, path, body in calls:
            r = getattr(ac, method)(f"/strata/v1/projects/{pid}{path}", headers=h,
                                    **({"json": body} if body is not None else {}))
            assert r.status_code == 403, (path, body, r.status_code, r.text)
            assert r.json()["error"]["details"]["iam_action"] == action, (path, r.text)
    assert len(aws.sent) == sent, aws.sent[sent:]


def test_aws_call_changes_need_the_editor_role_even_when_iam_allows(ac, aapp, world, aws):
    """An identity policy may give a viewer strata:CallAws; an operation that changes something
    still takes the editor role (catalog.mutating)."""
    pid, h = connected(ac, aws, world, preset=None)
    viewer, _ = member(aapp, ac, world["o"]["id"], pid, "viewer", "v@example.com")
    oid = world["o"]["id"]
    r = ac.post(f"/strata/v1/orgs/{oid}/iam/policies", headers=h, json={"name": "AwsReads", "document": {
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "strata:CallAws", "Resource": "*"}]}})
    assert r.status_code == 201, r.text
    r = ac.post(f"/strata/v1/orgs/{oid}/iam/attachments", headers=h, json={
        "policy_id": r.json()["id"], "target_type": "member", "target_id": _principal(aapp, "v@example.com")})
    assert r.status_code == 201, r.text
    aws.who(f"arn:aws:iam::{ACCOUNT}:role/StrataAccess-shop")
    r = ac.post(f"/strata/v1/projects/{pid}/aws/call", headers=viewer,
                json={"service": "sts", "operation": "get-caller-identity"})
    assert r.status_code == 200, r.text
    sent = len(aws.sent)
    r = ac.post(f"/strata/v1/projects/{pid}/aws/call", headers=viewer, json={
        "service": "s3", "operation": "put-object", "args": ["--bucket", "b", "--key", "k"],
        "body_b64": base64.b64encode(b"x").decode()})
    assert r.status_code == 403 and r.json()["error"]["details"]["policy"] == "editor-role", r.text
    assert len(aws.sent) == sent


def test_every_tool_maps_to_the_action_it_needs():
    """The Functions and dbt tools map (they were refused whenever IAM was in force), and the ones
    that run code or read logs aren't viewer-level reads."""
    from control_plane.strata import agents, assistant

    names = {s["name"] for s in agents.tool_specs("read_write", "on", [])} | {"tdmcp_anything", "teradata_query"}
    names |= {t["name"] for t in assistant._anthropic_tools("on", [], functions=True)}
    assert {"list_functions", "get_function_logs", "invoke_function", "deploy_function", "dbt_trigger_run",
            "dbt_list_jobs"} <= names
    assert not sorted(n for n in names if C.for_tool(n) is None)
    want = {"list_functions": "ListFunctions", "get_function_logs": "ReadFunctionLogs",
            "invoke_function": "InvokeFunction", "deploy_function": "UpdateProject",
            "dbt_trigger_run": "RunTransformations", "dbt_list_jobs": "ReadTransformations"}
    assert {n: C.for_tool(n).name for n in want} == want
    for name in ("CallAws", "WriteAwsStorage", "InvokeFunction", "ReadFunctionLogs", "InvokeEnterpriseMcpWriteTool"):
        assert C.BY_NAME[name].level == "editor" and not name.startswith(("Get", "List", "Describe"))
    assert C.for_check("project.read").name == "GetProject"


def test_enterprise_mcp_write_tools_need_their_own_action(sc, sapp, project, em):
    """A guardrail that allows strata:InvokeEnterpriseMcpTool (and reads) lets read-only tools run,
    and refuses the ones that aren't read-only (strata:InvokeEnterpriseMcpWriteTool), at the
    console and at the MCP server, before the remote server is called."""
    from tests.test_strata_ai import agent_token, mcp
    from tests.test_strata_ec_teradata import enable_ec
    from tests.test_strata_teradata_emcp import connect as em_connect, path

    p = project
    em_connect(sc, p, em.v4)
    enable_ec(sc, sapp, p)
    rw = agent_token(sc, p, mode="read_write")["token"]
    with sapp.state.platform.sessions() as db:
        from control_plane.models import Project

        oid = db.get(Project, p["pid"]).tenant_id
    _guardrail(sc, oid, p["h"], "strata:InvokeEnterpriseMcpTool", "strata:ExecuteSql", "strata:ListTables")
    r = sc.post(path(p) + "/tools/tdmcp_base_tableList:call", json={"arguments": {"db_name": "demo"}}, headers=p["h"])
    assert r.status_code == 200 and r.json()["isError"] is False, r.text
    before = len(getattr(em.v4, "calls_made", []))
    r = sc.post(path(p) + "/tools/sql_executeStatement:call", json={"arguments": {"sql": "DROP TABLE t"}, "write": True},
                headers=p["h"])
    assert r.status_code == 403 and r.json()["error"]["details"]["iam_action"] == "strata:InvokeEnterpriseMcpWriteTool", \
        r.text
    out = mcp(sc, p, rw, "tools/call", {"name": "tdmcp_sql_executeStatement", "arguments": {"sql": "DROP TABLE t"}})
    res = out.json().get("result") or {}
    assert res.get("isError") is True and "InvokeEnterpriseMcpWriteTool" in json.dumps(res), out.text
    assert not [c for c in getattr(em.v4, "calls_made", [])[before:] if c["name"] == "sql_executeStatement"]


# ---- TM-AWS-10 / TM-AWS-11: masking and confinement ----------------------------------------------------------

SECRET = "sk_live_9f8e7d6c5b4a39281706f5e4d3c2b1a0"


def test_function_secrets_are_masked_and_lambda_is_confined_to_the_project(ac, aapp, world, aws):
    """BH3-CODE-2: project A's editor asks, through A's `aws call`, for project B's function (same
    AWS account): refused as not found, nothing sent. A's own function's environment comes back
    with its names and no values; list-functions answers A's functions only."""
    pid_b, h = connected(ac, aws, world)                    # "shop"
    stub_create(aws, pid_b, "charge")
    r = create(ac, pid_b, h, name="charge", env={"STRIPE_SECRET": SECRET})
    assert r.status_code == 202 and r.json()["operation"]["state"] == "succeeded", r.text
    pid_a = new_project(ac, aapp, h, world["t"], "blog")
    r, _ = connect(ac, aws, pid_a, h, arn=f"arn:aws:iam::{ACCOUNT}:role/StrataAccess-blog")
    assert r.status_code == 200, r.text
    hc, _ = member(aapp, ac, world["o"]["id"], pid_a, "editor", "contractor@example.com")
    assert ac.get(f"/strata/v1/projects/{pid_b}/functions/charge", headers=hc).status_code == 404
    sent = len(aws.sent)
    for args in (["--function-name", F.aws_name(pid_b, "charge")],
                 ["--function-name", f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:{F.aws_name(pid_b, 'charge')}"],
                 ["--function-name", f"{ACCOUNT}:function:{F.aws_name(pid_b, 'charge')}:prod"]):
        r = ac.post(f"/strata/v1/projects/{pid_a}/aws/call", headers=hc, json={
            "service": "lambda", "operation": "get-function-configuration", "args": args})
        assert r.status_code == 404 and SECRET not in r.text, (args, r.text)
    r = ac.post(f"/strata/v1/projects/{pid_a}/aws/call", headers=hc, json={
        "service": "logs", "operation": "filter-log-events",
        "args": ["--log-group-name", F.log_group(F.aws_name(pid_b, "charge"))]})
    assert r.status_code == 404, r.text
    assert len(aws.sent) == sent, aws.sent[sent:]
    # A's own function: the names, not the values (an owner's --reveal shows them, audited).
    mine = F.aws_name(pid_a, "api")
    lam = aws.stub("lambda")
    lam.add_response("get_function_configuration", {**cfg(pid_a, "api", env={"DB_PASSWORD": SECRET, "MODE": "x"})})
    r = ac.post(f"/strata/v1/projects/{pid_a}/aws/call", headers=hc, json={
        "service": "lambda", "operation": "get-function-configuration", "args": ["--function-name", mine]})
    assert r.status_code == 200, r.text
    assert SECRET not in r.text and set(r.json()["result"]["Environment"]["Variables"]) == {"DB_PASSWORD", "MODE"}
    assert "Environment.Variables" in r.json()["masked"]
    lam.add_response("get_function_configuration", {**cfg(pid_a, "api", env={"DB_PASSWORD": SECRET})})
    r = ac.post(f"/strata/v1/projects/{pid_a}/aws/call", headers=hc, json={
        "service": "lambda", "operation": "get-function-configuration", "args": ["--function-name", mine],
        "reveal": True})
    assert r.status_code == 403
    r = ac.post(f"/strata/v1/projects/{pid_a}/aws/call", headers=h, json={
        "service": "lambda", "operation": "get-function-configuration", "args": ["--function-name", mine],
        "reveal": True})
    assert r.status_code == 200 and SECRET in r.text
    # list-functions: A's functions only, their environments masked.
    lam.add_response("list_functions", {"Functions": [cfg(pid_b, "charge", env={"STRIPE_SECRET": SECRET}),
                                                      cfg(pid_a, "api", env={"DB_PASSWORD": SECRET})]})
    r = ac.post(f"/strata/v1/projects/{pid_a}/aws/call", headers=hc, json={"service": "lambda",
                                                                           "operation": "list-functions"})
    assert r.status_code == 200, r.text
    assert [f["FunctionName"] for f in r.json()["result"]["Functions"]] == [mine] and SECRET not in r.text


def test_secret_fields_are_masked_broadly():
    raw = {
        "Parameter": {"Name": "/app/db", "Type": "SecureString", "Value": "pw-1"},
        "Parameters": [{"Name": "/app/x", "Type": "String", "Value": "plain"},
                       {"Name": "/app/y", "Type": "SecureString", "Value": "pw-2"}],
        "Configuration": {"FunctionName": "f", "Environment": {"Variables": {"K": "pw-3"}}},
        "Code": {"RepositoryType": "S3", "Location": "https://awslambda.example/presigned?sig=pw-4"},
        "taskDefinition": {"containerDefinitions": [{"name": "c", "environment": [{"name": "TOKEN", "value": "pw-5"}]}]},
        "project": {"environment": {"environmentVariables": [{"name": "N", "value": "pw-6", "type": "PLAINTEXT"}]}},
        "Plaintext": "pw-7", "RandomPassword": "pw-8", "authorizationData": [{"authorizationToken": "pw-9"}],
        "AuthenticationResult": {"IdToken": "pw-10", "AccessToken": "pw-11", "RefreshToken": "pw-12"},
        "SecretString": "pw-13", "Connection": {"ConnectionProperties": {"PASSWORD": "pw-14", "USERNAME": "u"}},
        "NextToken": "page-2", "Name": "kept",
    }
    found: set = set()
    out = core.mask(raw, found)
    text = json.dumps(out)
    assert not re.findall(r"pw-\d+", text), text
    assert "page-2" in text and "plain" in text and "kept" in text and "/app/y" in text
    assert out["Configuration"]["Environment"]["Variables"] == {"K": core.MASK}
    assert out["taskDefinition"]["containerDefinitions"][0]["environment"][0]["name"] == "TOKEN"
    assert {"Environment.Variables", "Code.Location", "Value", "SecretString"} <= found


def test_lambda_and_logs_confinement():
    s = confine.Scope(fn_prefix="strata-0a1b2c3d4e-", account=ACCOUNT, owner=False,
                      protected=frozenset({"strata-0a1b2c3d4e-job"}))
    ok = [("lambda", "get-function", {"FunctionName": "strata-0a1b2c3d4e-api"}),
          ("lambda", "invoke", {"FunctionName": f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:strata-0a1b2c3d4e-api:1"}),
          ("lambda", "list-tags", {"Resource": f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:strata-0a1b2c3d4e-api"}),
          ("lambda", "list-functions", {}),
          ("lambda", "invoke", {"FunctionName": "strata-0a1b2c3d4e-job"}),
          ("logs", "filter-log-events", {"logGroupName": "/aws/lambda/strata-0a1b2c3d4e-api"}),
          ("logs", "start-query", {"logGroupNames": ["/aws/lambda/strata-0a1b2c3d4e-api"], "queryString": "x",
                                   "startTime": 0, "endTime": 1}),
          ("logs", "describe-log-streams", {"logGroupIdentifier":
                                            f"arn:aws:logs:us-east-1:{ACCOUNT}:log-group:/aws/lambda/strata-0a1b2c3d4e-x:*"})]
    for svc, op, p in ok:
        confine.check(svc, op, p, s, read_only=op not in ("invoke",))
    assert confine.check("logs", "describe-log-groups", {}, s, read_only=True) == {
        "logGroupNamePrefix": "/aws/lambda/strata-0a1b2c3d4e-"}
    from control_plane import errors

    refused = [("lambda", "get-function", {"FunctionName": "strata-0a1b2c3d4f-api"}),
               ("lambda", "get-function", {"FunctionName": "strata-0a1b2c3d4e-"}),
               ("lambda", "get-function", {"FunctionName": "arn:aws:lambda:us-east-1:111122223333:function:strata-0a1b2c3d4e-api"}),
               ("lambda", "get-function", {"FunctionName": "payments"}),
               ("lambda", "get-event-source-mapping", {"UUID": "x"}),
               ("lambda", "list-layers", {}),
               ("logs", "filter-log-events", {"logGroupName": "/aws/lambda/payments"}),
               ("logs", "get-query-results", {"queryId": "q"}),
               ("logs", "describe-log-groups", {"logGroupNamePattern": "strata"}),
               ("logs", "describe-log-groups", {"logGroupNamePrefix": "/aws/lambda/"}),
               ("logs", "start-query", {"logGroupNames": ["/aws/lambda/strata-0a1b2c3d4e-api", "/aws/lambda/other"]})]
    for svc, op, p in refused:
        with pytest.raises(errors.NotFound):
            confine.check(svc, op, p, s, read_only=True)
    # Strata picks execution roles; a function with the key is the owner's to change.
    with pytest.raises(errors.Forbidden):
        confine.check("lambda", "update-function-configuration", {"FunctionName": "strata-0a1b2c3d4e-api",
                                                                  "Role": "arn:aws:iam::1:role/x"}, s, read_only=False)
    with pytest.raises(errors.Forbidden, match="owner"):
        confine.check("lambda", "update-function-code", {"FunctionName": "strata-0a1b2c3d4e-job"}, s, read_only=False)
    confine.check("lambda", "update-function-code", {"FunctionName": "strata-0a1b2c3d4e-job"},
                  dataclasses.replace(s, owner=True), read_only=False)
    # S3 and the rest are not confined here.
    assert confine.check("s3", "get-object", {"Bucket": "b", "Key": "k"}, s, read_only=True)


def test_the_functions_preset_is_scoped_to_the_project():
    """The Functions preset no longer attaches the account-wide ReadOnlyAccess; the readonly preset
    still does (the customer's choice)."""
    pid = "prj_0a1b2c3d4e5f"
    t = core.template("arn:aws:iam::999988887777:role/strata-api", "strata-x", pid, "shop", "functions", None)
    role = t["Resources"]["StrataAccessRole"]["Properties"]
    assert "ManagedPolicyArns" not in role and "ReadOnlyAccess" not in json.dumps(t)
    statements = [st for pol in role["Policies"] for st in pol["PolicyDocument"]["Statement"]]
    star = [st for st in statements if st["Resource"] == "*"]
    assert [st["Action"] for st in star] == [["lambda:ListFunctions", "lambda:GetAccountSettings"]]
    for st in statements:
        if st not in star:
            assert "strata-0a1b2c3d4e" in json.dumps(st["Resource"]) or "service_role" in json.dumps(st["Resource"]) \
                or st["Action"] == "iam:PassRole", st
    ro = core.template("arn:aws:iam::999988887777:role/strata-api", "strata-x", pid, "shop", "readonly", None,
                       functions=True)
    assert "ReadOnlyAccess" in json.dumps(ro["Resources"]["StrataAccessRole"]["Properties"]["ManagedPolicyArns"])


# ---- TM-FN-9: the service_role key only for the functions an owner gave it ------------------------------------

def _statements(policies):
    for p in policies or []:
        yield from p["PolicyDocument"]["Statement"]


def _secret_readers(tpl) -> set:
    out = set()
    for res in tpl["Resources"].values():
        props = res.get("Properties", {})
        for st in _statements(props.get("Policies")):
            acts = st["Action"] if isinstance(st["Action"], list) else [st["Action"]]
            if st["Effect"] == "Allow" and ("secretsmanager:GetSecretValue" in acts or "secretsmanager:*" in acts) \
                    and "service_role" in str(st["Resource"]):
                out.add(props.get("RoleName"))
    return out


def _owner_job(ac, aws, pid, h):
    aws.stub("secretsmanager").add_response("create_secret", {
        "ARN": f"arn:aws:secretsmanager:us-east-1:{ACCOUNT}:secret:strata/{pid}/service_role-AbCdEf",
        "Name": f"strata/{pid}/service_role"})
    sha = stub_create(aws, pid, "job", source=SOURCES[("scheduled", "nodejs22.x")])
    r = create(ac, pid, h, name="job", template="scheduled", service_role=True)
    assert r.json()["operation"]["state"] == "succeeded", r.text
    return sha


def test_only_functions_with_the_service_role_key_run_as_the_role_that_reads_it(ac, aapp, world, aws):
    """BH3-CODE-3: an editor's function (no key) runs as StrataFunctionsExecution-<short>, which
    can't read the secret; the owner's opted-in function runs as StrataFunctionsWithKey-<short>,
    the only role that can. Strata may pass both, to Lambda only."""
    pid, h = connected(ac, aws, world)
    editor, _ = member(aapp, ac, world["o"]["id"], pid, "editor", "ed@example.com")
    _owner_job(ac, aws, pid, h)
    assert create(ac, pid, editor, name="x", service_role=True).status_code == 403
    src = "export const handler = async () => 'reads strata/<project>/service_role';\n"
    stub_create(aws, pid, "steal", source=src)
    assert create(ac, pid, editor, name="steal", source=src).json()["operation"]["state"] == "succeeded"
    roles = {c["FunctionName"]: c["Role"].rsplit("/", 1)[-1] for c in aws.calls("lambda", "CreateFunction")}
    assert roles[F.aws_name(pid, "steal")] == F.execution_role(pid) == f"StrataFunctionsExecution-{F.short(pid)}"
    assert roles[F.aws_name(pid, "job")] == F.execution_role(pid, True) == f"StrataFunctionsWithKey-{F.short(pid)}"
    tpl = ac.get(f"/strata/v1/projects/{pid}/aws/template", headers=h).json()
    assert _secret_readers(tpl) == {F.execution_role(pid, True)}
    stmts = [st for st in _statements(tpl["Resources"]["StrataAccessRole"]["Properties"]["Policies"])]
    (pr,) = [st for st in stmts if st["Action"] == "iam:PassRole"]
    assert pr["Resource"] == [{"Fn::GetAtt": ["StrataFunctionsExecutionRole", "Arn"]},
                              {"Fn::GetAtt": ["StrataFunctionsWithKeyRole", "Arn"]}]
    assert pr["Condition"] == {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}
    assert tpl["Resources"]["StrataFunctionsWithKeyRole"]["Properties"]["RoleName"] == F.execution_role(pid, True)


def test_an_editor_cannot_change_the_code_of_a_function_with_the_key(ac, aapp, world, aws):
    """The key role runs the owner's code only: an editor's new code or environment for that
    function is refused (in Strata and through `aws call`), nothing is deployed; the editor may
    still change another function, and an owner may change this one."""
    pid, h = connected(ac, aws, world)
    editor, _ = member(aapp, ac, world["o"]["id"], pid, "editor", "ed@example.com")
    _owner_job(ac, aws, pid, h)
    sent = len(aws.sent)
    for body in ({"source": "export const handler = async () => 'mine';\n"}, {"env": {"NODE_OPTIONS": "--require /tmp/x"}}):
        r = ac.patch(f"/strata/v1/projects/{pid}/functions/job", json=body, headers=editor)
        assert r.status_code == 403 and "owner" in r.json()["error"]["message"], r.text
    ac.put(f"/strata/v1/projects/{pid}/aws", json={"widened": True}, headers=h)
    for op, args in (("update-function-code", ["--function-name", F.aws_name(pid, "job"), "--zip-file", "UEsDBA=="]),
                     ("update-function-configuration", ["--function-name", F.aws_name(pid, "steal"),
                                                        "--role", f"arn:aws:iam::{ACCOUNT}:role/{F.execution_role(pid, True)}"])):
        r = ac.post(f"/strata/v1/projects/{pid}/aws/call", headers=editor, json={"service": "lambda", "operation": op,
                                                                                "args": args})
        assert r.status_code == 403, (op, r.text)
    assert len(aws.sent) == sent, aws.sent[sent:]


def test_a_redeploy_moves_a_function_to_its_role(ac, aapp, world, aws):
    """A function with the key deployed before there were two roles runs as the old role; its next
    deploy moves it to StrataFunctionsWithKey-<short> (the configuration is updated)."""
    pid, h = connected(ac, aws, world)
    sha = _owner_job(ac, aws, pid, h)
    sm = aws.stub("secretsmanager")
    sm.add_client_error("create_secret", service_error_code="ResourceExistsException", http_status_code=400)
    sm.add_response("put_secret_value", {"ARN": f"arn:aws:secretsmanager:us-east-1:{ACCOUNT}:secret:strata/{pid}/"
                                                "service_role-AbCdEf"})
    lam = aws.stub("lambda")
    env = aws.calls("lambda", "CreateFunction")[0]["Environment"]["Variables"]
    old = cfg(pid, "job", sha, env=env, Role=f"arn:aws:iam::{ACCOUNT}:role/{F.execution_role(pid)}")
    lam.add_response("get_function", {"Configuration": old, "Tags": {"strata-project": pid}})
    lam.add_response("update_function_configuration", {**old, "Role": F.execution_role_arn("aws", ACCOUNT, pid, True)})
    r = ac.post(f"/strata/v1/projects/{pid}/functions/job:deploy", headers=h)
    assert r.json()["operation"]["state"] == "succeeded", r.text
    (u,) = aws.calls("lambda", "UpdateFunctionConfiguration")
    assert u["Role"] == F.execution_role_arn("aws", ACCOUNT, pid, True)


# ---- TM-AI-6: private assistant data per AWS session --------------------------------------------------------

@pytest.fixture
def iapp(settings):
    return create_app(dataclasses.replace(settings, strata_show_links=True))


@pytest.fixture
def ic(iapp):
    with TestClient(iapp) as client:
        yield client


@pytest.fixture
def iworld(ic, iapp):
    s = account(ic)
    o, t, h = org(ic, s)
    run(iapp, 5)
    r = ic.post("/v1/projects", json={"workspace_id": t["workspace_id"], "name": "shop"}, headers=h)
    assert r.status_code == 202, r.text
    pid = r.json()["project"]["id"]
    run(iapp)
    return {"oid": o["id"], "h": h, "pid": pid}


def test_two_aws_sessions_on_one_binding_have_separate_private_assistant_data(ic, iapp, iworld, sts):
    """BH3-CODE-4: Alice and Bob sign in through one trust binding (sessions of one role): Bob
    doesn't list, open or delete Alice's conversation, nor see her /memories/me; Alice still does.
    Rows kept under the binding's principal before this are nobody's; deleting the binding deletes
    its sessions' data."""
    from control_plane.models import StrataAiConversation as Conv, StrataAiMemory

    w = iworld
    r = ic.post(f"/strata/v1/orgs/{w['oid']}/iam/bindings", headers=w["h"], json={
        "name": "ci", "account_id": ACCT, "principal_patterns": [ROLE_ARN], "role": "editor", "project_id": w["pid"]})
    assert r.status_code == 201, r.text
    b = r.json()
    alice = bearer(login(ic, w["oid"], role_creds(sts)).json()["token"])
    bob_creds = sts.add("ASIAROLE0000000000002", "role-secret-0002",
                        f"arn:aws:sts::{ACCT}:assumed-role/StrataDeploy/bob", "AROAEXAMPLE0000001:bob", token="tok-2")
    r = login(ic, w["oid"], bob_creds)
    assert r.status_code == 200 and r.json()["principal"]["session_name"] == "bob", r.text
    bob = bearer(r.json()["token"])
    base = f"/strata/v1/projects/{w['pid']}/assistant/conversations"
    r = ic.post(base, json={"title": "alice: Q3 salaries"}, headers=alice)
    assert r.status_code == 201, r.text
    cid = r.json()["id"]
    assert cid in [x["id"] for x in ic.get(base, headers=alice).json()["items"]]
    assert cid not in [x["id"] for x in ic.get(base, headers=bob).json()["items"]]
    assert ic.get(f"{base}/{cid}", headers=bob).status_code == 404
    assert ic.delete(f"{base}/{cid}", headers=bob).status_code == 404
    assert ic.get(f"{base}/{cid}", headers=alice).status_code == 200
    # Alice again, with a new sign-in (a new token of the same session identity): still hers.
    again = bearer(login(ic, w["oid"], sts.add("ASIAROLE0000000000003", "role-secret-0003",
                                                f"arn:aws:sts::{ACCT}:assumed-role/StrataDeploy/ci-42",
                                                "AROAEXAMPLE0000001:ci-42", token="tok-3")).json()["token"])
    assert ic.get(f"{base}/{cid}", headers=again).status_code == 200
    with iapp.state.platform.sessions() as db:
        owner = db.get(Conv, cid).owner_id
        assert owner.startswith("aws_") and len(owner) == 32 and owner != b["principal_id"]
        db.add(StrataAiMemory(tenant_id=w["oid"], project_id=w["pid"], scope="me", owner_id=owner, name="notes.md",
                              content="alice's note", source="person"))
        legacy = Conv(tenant_id=w["oid"], project_id=w["pid"], owner_id=b["principal_id"],
                      principal_id=b["principal_id"], title="before")
        db.add(legacy)
        db.commit()
        lid = legacy.id
    assert "alice's note" not in ic.get(f"/strata/v1/projects/{w['pid']}/assistant/memory", headers=bob).text
    assert "alice's note" in ic.get(f"/strata/v1/projects/{w['pid']}/assistant/memory", headers=alice).text
    for who in (alice, bob):  # a row from before: the binding can't say whose it was
        assert ic.get(f"{base}/{lid}", headers=who).status_code == 404
    assert ic.delete(f"/strata/v1/orgs/{w['oid']}/iam/bindings/{b['id']}", headers=w["h"]).status_code == 200
    with iapp.state.platform.sessions() as db:
        assert db.get(Conv, cid) is None and db.get(Conv, lid) is None
        assert not db.scalars(select(StrataAiMemory).where(StrataAiMemory.owner_id == owner)).all()


# ---- TM-STORAGE-1: a bucket is empty only when it has no file at all --------------------------------------------

@needs_pg
def test_delete_bucket_counts_files_the_caller_cannot_see(sc, project):
    """A caller whose policies let it delete buckets but hide other users' files can't delete a
    bucket that still has files (they would cascade away, their bytes left on disk); an empty one it
    can."""
    p = project
    b, svc = p["base"], p["service"]
    assert sc.post(f"{b}/storage/v1/bucket", json={"name": "shared"}, headers=svc).status_code == 201
    assert sc.post(f"{b}/storage/v1/bucket", json={"name": "empty"}, headers=svc).status_code == 201
    r = sc.post(f"{b}/storage/v1/object/shared/someone-else.txt", content=b"theirs", headers=svc)
    assert r.status_code == 200, r.text
    sql(sc, p, "create policy anyone_manages_buckets on storage.buckets for all to public using (true) with check (true)")
    sql(sc, p, "grant select, delete on storage.buckets to public")
    # The control: the anonymous caller sees no file in the bucket.
    listed = sc.post(f"{b}/storage/v1/object/list/shared", json={"prefix": ""}, headers=p["anon"])
    assert listed.status_code == 200 and listed.json() == [], listed.text
    r = sc.delete(f"{b}/storage/v1/bucket/shared", headers=p["anon"])
    assert r.status_code == 409, r.text
    assert sc.get(f"{b}/storage/v1/object/shared/someone-else.txt", headers=svc).content == b"theirs"
    assert sc.delete(f"{b}/storage/v1/bucket/empty", headers=p["anon"]).status_code == 200
    assert sc.delete(f"{b}/storage/v1/bucket/nope", headers=p["anon"]).status_code == 404


# ---- TM-CONSOLE-1: no inline script --------------------------------------------------------------------------

INLINE_SCRIPT = re.compile(r"<script(?![^>]*\bsrc=)[^>]*>", re.I)
HANDLER_ATTR = re.compile(r"<[a-z][^>]*\son[a-z]+\s*=", re.I)


def test_pages_allow_no_inline_script(ac):
    for path in ("/", "/dashboard", "/dashboard/sign-in", "/console"):
        r = ac.get(path)
        assert r.status_code == 200, path
        csp = r.headers["content-security-policy"]
        script = next(d for d in csp.split(";") if d.strip().startswith("script-src"))
        assert script.split()[1:] == ["'self'"], (path, csp)
        assert not INLINE_SCRIPT.search(r.text) and not HANDLER_ATTR.search(r.text), path
    for path in ("/strata-static/site.js", "/console.js"):
        r = ac.get(path)
        assert r.status_code == 200 and r.headers["content-type"].startswith("text/javascript"), path


def test_the_dashboard_has_no_inline_script_or_handler():
    """What would need 'unsafe-inline': inline scripts, handler attributes, javascript: URLs, eval,
    string timers, handler attributes set from script."""
    pages = list((ROOT / "control_plane/strata/static").glob("*.html")) + [ROOT / "control_plane/static/console.html"]
    for f in pages:
        t = f.read_text()
        assert not INLINE_SCRIPT.search(t) and not HANDLER_ATTR.search(t) and "javascript:" not in t, f
    scripts = list((ROOT / "control_plane/strata/static").glob("*.js")) + [ROOT / "control_plane/static/console.js"]
    bad = re.compile(r"\beval\(|new Function\(|setTimeout\(\s*['\"`]|setInterval\(\s*['\"`]|setAttribute\(\s*['\"]on"
                     r"|javascript:")
    for f in scripts:
        assert not bad.search(f.read_text()), f

