"""Strata's AWS integration (control_plane/strata/aws): connecting a customer's own AWS account by
cross-account role assumption, the terminal's `aws` command, linked resources, S3 imports and the
console sign-in link; and their defences (TM-AWS-* in docs/threat-model.md).

AWS is never called. Strata's own STS is a fake that decides AssumeRole as AWS would from each
role's trust policy (ExternalId, the project tag); every other service is a real botocore client
with a Stubber, so parameters are validated against the real service models."""
import base64
import dataclasses
import io
import json
from datetime import datetime, timedelta, timezone

import pytest
from botocore.exceptions import ClientError
from botocore.response import StreamingBody
from botocore.stub import Stubber
from fastapi.testclient import TestClient
from sqlalchemy import select

from control_plane import create_app, outbound
from control_plane.models import AuditEvent, LogEntry, StrataAwsConnection
from control_plane.strata.aws import catalog, core, routes as AR
from control_plane.strata.terminal import routes as TR
from tests.conftest import MERCURY_URL
from tests.test_strata import account, org, run
from tests.test_strata_terminal import member, term

needs_pg = pytest.mark.skipif(not MERCURY_URL, reason="needs a real Postgres engine (CP_TEST_MERCURY_URL)")
STRATA_ROLE = "arn:aws:iam::999988887777:role/strata-api"
ACCOUNT = "123456789012"
REAL_TENANT_CLIENT = core.tenant_client


class FakeSts:
    """Strata's own STS: AssumeRole succeeds only as the role's trust policy allows."""

    def __init__(self, aws):
        import botocore.session

        self.aws = aws
        self.model = botocore.session.get_session().create_client(
            "sts", region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="y").meta.service_model

    def assume_role(self, **kw):
        from botocore.validate import validate_parameters

        validate_parameters(kw, self.model.operation_model("AssumeRole").input_shape)
        self.aws.assumed.append(kw)
        trust = self.aws.roles.get(kw["RoleArn"])
        tags = {t["Key"]: t["Value"] for t in kw.get("Tags", [])}
        if trust is None or kw.get("ExternalId") not in trust["external_ids"] \
                or tags.get("strata-project") not in trust["projects"]:
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "User is not authorized to perform: "
                                         "sts:AssumeRole on resource " + kw["RoleArn"]},
                               "ResponseMetadata": {"HTTPStatusCode": 403}}, "AssumeRole")
        n = len(self.aws.assumed)
        return {"Credentials": {"AccessKeyId": f"ASIAFAKE{n:012d}", "SecretAccessKey": f"secret{n:034d}",
                                "SessionToken": f"token-{n}-" + "t" * 40,
                                "Expiration": datetime.now(timezone.utc) + timedelta(seconds=kw["DurationSeconds"])},
                "AssumedRoleUser": {"Arn": kw["RoleArn"], "AssumedRoleId": "AROA:x"}}


class FakeAws:
    def __init__(self):
        self.roles: dict = {}
        self.assumed: list = []
        self.clients: dict = {}
        self.tenant_calls: list = []

    def trust(self, arn, external_id, project_id):
        r = self.roles.setdefault(arn, {"external_ids": set(), "projects": set()})
        r["external_ids"].add(external_id)
        r["projects"].add(project_id)

    def stub(self, service, region="us-east-1"):
        import botocore.session

        key = (service, region)
        if key not in self.clients:
            c = botocore.session.get_session().create_client(service, region_name=region, aws_access_key_id="x",
                                                             aws_secret_access_key="y", aws_session_token="z")
            s = Stubber(c)
            s.activate()
            self.clients[key] = (c, s)
        return self.clients[key][1]

    def tenant_client(self, creds, service, region):
        self.tenant_calls.append((creds["AccessKeyId"], service, region))
        self.stub(service, region)
        return self.clients[(service, region)][0]

    def who(self, arn):
        acct = arn.split(":")[4]
        name = arn.split("/")[-1]
        self._acct, self._arn = acct, f"arn:aws:sts::{acct}:assumed-role/{name}/strata-x"
        st = self.stub("sts")
        st.add_response("get_caller_identity", {"Account": acct, "Arn": self._arn, "UserId": "AROA:x"})


@pytest.fixture
def aws(monkeypatch):
    f = FakeAws()
    sts = FakeSts(f)
    monkeypatch.setattr(core, "base_client", lambda service, region: sts)
    monkeypatch.setattr(core, "tenant_client", f.tenant_client)
    core.cache.clear()
    AR._limits.hits.clear()
    TR.rate.hits.clear()
    yield f
    core.cache.clear()
    AR._limits.hits.clear()


@pytest.fixture
def aapp(settings):
    return create_app(dataclasses.replace(settings, strata_show_links=True, aws_trust_principal_arn=STRATA_ROLE,
                                          public_url="https://strata.example.com"))


@pytest.fixture
def ac(aapp):
    with TestClient(aapp) as c:
        yield c


def project(c, app, h, t, name):
    r = c.post("/v1/projects", json={"workspace_id": t["workspace_id"], "name": name}, headers=h)
    assert r.status_code == 202, r.text
    pid = r.json()["project"]["id"]
    run(app)
    return pid


@pytest.fixture
def world(ac, aapp):
    s = account(ac)
    o, t, h = org(ac, s)
    run(aapp, 5)
    pid = project(ac, aapp, h, t, "shop")
    return {"s": s, "o": o, "t": t, "h": h, "pid": pid}


def setup(c, pid, h, **body):
    r = c.post(f"/strata/v1/projects/{pid}/aws:setup", json={"preset": "readonly", **body}, headers=h)
    assert r.status_code == 200, r.text
    return r.json()["connection"]


def connect(c, aws, pid, h, arn=f"arn:aws:iam::{ACCOUNT}:role/StrataAccess-shop", trust=True, **extra):
    conn = setup(c, pid, h)
    if trust:
        aws.trust(arn, conn["external_id"], pid)
    aws.who(arn)
    return c.put(f"/strata/v1/projects/{pid}/aws", json={"role_arn": arn, **extra}, headers=h), conn


def audit(app, action):
    with app.state.platform.sessions() as db:
        return list(db.scalars(select(AuditEvent).where(AuditEvent.action == action)))


# ---- set-up -------------------------------------------------------------------------------------------

def test_off_without_strata_principal(settings):
    with TestClient(create_app(dataclasses.replace(settings, strata_show_links=True))) as c:
        s = account(c)
        o, t, h = org(c, s)
        r = c.post("/strata/v1/projects/prj_00000000000000000000/aws:setup", json={}, headers=h)
        assert r.status_code in (404, 503)


def test_setup_generates_the_external_id_and_template(ac, aapp, world, aws):
    pid, h = world["pid"], world["h"]
    st = ac.get(f"/strata/v1/projects/{pid}/aws", headers=h).json()
    assert st["configured"] and st["connection"] is None and st["principal"] == STRATA_ROLE
    # The customer can't choose the ExternalId (TM-AWS-1): extra fields are ignored.
    conn = setup(ac, pid, h, external_id="attacker-chosen")
    ext = conn["external_id"]
    assert ext.startswith("strata-") and ext != "attacker-chosen" and len(ext) >= 40
    assert setup(ac, pid, h)["external_id"] == ext  # stable
    tp = conn["trust_policy"]["Statement"]
    assert tp[0]["Principal"]["AWS"] == STRATA_ROLE and tp[0]["Action"] == "sts:AssumeRole"
    assert tp[0]["Condition"]["StringEquals"]["sts:ExternalId"] == ext
    assert tp[1]["Action"] == "sts:TagSession" and tp[1]["Condition"]["StringEquals"]["aws:RequestTag/strata-project"] == pid
    r = ac.get(f"/strata/v1/projects/{pid}/aws/template", headers=h)
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"]
    tpl = r.json()
    role = tpl["Resources"]["StrataAccessRole"]["Properties"]
    assert role["RoleName"] == {"Fn::Sub": "StrataAccess-${RoleNameSuffix}"}
    assert role["AssumeRolePolicyDocument"]["Statement"][0]["Condition"]["StringEquals"]["sts:ExternalId"] == ext
    assert "ReadOnlyAccess" in json.dumps(role["ManagedPolicyArns"])
    pol = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:ListBucket", "Resource": "*"}]}
    setup(ac, pid, h, preset="custom", custom_policy=json.dumps(pol))
    role = ac.get(f"/strata/v1/projects/{pid}/aws/template", headers=h).json()["Resources"]["StrataAccessRole"]["Properties"]
    assert role["Policies"][0]["PolicyDocument"] == pol and "ManagedPolicyArns" not in role
    assert ac.post(f"/strata/v1/projects/{pid}/aws:setup", json={"preset": "custom", "custom_policy": "nope"},
                   headers=h).status_code == 422
    # Regions are real ones.
    assert ac.post(f"/strata/v1/projects/{pid}/aws:setup", json={"default_region": "evil.example.com"},
                   headers=h).status_code == 422


def test_role_arns_are_validated(ac, aapp, world, aws):
    pid, h = world["pid"], world["h"]
    setup(ac, pid, h)
    for bad in ("arn:aws:iam::123456789012:role/Admin", "arn:aws:iam::123456789012:role/path/StrataAccess-x",
                "arn:aws-cn:iam::123456789012:role/StrataAccess-x", "arn:aws:iam::12345:role/StrataAccess-x",
                "arn:aws:iam::123456789012:user/StrataAccess-x", "StrataAccess-x",
                "arn:aws:iam::123456789012:role/StrataAccess-x\nother"):
        r = ac.put(f"/strata/v1/projects/{pid}/aws", json={"role_arn": bad}, headers=h)
        assert r.status_code == 422, bad
    assert not aws.assumed


def test_connect_assumes_the_role_with_the_projects_external_id(ac, aapp, world, aws):
    pid, h = world["pid"], world["h"]
    r, conn = connect(ac, aws, pid, h, session_policy=json.dumps(
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}))
    assert r.status_code == 200, r.text
    c = r.json()["connection"]
    assert c["status"] == "verified" and c["account_id"] == ACCOUNT
    call = aws.assumed[-1]
    assert call["ExternalId"] == conn["external_id"] and call["DurationSeconds"] == 900
    assert call["RoleSessionName"].startswith("strata-acc_")
    assert {t["Key"]: t["Value"] for t in call["Tags"]} == {"strata-project": pid, "strata-user": call["RoleSessionName"][7:]}
    assert json.loads(call["Policy"])["Statement"][0]["Action"] == "s3:*"
    assert audit(aapp, "aws.verify")[-1].result == "ok"
    # Nothing secret in any reply.
    assert "ASIAFAKE" not in r.text and "secret0" not in r.text


def test_confused_deputy_another_project_cant_use_the_role(ac, aapp, world, aws):
    """TM-AWS-1/3: project B (same organization) pointing at project A's role: AWS refuses, because
    the role trusts A's ExternalId and A's project tag, which B's calls can't carry."""
    pid, h = world["pid"], world["h"]
    arn = f"arn:aws:iam::{ACCOUNT}:role/StrataAccess-shop"
    assert connect(ac, aws, pid, h, arn)[0].status_code == 200
    pid_b = project(ac, aapp, h, world["t"], "other")
    r, conn_b = connect(ac, aws, pid_b, h, arn, trust=False)
    assert r.status_code == 403
    assert aws.assumed[-1]["ExternalId"] == conn_b["external_id"] != aws.assumed[0]["ExternalId"]
    st = ac.get(f"/strata/v1/projects/{pid_b}/aws", headers=h).json()["connection"]
    assert st["status"] == "error"
    r = ac.post(f"/strata/v1/projects/{pid_b}/aws/call", json={"service": "sts", "operation": "get-caller-identity"},
                headers=h)
    assert r.status_code == 409
    # Even with A's ExternalId added to the trust policy, the project tag condition still refuses B.
    aws.roles[arn]["external_ids"].add(conn_b["external_id"])
    assert ac.post(f"/strata/v1/projects/{pid_b}/aws:verify", headers=h).status_code == 403
    # Only with the customer's explicit re-verification (B trusted in the role) does it work.
    aws.roles[arn]["projects"].add(pid_b)
    aws.who(arn)
    assert ac.post(f"/strata/v1/projects/{pid_b}/aws:verify", headers=h).status_code == 200


def test_another_customers_role_gives_nothing_away(ac, aapp, world, aws):
    """TM-AWS-5: a role that doesn't exist and one that trusts someone else answer the same."""
    pid, h = world["pid"], world["h"]
    setup(ac, pid, h)
    aws.roles["arn:aws:iam::555555555555:role/StrataAccess-victim"] = {"external_ids": {"strata-theirs"},
                                                                        "projects": {"prj_theirs"}}
    a = ac.put(f"/strata/v1/projects/{pid}/aws", json={"role_arn": "arn:aws:iam::555555555555:role/StrataAccess-victim"},
               headers=h)
    b = ac.put(f"/strata/v1/projects/{pid}/aws", json={"role_arn": "arn:aws:iam::555555555555:role/StrataAccess-none"},
               headers=h)
    assert a.status_code == b.status_code == 403
    assert a.json()["error"]["message"] == b.json()["error"]["message"]
    assert "555555555555" not in a.json()["error"]["message"]


def test_only_owners_connect_and_non_production_identities_are_refused(ac, aapp, world, aws):
    pid, h = world["pid"], world["h"]
    connect(ac, aws, pid, h)
    editor, _ = member(aapp, ac, world["o"]["id"], pid, "editor", "ed@example.com")
    viewer, _ = member(aapp, ac, world["o"]["id"], pid, "viewer", "vi@example.com")
    for who, method, path, body in [(editor, "put", "", {"role_arn": "arn:aws:iam::1:role/x"}),
                                    (editor, "post", ":setup", {}), (editor, "delete", "", None),
                                    (editor, "get", "/template", None), (editor, "post", "/console", {}),
                                    (viewer, "post", "/call", {"service": "sts", "operation": "get-caller-identity"}),
                                    (viewer, "post", "/resources", {"arn": "arn:aws:s3:::bucket"}),
                                    (viewer, "post", ":verify", None)]:
        r = getattr(ac, method)(f"/strata/v1/projects/{pid}/aws{path}", headers=who,
                                **({"json": body} if body is not None else {}))
        assert r.status_code == 403, (path, r.status_code, r.text)
    assert ac.get(f"/strata/v1/projects/{pid}/aws", headers=viewer).status_code == 200
    _, _, other = org(ac, account(ac, "mallory@example.com"), "Mallory Inc")
    assert ac.get(f"/strata/v1/projects/{pid}/aws", headers=other).status_code == 404
    # TM-AI-2 for AWS: an identity bound to a non-production environment is refused.
    import uuid

    r = ac.post(f"/v1/projects/{pid}/environments", headers={**h, "Idempotency-Key": uuid.uuid4().hex},
                json={"name": "development", "tier": "development"})
    assert r.status_code == 202
    run(aapp)
    si = ac.post(f"/v1/projects/{pid}/service-identities", headers=h,
                 json={"name": "ci-dev", "role": "editor", "environment": "development"}).json()
    dev = {"Authorization": f"Bearer {si['token']}"}
    n = len(aws.assumed)
    r = ac.post(f"/strata/v1/projects/{pid}/aws/call", json={"service": "sts", "operation": "get-caller-identity"},
                headers=dev)
    assert r.status_code == 403 and "environment" in r.json()["error"]["message"], r.text
    assert len(aws.assumed) == n  # nothing was assumed for it either


# ---- calls ----------------------------------------------------------------------------------------------

def test_terminal_aws_calls_the_allow_list_and_widening_is_audited(ac, aapp, world, aws):
    pid, h = world["pid"], world["h"]
    connect(ac, aws, pid, h)
    aws.who(f"arn:aws:iam::{ACCOUNT}:role/StrataAccess-shop")
    j = term(ac, pid, h, "aws sts get-caller-identity")
    assert j["ok"] and ACCOUNT in j["text"], j["text"]
    aws.stub("ec2").add_response("describe_instances", {"Reservations": [{"Instances": [
        {"InstanceId": "i-0abc", "InstanceType": "t3.micro", "State": {"Name": "running"}}]}]},
        None)
    j = term(ac, pid, h, "aws ec2 describe-instances --output table")
    assert j["ok"] and "i-0abc" in j["text"], j["text"]
    # Off the allow-list: refused, without calling AWS.
    n = len(aws.tenant_calls)
    j = term(ac, pid, h, "aws iam create-user --user-name eve")
    assert not j["ok"] and "allow-list" in j["text"] and len(aws.tenant_calls) == n
    # An owner widens the project: then it runs, and is audited as a change.
    assert ac.put(f"/strata/v1/projects/{pid}/aws", json={"widened": True}, headers=h).status_code == 200
    assert audit(aapp, "aws.widen")
    aws.stub("iam").add_response("create_user", {"User": {"UserName": "eve", "UserId": "AIDA0000000000000000X",
                                                          "Arn": f"arn:aws:iam::{ACCOUNT}:user/eve", "Path": "/",
                                                          "CreateDate": datetime(2026, 1, 1)}},
                                 {"UserName": "eve"})
    j = term(ac, pid, h, "aws iam create-user --user-name eve")
    assert j["ok"], j["text"]
    calls = [a for a in audit(aapp, "aws.call") if a.details.get("operation") == "create-user" and a.result == "ok"]
    assert calls and calls[-1].details["changes"] is True
    assert any(a.details.get("command") == "aws" for a in audit(aapp, "terminal.command"))


def test_no_custom_endpoints_or_fake_regions(ac, aapp, world, aws, monkeypatch):
    """TM-AWS-6: no endpoint_url from tenants, regions from the real list only, and environment or
    config endpoint overrides are ignored."""
    pid, h = world["pid"], world["h"]
    connect(ac, aws, pid, h)
    n = len(aws.tenant_calls)
    for line in ("aws sts get-caller-identity --endpoint-url https://169.254.169.254/",
                 "aws s3 list-buckets --region 169.254.169.254", "aws s3 list-buckets --region us-east-1.evil.example",
                 "aws s3 list-buckets --region ../../x"):
        assert not term(ac, pid, h, line)["ok"], line
    assert all(c[2] in catalog.regions("aws") for c in aws.tenant_calls[n:])
    r = ac.post(f"/strata/v1/projects/{pid}/aws/call", json={"service": "s3", "operation": "list-buckets",
                                                              "params": {"endpoint_url": "https://evil.example"}}, headers=h)
    assert r.status_code == 422
    # The real client factory: standard endpoints, whatever the environment says.
    monkeypatch.setenv("AWS_ENDPOINT_URL", "https://evil.example")
    monkeypatch.setenv("AWS_ENDPOINT_URL_S3", "https://evil.example")
    c = REAL_TENANT_CLIENT({"AccessKeyId": "a", "SecretAccessKey": "b", "SessionToken": "c"}, "s3", "eu-west-1")
    assert c.meta.endpoint_url.endswith(".amazonaws.com") and "evil" not in c.meta.endpoint_url
    c = REAL_TENANT_CLIENT({"AccessKeyId": "a", "SecretAccessKey": "b", "SessionToken": "c"}, "sts", "us-east-1")
    assert "evil" not in c.meta.endpoint_url


def test_secret_values_are_masked_unless_an_owner_reveals_them(ac, aapp, world, aws):
    pid, h = world["pid"], world["h"]
    connect(ac, aws, pid, h)
    st = aws.stub("secretsmanager")
    resp = {"ARN": f"arn:aws:secretsmanager:us-east-1:{ACCOUNT}:secret:db-AbCdEf", "Name": "db",
            "SecretString": '{"password": "s3cr3t-value"}'}
    st.add_response("get_secret_value", resp, {"SecretId": "db"})
    j = term(ac, pid, h, "aws secretsmanager get-secret-value --secret-id db")
    assert j["ok"] and "s3cr3t-value" not in j["text"] and "hidden" in j["text"]
    editor, _ = member(aapp, ac, world["o"]["id"], pid, "editor", "ed@example.com")
    j = term(ac, pid, editor, "aws secretsmanager get-secret-value --secret-id db --reveal")
    assert not j["ok"] and "only an owner" in j["text"]
    st.add_response("get_secret_value", resp, {"SecretId": "db"})
    j = term(ac, pid, h, "aws secretsmanager get-secret-value --secret-id db --reveal")
    assert j["ok"] and "s3cr3t-value" in j["text"]
    assert any(a.details.get("revealed") for a in audit(aapp, "aws.call"))
    hist = ac.get(f"/strata/v1/projects/{pid}/terminal/history", headers=h).json()["items"]
    assert "s3cr3t-value" not in json.dumps(hist)


def test_credentials_are_cached_per_project_person_and_role(ac, aapp, world, aws):
    """TM-AWS-8: one assumed role per project, person, role and policy, in memory; never returned."""
    pid, h = world["pid"], world["h"]
    arn = f"arn:aws:iam::{ACCOUNT}:role/StrataAccess-shop"
    connect(ac, aws, pid, h, arn)
    n = len(aws.assumed)
    for _ in range(3):
        aws.who(arn)
        r = ac.post(f"/strata/v1/projects/{pid}/aws/call", json={"service": "sts", "operation": "get-caller-identity"},
                    headers=h)
        assert r.status_code == 200 and "ASIAFAKE" not in r.text and "SecretAccessKey" not in r.text
    assert len(aws.assumed) == n + 1  # assumed once, then cached
    editor, _ = member(aapp, ac, world["o"]["id"], pid, "editor", "ed@example.com")
    aws.who(arn)
    assert ac.post(f"/strata/v1/projects/{pid}/aws/call", json={"service": "sts", "operation": "get-caller-identity"},
                   headers=editor).status_code == 200
    assert len(aws.assumed) == n + 2  # another person: their own session
    assert len({c[0] for c in aws.tenant_calls}) >= 2
    # A new role ARN drops every cached credential of the project.
    arn2 = f"arn:aws:iam::{ACCOUNT}:role/StrataAccess-shop2"
    aws.trust(arn2, ac.get(f"/strata/v1/projects/{pid}/aws", headers=h).json()["connection"]["external_id"], pid)
    aws.who(arn2)
    assert ac.put(f"/strata/v1/projects/{pid}/aws", json={"role_arn": arn2}, headers=h).status_code == 200
    assert not [k for k in core.cache.d if k[2] == arn]
    assert ac.delete(f"/strata/v1/projects/{pid}/aws", headers=h).status_code == 200
    assert not [k for k in core.cache.d if k[0] == pid]
    with aapp.state.platform.sessions() as db:
        assert db.get(StrataAwsConnection, pid) is None


# ---- linked resources, storage, import -----------------------------------------------------------------

def test_linking_checks_the_arn_and_the_account(ac, aapp, world, aws):
    pid, h = world["pid"], world["h"]
    connect(ac, aws, pid, h)
    st = aws.stub("s3")
    st.add_response("head_bucket", {}, {"Bucket": "shop-data", "ExpectedBucketOwner": ACCOUNT})
    st.add_response("get_bucket_location", {"LocationConstraint": "eu-west-1"},
                    {"Bucket": "shop-data", "ExpectedBucketOwner": ACCOUNT})
    j = term(ac, pid, h, "aws link arn:aws:s3:::shop-data")
    assert j["ok"] and "eu-west-1" in j["text"], j["text"]
    assert "shop-data" in term(ac, pid, h, "aws resources")["text"]
    for bad in ("arn:aws:s3:::Bad_Bucket", "arn:aws:iam::123456789012:role/x", "not-an-arn",
                "arn:aws:lambda:us-east-1:555555555555:function:theirs"):
        r = ac.post(f"/strata/v1/projects/{pid}/aws/resources", json={"arn": bad}, headers=h)
        assert r.status_code in (403, 422), (bad, r.text)
    # A bucket of another account: S3 itself refuses it through ExpectedBucketOwner.
    st.add_client_error("head_bucket", "403", "Forbidden", 403,
                        expected_params={"Bucket": "their-bucket", "ExpectedBucketOwner": ACCOUNT})
    assert ac.post(f"/strata/v1/projects/{pid}/aws/resources", json={"arn": "arn:aws:s3:::their-bucket"},
                   headers=h).status_code == 422
    # storage on a linked bucket works; on an unlinked one it's refused before AWS is called.
    st.add_response("list_objects_v2", {"Contents": [{"Key": "in/a.csv", "Size": 12, "LastModified": datetime(2026, 1, 1)}],
                                        "CommonPrefixes": [], "IsTruncated": False},
                    {"Bucket": "shop-data", "Prefix": "in/", "Delimiter": "/", "ExpectedBucketOwner": ACCOUNT})
    j = term(ac, pid, h, "storage ls s3://shop-data/in/")
    assert j["ok"] and "in/a.csv" in j["text"], j["text"]
    j = term(ac, pid, h, "storage ls s3://not-linked/")
    assert not j["ok"] and "isn't linked" in j["text"]
    j = term(ac, pid, h, "aws unlink arn:aws:s3:::shop-data")
    assert j["ok"] and not term(ac, pid, h, "storage ls s3://shop-data/")["ok"]


@needs_pg
def test_sql_import_from_a_linked_bucket(ac, aapp, world, aws):
    pid, h = world["pid"], world["h"]
    connect(ac, aws, pid, h)
    st = aws.stub("s3")
    st.add_response("head_bucket", {}, {"Bucket": "shop-data", "ExpectedBucketOwner": ACCOUNT})
    st.add_response("get_bucket_location", {}, {"Bucket": "shop-data", "ExpectedBucketOwner": ACCOUNT})
    assert term(ac, pid, h, "aws link arn:aws:s3:::shop-data")["ok"]
    data = b"id,name,joined,score\n1,Ada,2026-01-02,9.5\n2,Grace,2026-02-03,7\n3,\"Lin, Jr\",2026-03-04,\n"
    st.add_response("get_object", {"Body": StreamingBody(io.BytesIO(data), len(data)), "ContentLength": len(data),
                                   "ContentType": "text/csv"},
                    {"Bucket": "shop-data", "Key": "in/people.csv", "ExpectedBucketOwner": ACCOUNT})
    j = term(ac, pid, h, "sql import s3://shop-data/in/people.csv into people")
    assert j["ok"] and "Imported 3 row(s)" in j["text"] and "new table" in j["text"], j["text"]
    j = term(ac, pid, h, "sql select id, name, joined, score from people order by id --json")
    assert json.loads(j["text"]) == [{"id": 1, "name": "Ada", "joined": "2026-01-02", "score": "9.5"},
                                     {"id": 2, "name": "Grace", "joined": "2026-02-03", "score": "7"},
                                     {"id": 3, "name": "Lin, Jr", "joined": "2026-03-04", "score": None}]
    t = term(ac, pid, h, "tables")["text"]
    assert "people" in t and "| on " in t  # row-level security on, as the table editor makes tables
    # Parquet, into the same table.
    import pyarrow as pa
    import pyarrow.parquet as pq

    buf = io.BytesIO()
    pq.write_table(pa.table({"id": [4], "name": ["Hedy"]}), buf)
    pdata = buf.getvalue()
    st.add_response("get_object", {"Body": StreamingBody(io.BytesIO(pdata), len(pdata)), "ContentLength": len(pdata)},
                    {"Bucket": "shop-data", "Key": "p.parquet", "ExpectedBucketOwner": ACCOUNT})
    assert "Imported 1 row(s)" in term(ac, pid, h, "sql import s3://shop-data/p.parquet into people")["text"]
    # Too big: refused before reading.
    st.add_response("get_object", {"Body": StreamingBody(io.BytesIO(b""), 0), "ContentLength": core.MAX_IMPORT_BYTES + 1},
                    {"Bucket": "shop-data", "Key": "big.csv", "ExpectedBucketOwner": ACCOUNT})
    j = term(ac, pid, h, "sql import s3://shop-data/big.csv into people")
    assert not j["ok"] and "at most" in j["text"]
    # A viewer can't import (the editor-only route); an unlinked bucket can't be read.
    viewer, _ = member(aapp, ac, world["o"]["id"], pid, "viewer", "vi@example.com")
    assert not term(ac, pid, viewer, "sql import s3://shop-data/in/people.csv into people")["ok"]
    assert not term(ac, pid, h, "sql import s3://other/x.csv into people")["ok"]
    assert audit(aapp, "aws.import")[0].details["rows"] == 3


# ---- console sign-in ------------------------------------------------------------------------------------

def test_console_link_for_owners_only_never_logged(ac, aapp, world, aws, monkeypatch):
    """TM-AWS-7: the federation flow with the assumed-role session; the link is a credential."""
    pid, h = world["pid"], world["h"]
    connect(ac, aws, pid, h)
    seen = []

    def fake(method, url, **kw):
        seen.append(url)
        return outbound.Response(200, json.dumps({"SigninToken": "SIGNINTOKEN-SECRET-123"}).encode())

    monkeypatch.setattr(outbound, "request", fake)
    r = ac.post(f"/strata/v1/projects/{pid}/aws/console", json={"page": "s3"}, headers=h)
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    url = r.json()["url"]
    from urllib.parse import parse_qs, urlsplit

    u = urlsplit(url)
    q = {k: v[0] for k, v in parse_qs(u.query).items()}
    assert (u.scheme, u.netloc, u.path) == ("https", "signin.aws.amazon.com", "/federation")
    assert q["Action"] == "login" and q["SigninToken"] == "SIGNINTOKEN-SECRET-123"
    assert urlsplit(q["Destination"]).netloc == "console.aws.amazon.com" and q["Issuer"] == "https://strata.example.com"
    s = {k: v[0] for k, v in parse_qs(urlsplit(seen[0]).query).items()}
    assert urlsplit(seen[0]).netloc == "signin.aws.amazon.com" and s["Action"] == "getSigninToken"
    assert set(json.loads(s["Session"])) == {"sessionId", "sessionKey", "sessionToken"} and "SessionDuration" not in s
    # A fresh 15-minute session, not a cached one.
    assert aws.assumed[-1]["DurationSeconds"] == 900
    # The destination comes from a fixed list.
    assert ac.post(f"/strata/v1/projects/{pid}/aws/console", json={"page": "https://evil.example"},
                   headers=h).status_code == 422
    editor, _ = member(aapp, ac, world["o"]["id"], pid, "editor", "ed@example.com")
    assert ac.post(f"/strata/v1/projects/{pid}/aws/console", json={}, headers=editor).status_code == 403
    # Through the terminal it's a link to click, not text, and not in the history.
    j = term(ac, pid, h, "aws console ec2")
    links = [e for e in j["events"] if e["type"] == "link"]
    assert links and "SIGNINTOKEN" in links[0]["url"] and "SIGNINTOKEN" not in j["text"]
    with aapp.state.platform.sessions() as db:
        logs = " ".join(e.message + json.dumps(e.attrs) for e in db.scalars(select(LogEntry)))
        aud = " ".join(json.dumps(a.details) for a in db.scalars(select(AuditEvent)))
    assert "SIGNINTOKEN" not in logs and "SIGNINTOKEN" not in aud and audit(aapp, "aws.console")
    assert "SIGNINTOKEN" not in json.dumps(ac.get(f"/strata/v1/projects/{pid}/terminal/history", headers=h).json())


def test_verification_is_rate_limited(ac, aapp, world, aws, monkeypatch):
    pid, h = world["pid"], world["h"]
    connect(ac, aws, pid, h)
    monkeypatch.setattr(AR, "VERIFY_PER_HOUR", 2)
    AR._limits.hits.clear()
    codes = []
    for _ in range(3):
        aws.who(f"arn:aws:iam::{ACCOUNT}:role/StrataAccess-shop")
        codes.append(ac.post(f"/strata/v1/projects/{pid}/aws:verify", headers=h).status_code)
    assert codes == [200, 200, 429]


def test_s3_object_sizes_are_capped(ac, aapp, world, aws):
    pid, h = world["pid"], world["h"]
    connect(ac, aws, pid, h)
    st = aws.stub("s3")
    st.add_response("get_object", {"Body": StreamingBody(io.BytesIO(b""), 0), "ContentLength": core.MAX_GET_BYTES + 1},
                    {"Bucket": "b", "Key": "k", "ExpectedBucketOwner": ACCOUNT})
    j = term(ac, pid, h, "aws s3 get-object --bucket b --key k")
    assert not j["ok"] and "at most" in j["text"]
    data = b"hello"
    st.add_response("get_object", {"Body": StreamingBody(io.BytesIO(data), len(data)), "ContentLength": len(data),
                                   "ContentType": "text/plain"}, {"Bucket": "b", "Key": "dir/k.txt", "ExpectedBucketOwner": ACCOUNT})
    j = term(ac, pid, h, "aws s3 get-object --bucket b --key dir/k.txt")
    dl = [e for e in j["events"] if e["type"] == "download"]
    assert j["ok"] and dl and base64.b64decode(dl[0]["b64"]) == data and dl[0]["name"] == "k.txt"
    big = {"name": "big", "b64": base64.b64encode(b"x" * (core.MAX_PUT_BYTES + 1)).decode()}
    r = ac.post(f"/strata/v1/projects/{pid}/terminal/exec", json={"line": "aws s3 put-object --bucket b --key big", "file": big},
                headers=h)
    assert r.status_code == 422 or not r.json()["ok"]


def test_parquet_import_without_pyarrow_says_so(monkeypatch):
    """pyarrow is optional (the `datasets` extra): without it a Parquet import is refused with a
    clear 503, not a crash."""
    import sys

    from control_plane import errors
    from control_plane.strata.aws.importer import parse_parquet

    monkeypatch.setitem(sys.modules, "pyarrow", None)
    monkeypatch.setitem(sys.modules, "pyarrow.parquet", None)
    monkeypatch.setitem(sys.modules, "pyarrow.types", None)
    import pytest

    with pytest.raises(errors.Unavailable, match="pyarrow"):
        parse_parquet(b"PAR1")


def test_a_production_bound_identity_keeps_the_aws_and_function_routes(ac, aapp, world, aws):
    """TM-IAM-12 gave the AWS and function routes their own actions (strata:CallAws, ...). An
    identity bound to the production environment had them before, through project.read, and keeps
    them: authz.ENV_ACTIONS lists them; require_production_scope still refuses other environments."""
    from control_plane import authz

    for action in ("aws.verify", "aws.call", "aws.storage.write", "functions.invoke", "functions.logs"):
        assert action in authz.ENV_ACTIONS, action
    pid, h = world["pid"], world["h"]
    connect(ac, aws, pid, h)
    aws.who(f"arn:aws:iam::{ACCOUNT}:role/StrataAccess-shop")
    si = ac.post(f"/v1/projects/{pid}/service-identities", headers=h,
                 json={"name": "ci-prod", "role": "editor", "environment": "production"}).json()
    prod = {"Authorization": f"Bearer {si['token']}"}
    r = ac.post(f"/strata/v1/projects/{pid}/aws/call", json={"service": "sts", "operation": "get-caller-identity"},
                headers=prod)
    assert r.status_code == 200, r.text
