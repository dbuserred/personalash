"""AWS IAM for Strata (control_plane/iam, control_plane/strata/iam): signing in with an AWS IAM
identity, IAM-style policies enforced on every path (API, MCP, terminal, assistant, OAuth apps), the
console's API (policies, guardrails, boundaries, trust bindings, the simulator, the import helper),
and the AWS card's guardrails. TM-IAM-* in docs/threat-model.md, one or more tests per row.

AWS is never called: `federation.send` is replaced by a fake STS that checks each request's SigV4
signature for real (recomputing it with the signer's secret key), and the client side signs with
botocore, exactly as `cpctl iam login` does."""
import ast
import base64
import dataclasses
import hashlib
import hmac
import io
import json
import pathlib
import re

import pytest
from botocore.credentials import Credentials
from fastapi.testclient import TestClient
from sqlalchemy import select

from control_plane import clock, create_app
from control_plane.cli import run as cli_run
from control_plane.cli import signed_identity_request
from control_plane.iam import catalog as C
from control_plane.iam import enforce as E
from control_plane.iam import federation as F
from control_plane.models import AuditEvent, IamTokenContext, Project
from tests.conftest import MERCURY_URL
from tests.test_strata import account, org, run

needs_pg = pytest.mark.skipif(not MERCURY_URL, reason="needs a real Postgres engine (CP_TEST_MERCURY_URL)")
ACCT = "123456789012"
ROLE_SESSION = f"arn:aws:sts::{ACCT}:assumed-role/StrataDeploy/ci-42"
ROLE_ARN = f"arn:aws:iam::{ACCT}:role/StrataDeploy"


# ---- a fake STS that verifies SigV4 ---------------------------------------------------------------------

def _hmac(k: bytes, m: str) -> bytes:
    return hmac.new(k, m.encode(), hashlib.sha256).digest()


def sigv4_ok(headers: dict, body: bytes, secret: str) -> bool:
    m = re.match(r"AWS4-HMAC-SHA256 Credential=([^/]+)/(\d{8})/([^/]+)/([^/]+)/aws4_request,\s*"
                 r"SignedHeaders=([^,]+),\s*Signature=([0-9a-f]+)", headers["authorization"])
    _, day, region, service, signed, sig = m.groups()
    names = signed.split(";")
    canon = "".join(f"{n}:{' '.join(headers[n].strip().split())}\n" for n in names)
    creq = "\n".join(["POST", "/", "", canon, signed, hashlib.sha256(body).hexdigest()])
    scope = f"{day}/{region}/{service}/aws4_request"
    sts = "\n".join(["AWS4-HMAC-SHA256", headers["x-amz-date"], scope, hashlib.sha256(creq.encode()).hexdigest()])
    k = _hmac(_hmac(_hmac(_hmac(("AWS4" + secret).encode(), day), region), service), "aws4_request")
    return hmac.compare_digest(hmac.new(k, sts.encode(), hashlib.sha256).hexdigest(), sig)


class FakeSts:
    def __init__(self):
        self.ids: dict = {}
        self.calls: list = []

    def add(self, akid, secret, arn, userid, account=ACCT, token=None):
        self.ids[akid] = {"secret": secret, "arn": arn, "userid": userid, "account": account, "token": token}
        return Credentials(akid, secret, token)

    def __call__(self, url, headers, body):
        self.calls.append({"url": url, "headers": dict(headers), "body": body})
        akid = re.search(r"Credential=([^/]+)/", headers["authorization"]).group(1)
        who = self.ids.get(akid)
        if who is None or not sigv4_ok(headers, body, who["secret"]) \
                or (who["token"] and headers.get("x-amz-security-token") != who["token"]):
            return 403, ("<ErrorResponse><Error><Type>Sender</Type><Code>SignatureDoesNotMatch</Code>"
                         "</Error></ErrorResponse>")
        return 200, (f'<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">'
                     f"<GetCallerIdentityResult><Arn>{who['arn']}</Arn><UserId>{who['userid']}</UserId>"
                     f"<Account>{who['account']}</Account></GetCallerIdentityResult></GetCallerIdentityResponse>")


@pytest.fixture
def sts(monkeypatch):
    import botocore.auth

    fake = FakeSts()
    monkeypatch.setattr(F, "send", fake)
    # botocore signs with the test clock, like the server checks with it.
    monkeypatch.setattr(botocore.auth, "get_current_datetime", lambda *a, **k: clock.now().replace(tzinfo=None))
    return fake


@pytest.fixture
def app(settings):
    return create_app(dataclasses.replace(settings, strata_show_links=True))


@pytest.fixture
def c(app):
    with TestClient(app) as client:
        yield client


@pytest.fixture
def world(c, app):
    s = account(c)
    o, t, h = org(c, s)
    run(app, 5)
    pids = []
    for name in ("shop", "blog"):
        r = c.post("/v1/projects", json={"workspace_id": t["workspace_id"], "name": name}, headers=h)
        assert r.status_code == 202, r.text
        pids.append(r.json()["project"]["id"])
    run(app)
    me = c.get(f"/strata/v1/orgs/{o['id']}/iam", headers=h).json()["me"]
    return {"s": s, "oid": o["id"], "t": t, "h": h, "pid": pids[0], "pid2": pids[1], "ws": t["workspace_id"], "me": me}


def iam(c, w, path, method="GET", body=None, h=None):
    return c.request(method, f"/strata/v1/orgs/{w['oid']}/iam{path}", json=body, headers=h or w["h"])


def binding(c, w, **kw):
    body = {"name": "ci", "account_id": ACCT, "principal_patterns": [ROLE_ARN], "role": "viewer", **kw}
    r = iam(c, w, "/bindings", "POST", body)
    assert r.status_code == 201, r.text
    return r.json()


def nonce(c, oid):
    r = c.post("/strata/v1/iam/nonce", json={"org_id": oid})
    assert r.status_code == 200, r.text
    return r.json()["nonce"]


def signed(c, oid, creds, region=None, n=None):
    return signed_identity_request(creds, n or nonce(c, oid), region)


def login(c, oid, creds, **kw):
    return c.post("/strata/v1/iam/login", json={"org_id": oid, **signed(c, oid, creds), **kw})


def bearer(tok):
    return {"Authorization": f"Bearer {tok}"}


def policy(c, w, name, *statements):
    r = iam(c, w, "/policies", "POST", {"name": name, "document": {"Version": "2012-10-17", "Statement": list(statements)}})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def attach(c, w, pid, ttype, tid, purpose="identity", h=None):
    r = iam(c, w, "/attachments", "POST", {"policy_id": pid, "target_type": ttype, "target_id": tid, "purpose": purpose}, h=h)
    assert r.status_code == 201, r.text
    return r.json()["id"]


def parn(w, pid):
    return f"arn:strata:*:{w['oid']}:project/{pid}"


def role_creds(sts):
    return sts.add("ASIAROLE0000000000001", "role-secret-0001", ROLE_SESSION, "AROAEXAMPLE0000001:ci-42", token="tok-1")


# ---- signing in with AWS IAM ---------------------------------------------------------------------------------

def test_sign_in_with_an_aws_role_and_use_the_token_everywhere(c, app, world, sts):
    w = world
    b = binding(c, w, project_id=w["pid"])
    r = login(c, w["oid"], role_creds(sts))
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["principal"]["arn"] == ROLE_ARN and out["principal"]["session_name"] == "ci-42"
    assert out["expires_in_s"] <= 3600 and out["identity"]["binding_id"] == b["id"]
    h = bearer(out["token"])
    # The platform API and the console API both take it; it holds the binding's role (viewer).
    assert c.get(f"/v1/projects/{w['pid']}", headers=h).status_code == 200
    assert c.get(f"/strata/v1/projects/{w['pid']}/aws", headers=h).status_code in (200, 404)
    assert c.post(f"/v1/projects/{w['pid']}:suspend", headers=h).status_code == 403
    assert c.get(f"/v1/projects/{w['pid2']}", headers=h).status_code == 404  # only its project
    # The request went to STS exactly as signed: the allow-listed host, the signed headers only.
    call = sts.calls[-1]
    assert call["url"] == "https://sts.amazonaws.com/" and "x-strata-iam-nonce" in call["headers"]
    assert set(call["headers"]) <= {"host", "x-amz-date", "x-strata-iam-nonce", "content-type", "authorization",
                                    "x-amz-security-token"}
    # The sign-in is audited with the AWS principal; the token's context is recorded.
    with app.state.platform.sessions() as db:
        ev = db.scalars(select(AuditEvent).where(AuditEvent.action == "iam.login")).all()[-1]
        assert ev.details["principal_arn"] == ROLE_ARN and ev.result == "ok"
        tc = db.scalars(select(IamTokenContext).where(IamTokenContext.source == "iam")).one()
        assert tc.arn == ROLE_ARN and tc.account == ACCT


def test_platform_api_login_and_regional_sts(c, world, sts):
    w = world
    binding(c, w)
    creds = role_creds(sts)
    n = c.post("/v1/iam/nonce", json={"org_id": w["oid"]}).json()["nonce"]
    r = c.post("/v1/iam/login", json={"org_id": w["oid"], **signed_identity_request(creds, n, "eu-west-1")})
    assert r.status_code == 200, r.text
    assert sts.calls[-1]["url"] == "https://sts.eu-west-1.amazonaws.com/"
    assert c.get("/v1/projects", headers=bearer(r.json()["token"])).status_code == 200
    assert c.get("/v1/iam/actions").json()["service"] == "strata"


def test_tm_iam_1_a_signed_request_works_once(c, world, sts):
    """TM-IAM-1: replay. The nonce is single use (claimed before STS sees the request)."""
    w = world
    binding(c, w)
    body = {"org_id": w["oid"], **signed(c, w["oid"], role_creds(sts))}
    assert c.post("/strata/v1/iam/login", json=body).status_code == 200
    r = c.post("/strata/v1/iam/login", json=body)
    assert r.status_code == 401 and "nonce" in r.json()["error"]["message"]


def test_tm_iam_1_the_nonce_must_be_signed(c, world, sts):
    """TM-IAM-1: borrowing. A request signed without the nonce, the nonce added afterwards: refused
    before anything is sent (someone else's signed GetCallerIdentity can't be used here)."""
    w = world
    binding(c, w)
    creds = role_creds(sts)
    s = signed_identity_request(creds, "sin_placeholder")
    # Re-sign without the nonce header, then add a fresh nonce unsigned.
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest

    req = AWSRequest(method="POST", url="https://sts.amazonaws.com/", data="Action=GetCallerIdentity&Version=2011-06-15",
                     headers={"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"})
    SigV4Auth(creds, "sts", "us-east-1").add_auth(req)
    headers = dict(req.headers.items())
    headers["X-Strata-IAM-Nonce"] = nonce(c, w["oid"])
    n = len(sts.calls)
    r = c.post("/strata/v1/iam/login", json={"org_id": w["oid"], **s, "headers": headers})
    assert r.status_code == 422 and "signed headers" in r.json()["error"]["message"]
    # Changing the nonce after signing: STS sees a bad signature.
    s["headers"]["X-Strata-IAM-Nonce"] = nonce(c, w["oid"])
    r = c.post("/strata/v1/iam/login", json={"org_id": w["oid"], **s})
    assert r.status_code == 401 and "SignatureDoesNotMatch" in r.json()["error"]["message"]
    assert len(sts.calls) == n + 1


def test_tm_iam_1_time_window_and_nonce_expiry(c, world, sts):
    w = world
    binding(c, w)
    creds = role_creds(sts)
    s = signed(c, w["oid"], creds)
    clock.advance(301)  # signed more than 5 minutes ago (and the nonce expired)
    r = c.post("/strata/v1/iam/login", json={"org_id": w["oid"], **s})
    assert r.status_code == 422 and "5 minutes" in r.json()["error"]["message"]
    n = nonce(c, w["oid"])
    clock.advance(301)
    r = c.post("/strata/v1/iam/login", json={"org_id": w["oid"], **signed_identity_request(creds, n)})
    assert r.status_code == 401 and "expired" in r.json()["error"]["message"]


@pytest.mark.parametrize("change", [
    {"url": "https://evil.example.com/"}, {"url": "https://sts.amazonaws.com.evil.example/"},
    {"url": "http://sts.amazonaws.com/"}, {"url": "https://sts.amazonaws.com:8443/"},
    {"url": "https://sts.amazonaws.com/x"}, {"url": "https://sts.amazonaws.com/?Action=AssumeRole"},
    {"url": "https://user@sts.amazonaws.com/"}, {"url": "https://sts.mars-1.amazonaws.com/"},
    {"url": "https://169.254.169.254/"}, {"url": "https://iam.amazonaws.com/"},
    {"method": "GET"}, {"body": base64.b64encode(b"Action=AssumeRole&Version=2011-06-15").decode()},
    {"body": base64.b64encode(b"Action=GetCallerIdentity&Version=2011-06-15&X=1").decode()},
    {"body": "%%%not-base64"},
])
def test_tm_iam_2_only_the_sts_endpoint_is_ever_called(c, world, sts, change):
    """TM-IAM-2: SSRF. Any other host, scheme, port, path, query, method or Action is refused, and
    nothing is sent anywhere."""
    w = world
    binding(c, w)
    s = {**signed(c, w["oid"], role_creds(sts)), **change}
    r = c.post("/strata/v1/iam/login", json={"org_id": w["oid"], **s})
    assert r.status_code == 422, (change, r.text)
    assert sts.calls == []


def test_tm_iam_2_host_header_and_region_scope_must_match(c, world, sts):
    w = world
    binding(c, w)
    s = signed(c, w["oid"], role_creds(sts))
    s["headers"]["Host"] = "evil.example.com"
    assert c.post("/strata/v1/iam/login", json={"org_id": w["oid"], **s}).status_code == 422
    # A signature for eu-west-1 sent to the global endpoint (us-east-1): refused.
    s = signed_identity_request(role_creds(sts), nonce(c, w["oid"]), "eu-west-1")
    s["url"] = "https://sts.amazonaws.com/"
    r = c.post("/strata/v1/iam/login", json={"org_id": w["oid"], **s})
    assert r.status_code == 422 and "us-east-1" in r.json()["error"]["message"]
    assert sts.calls == []


def test_tm_iam_3_a_nonce_and_a_binding_belong_to_one_organization(c, app, world, sts):
    """TM-IAM-3: confused deputy. Org B's binding doesn't let the role into org A, and a nonce for
    one organization can't sign in to another."""
    w = world
    o2, t2, h2 = org(c, w["s"], name="Other")
    run(app, 5)
    r = c.post(f"/strata/v1/orgs/{o2['id']}/iam/bindings", headers=h2,
               json={"name": "b", "account_id": ACCT, "principal_patterns": [ROLE_ARN]})
    assert r.status_code == 201, r.text
    creds = role_creds(sts)
    r = login(c, w["oid"], creds)  # no binding in org A
    assert r.status_code == 403 and "trust binding" in r.json()["error"]["message"]
    s = signed_identity_request(creds, nonce(c, w["oid"]))   # org A's nonce ...
    r = c.post("/strata/v1/iam/login", json={"org_id": o2["id"], **s})   # ... used for org B
    assert r.status_code == 401 and "another organization" in r.json()["error"]["message"]
    assert login(c, o2["id"], creds).status_code == 200


def test_tm_iam_4_principal_normalization(c, world, sts):
    """TM-IAM-4: an assumed-role session is its role; patterns ignore case in the name only; users
    need allow_users; root, federated users and other accounts are refused."""
    w = world
    binding(c, w, principal_patterns=[f"arn:aws:iam::{ACCT}:role/strata*"])
    up = sts.add("ASIAUP00000000000001", "s1", f"arn:aws:sts::{ACCT}:assumed-role/STRATADeploy/xx", "AROA1:x")
    assert login(c, w["oid"], up).status_code == 200          # case-insensitive role name
    other = sts.add("ASIAOTHER000000000001", "s2", "arn:aws:sts::210987654321:assumed-role/StrataDeploy/xx", "AROA2:x",
                    account="210987654321")
    assert login(c, w["oid"], other).status_code == 403        # another account
    user = sts.add("AKIAUSER000000000001", "s3", f"arn:aws:iam::{ACCT}:user/strata-bot", "AIDA3")
    assert login(c, w["oid"], user).status_code == 403         # users need allow_users
    root = sts.add("AKIAROOT000000000001", "s4", f"arn:aws:iam::{ACCT}:root", ACCT)
    assert login(c, w["oid"], root).status_code == 403
    fed = sts.add("ASIAFED0000000000001", "s5", f"arn:aws:sts::{ACCT}:federated-user/bob", f"{ACCT}:bob")
    assert login(c, w["oid"], fed).status_code == 403
    mixed = sts.add("ASIAMIX0000000000001", "s6", "arn:aws:sts::111111111111:assumed-role/StrataDeploy/xx", "AROA6:x")
    assert login(c, w["oid"], mixed).status_code in (401, 403)  # ARN and Account disagree
    binding(c, w, name="bots", principal_patterns=[f"arn:aws:iam::{ACCT}:user/strata-*"], allow_users=True)
    assert login(c, w["oid"], user).status_code == 200
    # Patterns are checked when saved: no bare *, account must match, no role paths.
    for bad in ([f"arn:aws:iam::{ACCT}:role/*"], ["arn:aws:iam::210987654321:role/x"], [f"arn:aws:iam::{ACCT}:role/a/b"],
                [f"arn:aws:iam::{ACCT}:user/x"], ["*"]):
        r = iam(c, w, "/bindings", "POST", {"name": "x", "account_id": ACCT, "principal_patterns": bad})
        assert r.status_code == 422, bad


def test_wrong_signature_and_binding_conditions(c, world, sts):
    w = world
    binding(c, w, conditions={"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}})
    good = role_creds(sts)
    forged = Credentials(good.access_key, "not-the-secret", good.token)
    r = login(c, w["oid"], forged)
    assert r.status_code == 401 and "SignatureDoesNotMatch" in r.json()["error"]["message"]
    r = login(c, w["oid"], good)  # TestClient's address isn't in 203.0.113.0/24
    assert r.status_code == 403
    r = iam(c, w, "/bindings", "POST", {"name": "x", "account_id": ACCT, "principal_patterns": [ROLE_ARN],
                                        "conditions": {"StringEquals": {"strata:Nope": "x"}}})
    assert r.status_code == 422 and r.json()["error"]["details"]["findings"]


def test_token_lifetime_is_capped(c, world, sts):
    w = world
    binding(c, w, max_session_s=900)
    r = login(c, w["oid"], role_creds(sts), ttl_s=3600)
    assert r.json()["expires_in_s"] == 900
    tok = r.json()["token"]
    clock.advance(901)
    assert c.get("/v1/projects", headers=bearer(tok)).status_code == 401


def test_disabling_a_binding_ends_its_sessions(c, world, sts):
    w = world
    b = binding(c, w)
    tok = login(c, w["oid"], role_creds(sts)).json()["token"]
    assert c.get("/v1/projects", headers=bearer(tok)).status_code == 200
    assert iam(c, w, f"/bindings/{b['id']}", "PATCH", {"enabled": False}).status_code == 200
    assert c.get("/v1/projects", headers=bearer(tok)).status_code == 401
    assert login(c, w["oid"], role_creds(sts)).status_code == 403


def test_nonces_are_rate_limited_per_organization(c, world):
    w = world
    for _ in range(F.NONCES_PER_MINUTE):
        assert c.post("/strata/v1/iam/nonce", json={"org_id": w["oid"]}).status_code == 200
    assert c.post("/strata/v1/iam/nonce", json={"org_id": w["oid"]}).status_code == 429
    assert c.post("/strata/v1/iam/nonce", json={"org_id": "tnt_nope"}).status_code == 404


def test_cli_iam_login(c, world, sts, monkeypatch, tmp_path):
    """`cpctl iam login`: signs with the environment's AWS credentials (botocore), saves only the
    short-lived Strata token."""
    w = world
    binding(c, w)
    creds = role_creds(sts)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", creds.access_key)
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", creds.secret_key)
    monkeypatch.setenv("AWS_SESSION_TOKEN", creds.token)
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "none"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "none"))
    from control_plane import cli

    monkeypatch.setattr(cli, "CONFIG", tmp_path / "cpctl.json")
    out = io.StringIO()
    assert cli_run(["iam", "login", "--org", w["oid"]], client=c, out=out) == 0, out.getvalue()
    saved = json.loads((tmp_path / "cpctl.json").read_text())
    assert saved["token"].startswith("cpk_") and creds.secret_key not in (tmp_path / "cpctl.json").read_text()
    assert json.loads(out.getvalue())["signed_in_as"] == ROLE_ARN
    out = io.StringIO()
    assert cli_run(["whoami"], client=c, out=out) == 0


# ---- policies, enforced --------------------------------------------------------------------------------------

def iam_identity(c, w, sts, **kw):
    b = binding(c, w, **kw)
    return b, bearer(login(c, w["oid"], role_creds(sts)).json()["token"])


def test_explicit_deny_wins_and_is_audited_with_its_sid(c, app, world, sts):
    w = world
    b, h = iam_identity(c, w, sts, role="editor", project_id=w["pid"])
    assert c.post(f"/v1/projects/{w['pid']}:suspend", headers=h).status_code == 202
    run(app)
    c.post(f"/v1/projects/{w['pid']}:resume", headers=w["h"])
    run(app)
    p = policy(c, w, "NoPause", {"Sid": "NoSuspend", "Effect": "Deny", "Action": "strata:SuspendProject", "Resource": "*"})
    attach(c, w, p, "binding", b["id"])
    r = c.post(f"/v1/projects/{w['pid']}:suspend", headers=h)
    assert r.status_code == 403 and "NoSuspend" in r.json()["error"]["details"]["policy"]
    assert r.json()["error"]["details"]["iam_action"] == "strata:SuspendProject"
    assert c.get(f"/v1/projects/{w['pid']}", headers=h).status_code == 200  # the rest of the role still works
    with app.state.platform.sessions() as db:
        ev = db.scalars(select(AuditEvent).where(AuditEvent.decision == "deny",
                                                 AuditEvent.action == "project.suspend")).all()[-1]
        assert ev.policy == "iam:explicit-deny:NoPause/NoSuspend"
    d = iam(c, w, "/decisions").json()["items"]
    assert any(x["policy"] == "iam:explicit-deny:NoPause/NoSuspend" for x in d)


def test_policies_can_grant_beyond_the_role_but_only_where_they_say(c, world, sts):
    w = world
    b, h = iam_identity(c, w, sts, role="none")
    assert c.get(f"/v1/projects/{w['pid']}", headers=h).status_code == 404
    p = policy(c, w, "ReadShop", {"Effect": "Allow", "Action": ["strata:GetProject", "strata:GetLogs"],
                                  "Resource": parn(w, w["pid"])})
    attach(c, w, p, "binding", b["id"])
    assert c.get(f"/v1/projects/{w['pid']}", headers=h).status_code == 200
    assert c.get(f"/v1/projects/{w['pid2']}", headers=h).status_code == 404
    assert c.post(f"/v1/projects/{w['pid']}:suspend", headers=h).status_code == 404


def test_tm_iam_8_changes_apply_to_the_next_request(c, world, sts):
    """TM-IAM-8: cache invalidation. N = 0: each decision reads the generation."""
    w = world
    b, h = iam_identity(c, w, sts, role="none")
    p = policy(c, w, "Read", {"Effect": "Allow", "Action": "strata:GetProject", "Resource": "*"})
    a = attach(c, w, p, "binding", b["id"])
    assert c.get(f"/v1/projects/{w['pid']}", headers=h).status_code == 200
    r = iam(c, w, f"/policies/{p}", "PATCH", {"document": {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "strata:GetLogs", "Resource": "*"}]}})
    assert r.status_code == 200, r.text
    assert c.get(f"/v1/projects/{w['pid']}", headers=h).status_code == 404
    assert iam(c, w, f"/attachments/{a}", "DELETE").status_code == 200
    assert iam(c, w, f"/policies/{p}", "DELETE").status_code == 200


def test_guardrails_bind_everyone_owners_too_but_never_lock_them_out(c, app, world):
    w = world
    g = policy(c, w, "ReadOnlyOrg", {"Effect": "Allow", "Action": ["strata:Get*", "strata:List*", "strata:Describe*"],
                                     "Resource": "*"})
    a = attach(c, w, g, "org", w["oid"], "guardrail")
    r = c.post("/v1/projects", json={"workspace_id": w["ws"], "name": "x"}, headers=w["h"])
    assert r.status_code == 403 and "guardrail" in r.json()["error"]["details"]["policy"]
    assert c.get(f"/v1/projects/{w['pid']}", headers=w["h"]).status_code == 200
    # Owners keep strata:ManageGuardrails: the guardrail can always be removed.
    assert iam(c, w, f"/attachments/{a}", "DELETE").status_code == 200
    r = c.post("/v1/projects", json={"workspace_id": w["ws"], "name": "x"}, headers=w["h"])
    assert r.status_code in (202, 429), r.text   # past IAM (a free plan's project limit may answer)


def test_mfa_guardrail_for_reveal_keys(c, world):
    """docs example: RevealKeys only with two-factor sign-in (the owner here has none)."""
    w = world
    g = policy(c, w, "Base", {"Effect": "Allow", "Action": "strata:*", "Resource": "*"},
               {"Sid": "KeysNeedMfa", "Effect": "Deny", "Action": "strata:RevealKeys", "Resource": "*",
                "Condition": {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}}})
    attach(c, w, g, "org", w["oid"], "guardrail")
    r = c.get(f"/strata/v1/projects/{w['pid']}/api", headers=w["h"])
    assert r.status_code == 403 and "KeysNeedMfa" in r.json()["error"]["details"]["policy"]
    assert c.get(f"/v1/projects/{w['pid']}", headers=w["h"]).status_code == 200


def test_permission_boundary(c, world, sts):
    w = world
    b, h = iam_identity(c, w, sts, role="editor")
    bd = policy(c, w, "OnlyShop", {"Effect": "Allow", "Action": "strata:*", "Resource": parn(w, w["pid"])})
    attach(c, w, bd, "binding", b["id"], "boundary")
    assert c.get(f"/v1/projects/{w['pid']}", headers=h).status_code == 200
    r = c.get(f"/v1/projects/{w['pid2']}", headers=h)
    assert r.status_code == 403 and "boundary" in r.json()["error"]["details"]["policy"]


def test_source_ip_condition_uses_the_trusted_client_address(c, world, sts):
    w = world
    b, h = iam_identity(c, w, sts, role="viewer")
    p = policy(c, w, "Office", {"Effect": "Deny", "Action": "*", "Resource": "*",
                                "Condition": {"NotIpAddress": {"aws:SourceIp": "203.0.113.0/24"}}})
    attach(c, w, p, "binding", b["id"])
    # X-Forwarded-For from an untrusted peer is ignored (clientip.py): still the test client's address.
    r = c.get(f"/v1/projects/{w['pid']}", headers={**h, "X-Forwarded-For": "203.0.113.9"})
    assert r.status_code == 403


def test_no_access_still_answers_404_with_policies_in_force(c, world, sts):
    """CX-07 holds with IAM: someone with no access (by role or policy) can't tell a project exists,
    whichever IAM rule refused them."""
    w = world
    b, h = iam_identity(c, w, sts, role="viewer", project_id=w["pid"])
    g = policy(c, w, "Reads", {"Effect": "Allow", "Action": ["strata:Get*", "strata:List*"], "Resource": "*"})
    attach(c, w, g, "org", w["oid"], "guardrail")
    assert c.get(f"/v1/projects/{w['pid']}", headers=h).status_code == 200
    assert c.get(f"/v1/projects/{w['pid2']}", headers=h).status_code == 404
    assert c.post(f"/v1/projects/{w['pid2']}:suspend", headers=h).status_code == 404
    assert c.get("/v1/projects/prj_doesnotexist0000000", headers=h).status_code == 404


def test_unmapped_actions_are_never_allowed_while_iam_is_in_force(c, app, world):
    from control_plane import errors
    from control_plane.authz import VIEWER, Ctx, authorize

    w = world
    g = policy(c, w, "All", {"Effect": "Allow", "Action": "strata:*", "Resource": "*"})
    attach(c, w, g, "org", w["oid"], "guardrail")
    with app.state.platform.sessions() as db:
        proj = db.get(Project, w["pid"])
        ctx = Ctx(principal_id=w["me"], kind="user", tenant_id=w["oid"], person_id=w["me"])
        assert authorize(db, ctx, "project.read", VIEWER, tenant_id=proj.tenant_id, project_id=proj.id)
        with pytest.raises(errors.Forbidden) as e:
            authorize(db, ctx, "brand.new_check", VIEWER, tenant_id=proj.tenant_id, project_id=proj.id)
        assert "unmapped-action" in e.value.details["policy"]


# ---- who may change policies (TM-IAM-6) ------------------------------------------------------------------------

def test_tm_iam_6_owners_only_never_their_own_identity(c, app, world, sts):
    w = world
    p = policy(c, w, "Deny1", {"Effect": "Deny", "Action": "strata:DeleteProject", "Resource": "*"})
    # Not on yourself, in either direction.
    r = iam(c, w, "/attachments", "POST", {"policy_id": p, "target_type": "member", "target_id": w["me"]})
    assert r.status_code == 403
    r = iam(c, w, f"/tags/member/{w['me']}", "PUT", {"tags": {"team": "x"}})
    assert r.status_code == 403
    # An admin can read but not change.
    m = c.post(f"/v1/tenants/{w['oid']}/members", json={"email": "adm@example.com", "name": "adm", "role": "admin"},
               headers=w["h"]).json()
    ah = bearer(m["token"])
    assert iam(c, w, "", h=ah).status_code == 200
    assert iam(c, w, "/policies", "POST", {"name": "X", "document": {"Version": "2012-10-17", "Statement": []}},
               h=ah).status_code == 403
    # The owner puts a Deny on the admin; the admin can't remove it.
    a = attach(c, w, p, "member", m["principal"]["id"])
    assert iam(c, w, f"/attachments/{a}", "DELETE", h=ah).status_code == 403
    # Neither an AWS IAM identity, even an owner of every project, nor an agent can manage policies.
    b, h = iam_identity(c, w, sts, role="owner")
    assert iam(c, w, "/policies", "POST", {"name": "Y", "document": {"Version": "2012-10-17", "Statement": []}},
               h=h).status_code == 403
    assert iam(c, w, "", h=h).status_code == 403
    # Every change was audited.
    with app.state.platform.sessions() as db:
        acts = {e.action for e in db.scalars(select(AuditEvent).where(AuditEvent.action.like("iam.%")))}
    assert {"iam.policy.create", "iam.attach", "iam.binding.create"} <= acts


def test_tm_iam_6_a_deny_on_managing_policies_binds_an_owner(c, app, world):
    w = world
    s2 = account(c, "second@example.com")
    with app.state.platform.sessions() as db:
        from control_plane.models import (
            Principal,
            RoleBinding,
            StrataAccount,
            StrataMembership,
        )

        acc = db.scalars(select(StrataAccount).where(StrataAccount.email == "second@example.com")).one()
        p = Principal(tenant_id=w["oid"], kind="user", name="second", email="second@example.com")
        db.add(p)
        db.flush()
        db.add(RoleBinding(tenant_id=w["oid"], principal_id=p.id, scope_type="tenant", scope_id=w["oid"], role="owner"))
        db.add(StrataMembership(account_id=acc.id, tenant_id=w["oid"], principal_id=p.id, role="owner"))
        db.commit()
        second = p.id
    h2 = bearer(c.post(f"/strata/v1/orgs/{w['oid']}/token", headers=s2).json()["token"])
    d = policy(c, w, "NoIam", {"Effect": "Deny", "Action": ["strata:ManagePolicies", "strata:AttachPolicy"], "Resource": "*"})
    attach(c, w, d, "member", second)
    r = iam(c, w, "/policies", "POST", {"name": "Z", "document": {"Version": "2012-10-17", "Statement": []}}, h=h2)
    assert r.status_code == 403 and "NoIam" in r.json()["error"]["details"]["policy"]
    # ... and they can't edit the policy that binds them.
    r = iam(c, w, f"/policies/{d}", "PATCH", {"description": "x"}, h=h2)
    assert r.status_code == 403


def test_limits_on_attachments_and_policy_size(c, world, sts):
    w = world
    b, _ = iam_identity(c, w, sts)
    ids = [policy(c, w, f"P{i}", {"Effect": "Allow", "Action": "strata:GetProject", "Resource": "*"}) for i in range(11)]
    for p in ids[:10]:
        attach(c, w, p, "binding", b["id"])
    r = iam(c, w, "/attachments", "POST", {"policy_id": ids[10], "target_type": "binding", "target_id": b["id"]})
    assert r.status_code == 409
    big = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "strata:GetProject",
                                                   "Resource": parn(w, "p" * 6200)}]}
    r = iam(c, w, "/policies", "POST", {"name": "Big", "document": big})
    assert r.status_code == 422 and r.json()["error"]["details"]["findings"][0]["code"] == "too_large"


def test_validation_errors_have_lines(c, world):
    w = world
    text = '{\n "Version": "2012-10-17",\n "Statement": [{\n   "Effect": "Allow",\n   "Action": "strata:DeleteProjects",\n   "Resource": "*"}]\n}'
    r = iam(c, w, "/policies", "POST", {"name": "Bad", "document": text})
    assert r.status_code == 422
    f = r.json()["error"]["details"]["findings"][0]
    assert f["line"] == 5 and f["code"] == "unknown_action"
    r = iam(c, w, "/validate", "POST", {"document": text})
    assert r.json()["valid"] is False and r.json()["findings"][0]["line"] == 5


def test_import_helper(c, world):
    w = world
    aws_policy = {"Version": "2012-10-17", "Statement": [
        {"Sid": "S3", "Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::b/*"},
        {"Sid": "Strata", "Effect": "Allow", "Action": ["strata:Get*", "ec2:Describe*"], "Resource": "*"}]}
    r = iam(c, w, "/validate", "POST", {"document": aws_policy, "mode": "import"}).json()
    assert [s["applies"] for s in r["statements"]] == [False, True]
    assert r["statements"][1]["ignored_actions"] == ["ec2:Describe*"]
    assert "strata:GetProject" not in r["statements"][1]["expands_to"] and "GetProject" in r["statements"][1]["expands_to"]
    assert any(f["code"] == "other_service" for f in r["findings"])
    assert r["strata_policy"]["Statement"][0]["Action"] == "strata:Get*"


# ---- the simulator ----------------------------------------------------------------------------------------------

def test_simulator(c, world, sts):
    w = world
    b, _ = iam_identity(c, w, sts, role="editor", project_id=w["pid"])
    p = policy(c, w, "Hours", {"Sid": "NoDeletesAfterHours", "Effect": "Deny", "Action": "strata:Delete*",
                               "Resource": "*", "Condition": {"DateGreaterThan": {"aws:CurrentTime": "2026-01-01T18:00:00Z"}}})
    attach(c, w, p, "binding", b["id"])
    sim = lambda **kw: iam(c, w, "/simulate", "POST", {"principal_type": "binding", "principal_id": b["id"], **kw})
    r = sim(action="strata:UpdateProject", resource=parn(w, w["pid"]).replace("*", "us-east-1", 1)).json()
    assert r["decision"] == "Allow" and r["deciding_statement"]["policy"] == "StrataDeveloperAccess"
    r = sim(action="strata:DeleteProject", resource=f"arn:strata:x:{w['oid']}:project/{w['pid']}",
            context={"aws:CurrentTime": "2026-06-01T20:00:00Z"}).json()
    assert r["decision"] == "Deny" and r["deciding_statement"]["sid"] == "NoDeletesAfterHours"
    r = sim(action="strata:GetProject", resource=f"arn:strata:x:{w['oid']}:project/{w['pid2']}").json()
    assert r["decision"] == "Deny" and r["reason"] == "no-identity-allow"
    # A draft policy, tried before saving.
    r = sim(action="strata:GetProject", resource=f"arn:strata:x:{w['oid']}:project/{w['pid2']}",
            draft={"Version": "2012-10-17", "Statement": [{"Sid": "Try", "Effect": "Allow", "Action": "strata:GetProject",
                                                           "Resource": "*"}]}).json()
    assert r["decision"] == "Allow" and r["deciding_statement"]["sid"] == "Try"
    # Another organization's resources can't be simulated.
    assert sim(action="strata:GetProject", resource="arn:strata:x:tnt_other:project/p").status_code == 422
    # The owner, as a member; the MFA example.
    g = policy(c, w, "Mfa", {"Effect": "Deny", "Action": "strata:RevealKeys", "Resource": "*",
                             "Condition": {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}}})
    attach(c, w, g, "org", w["oid"], "guardrail")
    r = iam(c, w, "/simulate", "POST", {"principal_type": "member", "principal_id": w["me"], "action": "strata:RevealKeys",
                                        "resource": f"arn:strata:x:{w['oid']}:project/{w['pid']}",
                                        "context": {"aws:MultiFactorAuthPresent": "true"}}).json()
    assert r["decision"] == "Deny" and r["reason"] == "guardrail-implicit-deny"   # the guardrail allows nothing else


# ---- agents (MCP), the terminal, the assistant, OAuth apps ---------------------------------------------------------

def _mcp(c, pid, tok, method, params=None):
    return c.post(f"/p/{pid}/mcp", json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
                  headers=bearer(tok))


def test_agent_token_policies_cap_mcp_tools(c, app, world):
    w = world
    a = c.post(f"/strata/v1/projects/{w['pid']}/agents", json={"name": "cursor"}, headers=w["h"]).json()
    p = policy(c, w, "NoSql", {"Sid": "NoSql", "Effect": "Deny", "Action": "strata:ExecuteSql", "Resource": "*"},
               {"Effect": "Allow", "Action": "strata:*", "Resource": "*"})
    attach(c, w, p, "agent", a["agent_id"])
    r = _mcp(c, w["pid"], a["token"], "tools/call", {"name": "execute_sql", "arguments": {"query": "select 1"}})
    res = r.json()["result"]
    assert res["isError"] and "strata:ExecuteSql is denied" in res["content"][0]["text"]
    with app.state.platform.sessions() as db:
        ev = db.scalars(select(AuditEvent).where(AuditEvent.decision == "deny", AuditEvent.action == "tool.execute_sql")).all()
        assert ev and ev[-1].policy == "iam:explicit-deny:NoSql/NoSql" and ev[-1].client == "mcp"


def test_guardrails_apply_to_agents_and_iam_identities_at_mcp(c, world, sts):
    w = world
    a = c.post(f"/strata/v1/projects/{w['pid']}/agents", json={"name": "cursor"}, headers=w["h"]).json()
    g = policy(c, w, "NoTables", {"Effect": "Allow", "NotAction": "strata:ListTables", "Resource": "*"})
    attach(c, w, g, "org", w["oid"], "guardrail")
    r = _mcp(c, w["pid"], a["token"], "tools/call", {"name": "list_tables", "arguments": {}})
    assert r.json()["result"]["isError"] and "guardrails" in r.json()["result"]["content"][0]["text"]
    # An AWS IAM sign-in's token works at the MCP server, under the same rules.
    b, h = iam_identity(c, w, sts, role="viewer", project_id=w["pid"])
    tok = h["Authorization"][7:]
    r = _mcp(c, w["pid"], tok, "tools/list")
    names = {t["name"] for t in r.json()["result"]["tools"]}
    assert "execute_sql" in names and "apply_migration" not in names   # viewer: read-only tools
    r = _mcp(c, w["pid"], tok, "tools/call", {"name": "list_tables", "arguments": {}})
    assert r.json()["result"]["isError"]
    assert _mcp(c, w["pid2"], tok, "tools/list").status_code == 401     # not its project


@needs_pg
def test_allowed_mcp_calls_still_work_with_iam_in_force(c, world, sts):
    w = world
    a = c.post(f"/strata/v1/projects/{w['pid']}/agents", json={"name": "cursor"}, headers=w["h"]).json()
    p = policy(c, w, "ReadOnlySql", {"Effect": "Allow", "Action": ["strata:ExecuteSql", "strata:ListTables"], "Resource": "*"})
    attach(c, w, p, "agent", a["agent_id"])
    r = _mcp(c, w["pid"], a["token"], "tools/call", {"name": "execute_sql", "arguments": {"query": "select 1 as one"}})
    assert r.json()["result"]["isError"] is False, r.text
    r = _mcp(c, w["pid"], a["token"], "tools/call", {"name": "get_logs", "arguments": {}})
    res = r.json()["result"]
    assert res["isError"] and "the token's policy doesn't allow it" in res["content"][0]["text"]


def test_terminal_sql_and_opening_the_terminal(c, world):
    w = world
    g = policy(c, w, "NoSqlHere", {"Effect": "Allow", "NotAction": "strata:ExecuteSql", "Resource": "*"})
    attach(c, w, g, "org", w["oid"], "guardrail")
    r = c.post(f"/strata/v1/projects/{w['pid']}/terminal/exec", json={"line": "sql select 1", "state": {}}, headers=w["h"])
    assert r.status_code == 200, r.text
    text = "\n".join(e.get("text", "") for e in r.json()["events"] if e["type"] == "out")
    assert "strata:ExecuteSql is denied" in text
    g2 = policy(c, w, "NoTerminal", {"Effect": "Deny", "Action": "strata:UseTerminal", "Resource": "*"})
    attach(c, w, g2, "org", w["oid"], "guardrail")
    r = c.post(f"/strata/v1/projects/{w['pid']}/terminal/exec", json={"line": "help", "state": {}}, headers=w["h"])
    assert r.status_code == 403


def test_assistant_tool_calls_are_decided_by_iam(c, app, world):
    from tests.test_strata_ai import FakeClaude, Resp

    w = world
    g = policy(c, w, "NoTables", {"Effect": "Allow", "NotAction": "strata:ListTables", "Resource": "*"})
    attach(c, w, g, "org", w["oid"], "guardrail")
    app.state.platform.assistant_client = FakeClaude(
        Resp([{"type": "tool_use", "id": "t1", "name": "list_tables", "input": {}}], "tool_use"),
        Resp([{"type": "text", "text": "I can't see the tables."}], "end_turn"))
    r = c.post(f"/strata/v1/projects/{w['pid']}/assistant", json={"prompt": "what tables?"}, headers=w["h"])
    assert r.status_code == 200, r.text
    assert r.json()["steps"][0]["tool"] == "list_tables" and r.json()["steps"][0]["ok"] is False
    with app.state.platform.sessions() as db:
        assert db.scalars(select(AuditEvent).where(AuditEvent.action == "tool.list_tables",
                                                   AuditEvent.decision == "deny")).first() is not None


def test_oauth_app_caps_and_guardrails(c, app, world):
    from control_plane import errors

    w = world
    with app.state.platform.sessions() as db:
        proj = db.get(Project, w["pid"])
        db.expunge(proj)
    claims = {"client_id": "cli_abc", "scope": "openid profile", "sub": "u1"}
    E.oauth_cap(app.state.platform, proj, claims, "api")  # nothing in force: fine
    g = policy(c, w, "NoMcpForApps", {"Effect": "Allow", "Action": "strata:*", "Resource": "*"},
               {"Effect": "Deny", "Action": "strata:CallMcpServer", "Resource": "*",
                "Condition": {"StringEquals": {"strata:PrincipalType": "oauth"}}})
    attach(c, w, g, "org", w["oid"], "guardrail")
    E.oauth_cap(app.state.platform, proj, claims, "api")
    with pytest.raises(errors.Unauthorized):
        E.oauth_cap(app.state.platform, proj, claims, "mcp")


# ---- every check maps to an action -----------------------------------------------------------------------------

AUTHZ_FUNCS = {"authorize", "require_tenant_admin", "_project_for", "_project", "_op_for", "_proj",
               "require_production_scope", "_require_owner", "check", "iam_check", "_iam", "iam_check_member"}
FSTRING_VALUES = {  # every value the f-string action names take
    "f'{scope_type}.share'": {"workspace.share", "project.share"},
    "f'{scope_type}.unshare'": {"workspace.unshare", "project.unshare"},
    "f'resource.{action}'": {"resource.suspend", "resource.resume", "resource.rotate_credentials"},
    "f'alert.{body.action}'": {"alert.acknowledge", "alert.assign", "alert.resolve"},
}


def _checks_in_code() -> tuple[set, list]:
    found, unknown = set(), []
    root = pathlib.Path(__file__).resolve().parents[1] / "control_plane"
    for p in root.rglob("*.py"):
        tree = ast.parse(p.read_text())
        for n in ast.walk(tree):
            if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "action" for t in n.targets):
                for s in ast.walk(n.value):
                    if isinstance(s, ast.Constant) and isinstance(s.value, str) and re.fullmatch(r"[a-z_]+(\.[a-z_]+)+", s.value):
                        found.add(s.value)
            if not isinstance(n, ast.Call):
                continue
            f = n.func
            name = f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", None)
            if name not in AUTHZ_FUNCS:
                continue
            for a in list(n.args) + [k.value for k in n.keywords if k.arg == "action"]:
                for s in ast.walk(a):
                    if isinstance(s, ast.Constant) and isinstance(s.value, str) and re.fullmatch(r"[a-z_]+(\.[a-z_]+)+", s.value):
                        found.add(s.value)
                if isinstance(a, ast.JoinedStr):
                    src = ast.unparse(a)
                    if src in FSTRING_VALUES:
                        found |= FSTRING_VALUES[src]
                    else:
                        unknown.append(f"{p}:{n.lineno} {src}")
    return found, unknown


def test_every_permission_check_maps_to_exactly_one_catalog_action():
    """Walks every call of the authorization functions in the code base (and the f-string ones'
    values): each action string must be in the catalog, so none is refused by accident and none
    can be allowed without a policy naming it."""
    found, unknown = _checks_in_code()
    assert not unknown, f"an f-string action needs its values listed here: {unknown}"
    assert len(found) > 80
    missing = sorted(a for a in found if C.for_check(a) is None)
    assert not missing, f"checks with no strata: action (add them to control_plane/iam/catalog.py): {missing}"


def test_every_mcp_and_assistant_tool_maps_to_an_action():
    from control_plane.strata import agents, assistant

    names = {s["name"] for s in agents.tool_specs("read_write", "on", [])} | {"tdmcp_anything", "teradata_query"}
    # Every tool: with Functions (and the dbt tools, always offered) too.
    names |= {t["name"] for t in assistant._anthropic_tools("on", [], functions=True)}
    assert {"list_functions", "invoke_function", "deploy_function", "get_function_logs", "dbt_trigger_run"} <= names
    missing = sorted(n for n in names if C.for_tool(n) is None)
    assert not missing, missing


def test_the_published_catalog_matches_the_code():
    doc = pathlib.Path(__file__).resolve().parents[1] / "docs" / "iam-actions.md"
    assert doc.read_text() == C.markdown(), "regenerate: python -m control_plane.iam.catalog > docs/iam-actions.md"


# ---- managed-policy parity: today's behaviour with IAM in force ----------------------------------------------------

def test_roles_decide_as_before_when_iam_is_in_force(c, app, world, sts):
    """With policies in force but none of them about a principal, every role decides exactly as
    without IAM (the role is the identity's managed policy)."""
    w = world
    b, h = iam_identity(c, w, sts, role="viewer", project_id=w["pid"])
    calls = [("GET", f"/v1/projects/{w['pid']}"), ("POST", f"/v1/projects/{w['pid']}:suspend"),
             ("GET", f"/v1/projects/{w['pid']}/resources"), ("GET", f"/strata/v1/projects/{w['pid']}/api"),
             ("DELETE", f"/v1/projects/{w['pid2']}"), ("GET", f"/v1/projects/{w['pid2']}"),
             ("GET", f"/v1/tenants/{w['oid']}/audit")]
    before = [c.request(m, u, headers=h).status_code for m, u in calls]
    owner_before = c.get(f"/v1/tenants/{w['oid']}/audit", headers=w["h"]).status_code
    # Put IAM in force with a policy on someone else.
    other = c.post(f"/v1/tenants/{w['oid']}/members", json={"email": "o@example.com", "name": "o"}, headers=w["h"]).json()
    p = policy(c, w, "Unrelated", {"Effect": "Deny", "Action": "strata:DeleteProject", "Resource": "*"})
    attach(c, w, p, "member", other["principal"]["id"])
    assert E.state(app.state.platform.sessions(), w["oid"])[1] is True
    after = [c.request(m, u, headers=h).status_code for m, u in calls]
    assert after == before, list(zip(calls, before, after))
    assert c.get(f"/v1/tenants/{w['oid']}/audit", headers=w["h"]).status_code == owner_before == 200


# ---- Part C: the AWS card --------------------------------------------------------------------------------------------

def test_cloudformation_template_takes_a_permissions_boundary():
    from control_plane.strata.aws import core

    t = core.template("arn:aws:iam::999988887777:role/strata-api", "strata-x", "prj_1", "shop", "readonly", None)
    assert t["Parameters"]["PermissionsBoundary"]["Default"] == ""
    assert t["Conditions"]["HasPermissionsBoundary"]
    pb = t["Resources"]["StrataAccessRole"]["Properties"]["PermissionsBoundary"]
    assert pb["Fn::If"][0] == "HasPermissionsBoundary" and pb["Fn::If"][2] == {"Ref": "AWS::NoValue"}
    pat = re.compile(t["Parameters"]["PermissionsBoundary"]["AllowedPattern"])
    assert pat.match("") and pat.match("arn:aws:iam::123456789012:policy/StrataBoundary")
    assert not pat.match("arn:aws:iam::123456789012:role/x")


def test_session_policy_is_validated_as_aws_iam_json(c, world):
    from control_plane import errors
    from control_plane.strata.iam.aws import validate_session_policy

    assert validate_session_policy(json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:List*"], "Resource": "arn:aws:s3:::b/*",
         "Condition": {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}}]})) == []
    for bad in ({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3 GetObject", "Resource": "*"}]},
                {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "bucket"}]},
                {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:*",
                                                         "Resource": "*"}]},
                {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*",
                                                         "Condition": {"Sometimes": {"aws:SourceIp": "x"}}}]},
                {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:*",
                                                         "Resource": "arn:aws:s3:::" + "b" * 2100}]}):
        with pytest.raises(errors.InvalidRequest):
            validate_session_policy(json.dumps(bad))
    r = c.post("/strata/v1/iam/validate-aws-session-policy", json={"document": '{"Statement": [}'}, headers=world["h"])
    assert r.json()["valid"] is False and r.json()["findings"][0]["line"] == 1
