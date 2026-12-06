"""Bug hunt 3, infrastructure and best practice (BH3-INFRA-*, docs/threat-model.md).

Each test failed against the code before its fix. Terraform is read as text (no terraform or hcl2
needed), with the brace-matching reader of tests/test_threat_model_infra.py.
"""
from __future__ import annotations

import dataclasses
import hashlib
import logging
import re
import secrets
import threading
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from control_plane import clock, create_app
from control_plane.config import Settings
from tests.test_strata import account, needs_pg, project, sapp, sc  # noqa: F401  (fixtures)
from tests.test_threat_model_infra import TF as TF_ROOT
from tests.test_threat_model_infra import _blocks, _tf


# ---- BH3-INFRA-1: the console sign-in binding cookie behind a TLS-terminating proxy -------------------

def _social_app(settings, public_url):
    return create_app(dataclasses.replace(settings, public_url=public_url,
                                          google_client_id="console.apps.googleusercontent.com",
                                          google_client_secret="x", github_client_id="gh-client",
                                          github_client_secret="y"))


def _binding(r, kind):
    found = [h for h in r.headers.get_list("set-cookie") if f"strata-signin-{kind}=" in h]
    assert found, r.headers.get_list("set-cookie")
    name = found[0].split("=", 1)[0]
    return name, [a.strip().lower() for a in found[0].split(";")[1:]]


@pytest.mark.parametrize("kind", ["google", "github"])
def test_bh3_infra_1_signin_binding_cookie_is_secure_and_host_prefixed_behind_the_load_balancer(settings, kind):
    """In EKS the pod is reached over plain http (the ALB, or CloudFront then the ALB, ends TLS):
    the cookie is decided from CP_PUBLIC_URL, as the OAuth server's and SAML's are."""
    with TestClient(_social_app(settings, "https://strata.example.com"), base_url="http://10.10.3.7:8080") as c:
        r = c.post(f"/strata/v1/{kind}/signin", headers={"X-Forwarded-Proto": "https"})
        assert r.status_code == 200, r.text
        name, attrs = _binding(r, kind)
        assert name == f"__Host-strata-signin-{kind}", (name, attrs)
        assert "secure" in attrs and "httponly" in attrs and "path=/" in attrs, attrs
        assert not any(a.startswith("domain=") for a in attrs), attrs  # __Host- forbids a Domain


def test_bh3_infra_1_local_http_without_a_public_url_keeps_a_plain_cookie(settings):
    """Local development over http (no CP_PUBLIC_URL): no prefix and no Secure, or the browser
    would drop the cookie and no sign-in could finish."""
    with TestClient(_social_app(settings, ""), base_url="http://localhost:8080") as c:
        name, attrs = _binding(c.post("/strata/v1/google/signin"), "google")
        assert name == "strata-signin-google" and "secure" not in attrs, (name, attrs)


def test_bh3_infra_1_set_and_check_agree_on_the_cookie_name(settings):
    """The callback looks the cookie up under the name the start set: a sign-in started behind the
    proxy finishes behind it (check_signin_binding finds the cookie, and clears it Secure)."""
    from starlette.requests import Request
    from starlette.responses import Response

    from control_plane.strata.accounts import bind_signin, check_signin_binding

    app = _social_app(settings, "https://strata.example.com")
    with TestClient(app):
        def req(cookie=""):
            scope = {"type": "http", "method": "GET", "scheme": "http", "path": "/", "query_string": b"",
                     "server": ("10.10.3.7", 8080), "headers": [(b"cookie", cookie.encode())] if cookie else [],
                     "app": app}
            return Request(scope)

        out = Response()
        bind_signin(req(), out, "google", "state-1", 600)
        name, value = out.headers["set-cookie"].split(";")[0].split("=", 1)
        assert name == "__Host-strata-signin-google"
        done = Response()
        check_signin_binding(req(f"{name}={value}"), done, "google", "state-1")  # no exception: same browser
        cleared = done.headers["set-cookie"].lower()
        assert cleared.startswith("__host-strata-signin-google=") and "secure" in cleared


def test_bh3_infra_1_no_cookie_is_decided_from_the_pods_own_scheme():
    """Every cookie setter decides Secure (and __Host-) from the public URL, never from
    request.url.scheme alone (http on the pod behind the load balancer)."""
    root = Path(__file__).resolve().parents[1] / "control_plane"
    bad = []
    for p in root.rglob("*.py"):
        text = p.read_text()
        for m in re.finditer(r"(set_cookie|delete_cookie)\((?:[^()]|\([^()]*\))*\)", text, re.S):
            if "url.scheme" in m.group(0):
                bad.append(f"{p.relative_to(root)}: {m.group(0)[:80]}")
    assert not bad, bad
    acc = (root / "strata/accounts.py").read_text()
    assert '"__Host-" if request.url.scheme' not in acc


# ---- BH3-INFRA-2: deleting an organization purges every project's Strata data -------------------------

def _run(app, rounds=40):
    for _ in range(rounds):
        app.state.controller.run_until_idle(200)
        clock.advance(2)


@pytest.fixture
def oapp(settings):
    app = create_app(dataclasses.replace(settings, strata_show_links=True, max_attempts=3, backoff_base=0))
    with TestClient(app) as c:
        yield app, c


def _org_with_project(app, c, email="dev@example.com", name="todo-app"):
    r = c.post("/strata/v1/signup", json={"email": email, "password": "correct horse"})
    link = r.json()["delivery"]["link"]
    r = c.post("/strata/v1/verify", json={"token": link.split("token=")[1], "password": "correct horse"})
    s = {"Authorization": f"Bearer {r.json()['session']}"}
    o = c.post("/strata/v1/orgs", json={"name": "Acme", "plan": "free", "audience": "Personal",
                                        "building": "AI assistant or agent"}, headers=s).json()
    t = c.post(f"/strata/v1/orgs/{o['id']}/token", headers=s).json()
    h = {"Authorization": f"Bearer {t['token']}"}
    _run(app, 5)
    r = c.post("/v1/projects", json={"workspace_id": t["workspace_id"], "name": name}, headers=h)
    assert r.status_code == 202, r.text
    pid = r.json()["project"]["id"] if "project" in r.json() else r.json()["operation"]["project_id"]
    _run(app)
    return o["id"], pid, h


def _seed(app, c, pid, h):
    """The project's API key (and its secret), a stored file and an alert rule."""
    from control_plane.models import AlertRule, Project

    assert c.get(f"/strata/v1/projects/{pid}/api", headers=h).status_code == 200
    d = Path(app.state.platform.settings.data_dir) / "strata" / pid / "storage"
    d.mkdir(parents=True, exist_ok=True)
    (d / "upload.bin").write_bytes(b"a customer's file")
    with app.state.platform.sessions() as db:
        tid = db.get(Project, pid).tenant_id
        db.add(AlertRule(tenant_id=tid, project_id=pid, name="slow", metric="p95_latency_ms", comparator=">",
                         threshold=500.0))
        db.commit()


def _leftovers(app, pid):
    from control_plane.models import AlertRule, Secret, StrataProjectKey

    files = Path(app.state.platform.settings.data_dir) / "strata" / pid
    with app.state.platform.sessions() as db:
        key = db.scalars(select(StrataProjectKey).where(StrataProjectKey.project_id == pid)).first()
        secrets_ = db.scalars(select(Secret).where(Secret.project_id == pid, Secret.deleted_at.is_(None),
                                                   Secret.name == "strata-jwt-secret")).all()
        rules = db.scalars(select(AlertRule).where(AlertRule.project_id == pid, AlertRule.deleted_at.is_(None))).all()
    return {"files": files.exists(), "api_key_row": key is not None, "live_rules": len(rules),
            "api_key_secret": bool(secrets_)}


GONE = {"files": False, "api_key_row": False, "live_rules": 0, "api_key_secret": False}


def test_bh3_infra_2_deleting_the_project_purges_its_strata_data(oapp):
    """The control: what deleting one project does, offboarding must do for each."""
    app, c = oapp
    _tid, pid, h = _org_with_project(app, c)
    _seed(app, c, pid, h)
    assert c.delete(f"/v1/projects/{pid}", headers=h).status_code == 202
    _run(app)
    assert _leftovers(app, pid) == GONE


def test_bh3_infra_2_offboarding_the_organization_purges_every_projects_strata_data(oapp):
    app, c = oapp
    tid, pid, h = _org_with_project(app, c)
    _seed(app, c, pid, h)
    before = _leftovers(app, pid)
    assert before["files"] and before["api_key_row"] and before["live_rules"] == 1, before
    r = c.post(f"/v1/tenants/{tid}:offboard", headers=h)
    assert r.status_code == 202, r.text
    _run(app)
    assert _leftovers(app, pid) == GONE


def test_bh3_infra_2_the_offboarding_step_is_safe_to_run_again(oapp):
    """A retried delete_projects step (or one that runs after a partial attempt) purges again
    harmlessly: purge and retire_project_rules are idempotent."""
    from control_plane.models import Project
    from control_plane.notify import retire_project_rules
    from control_plane.strata.dataplane import purge

    app, c = oapp
    tid, pid, h = _org_with_project(app, c)
    _seed(app, c, pid, h)
    assert c.post(f"/v1/tenants/{tid}:offboard", headers=h).status_code == 202
    _run(app)
    with app.state.platform.sessions() as db:
        proj = db.get(Project, pid)
        purge(db, app.state.platform, proj)
        assert retire_project_rules(db, pid) == 0
        db.commit()
    assert _leftovers(app, pid) == GONE


def test_bh3_infra_2_organizations_offboarded_before_the_fix_are_swept_once(oapp, monkeypatch, caplog):
    """An organization offboarded by the old code kept its projects' Strata data. The controller's
    one-time sweep (strata/dataplane.py:sweep_offboarded) finds and purges it, logs the counts,
    leaves live projects alone, and then stops looking."""
    import control_plane.notify as notify
    import control_plane.strata.dataplane as dataplane

    app, c = oapp
    tid, pid, h = _org_with_project(app, c)
    _seed(app, c, pid, h)
    _other_tid, live_pid, h2 = _org_with_project(app, c, email="other@example.com", name="keep-me")
    _seed(app, c, live_pid, h2)
    # The old offboarding: no purge, no rules retired.
    real_purge, real_retire = dataplane.purge, notify.retire_project_rules
    monkeypatch.setattr(dataplane, "purge", lambda db, platform, proj: None)
    monkeypatch.setattr(notify, "retire_project_rules", lambda db, project_id: 0)
    assert c.post(f"/v1/tenants/{tid}:offboard", headers=h).status_code == 202
    _run(app)
    assert _leftovers(app, pid)["files"] and _leftovers(app, pid)["api_key_row"]
    monkeypatch.setattr(dataplane, "purge", real_purge)
    monkeypatch.setattr(notify, "retire_project_rules", real_retire)

    with app.state.platform.sessions() as db:
        assert dataplane.offboarded_leftovers(db, app.state.platform) == [pid]
    ctl = app.state.controller
    ctl._offboard_sweep_pending = True  # a new controller process (the deploy of this fix)
    with caplog.at_level(logging.INFO, logger="control_plane.strata"):
        _run(app, 3)
    assert _leftovers(app, pid) == GONE
    assert "1 project(s) found, 1 purged, 0 failed" in caplog.text
    assert ctl._offboard_sweep_pending is False  # a pass found nothing left: it stops looking
    assert dataplane.sweep_offboarded(app.state.platform) == {"found": 0, "purged": 0, "failed": 0}
    live = _leftovers(app, live_pid)
    assert live["files"] and live["api_key_row"] and live["live_rules"] == 1, live


def test_bh3_infra_2_one_failing_project_does_not_stop_the_sweep(oapp, monkeypatch):
    import control_plane.strata.dataplane as dataplane

    app, c = oapp
    first = _org_with_project(app, c, email="a@example.com", name="one")
    second = _org_with_project(app, c, email="b@example.com", name="two")
    for tid, pid, h in (first, second):
        _seed(app, c, pid, h)
    real = dataplane.purge
    monkeypatch.setattr(dataplane, "purge", lambda db, platform, proj: None)
    for tid, _pid, h in (first, second):
        assert c.post(f"/v1/tenants/{tid}:offboard", headers=h).status_code == 202
    _run(app)
    broken = first[1]

    def flaky(db, platform, proj):
        if proj.id == broken:
            raise RuntimeError("simulated failure")
        return real(db, platform, proj)

    monkeypatch.setattr(dataplane, "purge", flaky)
    got = dataplane.sweep_offboarded(app.state.platform)
    assert got == {"found": 2, "purged": 1, "failed": 1}
    assert _leftovers(app, second[1])["api_key_row"] is False
    monkeypatch.setattr(dataplane, "purge", real)
    assert dataplane.sweep_offboarded(app.state.platform) == {"found": 1, "purged": 1, "failed": 0}
    assert _leftovers(app, broken)["files"] is False


# ---- BH3-INFRA-3: account-level security logging (CloudTrail, VPC flow logs; GuardDuty coded, off) -----

def _flat(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def _statement(doc: str, sid: str) -> str:
    found = [s for s in _inner(doc, "statement") if f'sid = "{sid}"' in _flat(s)]
    assert found, sid
    return _flat(found[0])


def test_bh3_infra_3_a_multi_region_trail_with_log_file_validation_and_its_own_key():
    """Nothing recorded the account's API calls: the deploy role's sessions, a leaked IRSA
    credential, reads of the credentials secret and KMS decrypts left no durable record."""
    text = _tf("bootstrap/cloudtrail.tf")
    trail = _flat(_blocks(text, "resource", "aws_cloudtrail")["account"])
    for setting in ("is_multi_region_trail = true", "enable_log_file_validation = true",
                    "include_global_service_events = true", "enable_logging = true",
                    "kms_key_id = aws_kms_key.cloudtrail[0].arn", "s3_bucket_name = aws_s3_bucket.cloudtrail[0].id"):
        assert setting in trail, setting
    # Management events only: no data events, as the threat model decided.
    sel = _flat(_inner(_blocks(text, "resource", "aws_cloudtrail")["account"], "event_selector")[0])
    assert 'include_management_events = true' in sel and 'read_write_type = "All"' in sel
    assert "data_resource" not in trail and "advanced_event_selector" not in trail
    # On by default; one variable turns it off where an AWS Organization trail already records the account.
    assert re.search(r'variable "enable_cloudtrail"\s*\{[^}]*default\s*=\s*true', text)
    assert "trail_on     = var.enable_cloudtrail" in text
    for kind in ("aws_cloudtrail", "aws_kms_key", "aws_kms_alias", "aws_s3_bucket", "aws_s3_bucket_policy",
                 "aws_s3_bucket_versioning", "aws_s3_bucket_lifecycle_configuration"):
        for name, body in _blocks(text, "resource", kind).items():
            assert re.search(r"count\s*=\s*local\.trail_on \? 1 : 0", body), (kind, name)
    # The key: rotated, and CloudTrail may use it only for this trail, as AWS documents.
    key = _flat(_blocks(text, "resource", "aws_kms_key")["cloudtrail"])
    assert "enable_key_rotation = true" in key and "data.aws_iam_policy_document.cloudtrail_key[0].json" in key
    doc = _blocks(text, "data", "aws_iam_policy_document")["cloudtrail_key"]
    enc = _statement(doc, "CloudTrailEncryptsLogs")
    assert '"kms:GenerateDataKey*"' in enc and '"cloudtrail.amazonaws.com"' in enc
    assert 'variable = "aws:SourceArn" values = [local.trail_arn]' in enc
    assert 'variable = "kms:EncryptionContext:aws:cloudtrail:arn"' in enc
    assert 'variable = "aws:SourceArn"' in _statement(doc, "CloudTrailDescribesKey")
    assert 'trail_arn    = "${local.arn}:cloudtrail:${var.region}:${local.account}:trail/${local.trail_name}"' in text
    # It lives in bootstrap: a staging destroy must not take the trail (and its record of the destroy).
    for f in (TF_ROOT / "staging").glob("*.tf"):
        assert 'resource "aws_cloudtrail"' not in f.read_text(), f.name
    for f in (TF_ROOT / "modules").rglob("*.tf"):
        assert 'resource "aws_cloudtrail"' not in f.read_text(), f.name


def test_bh3_infra_3_the_trail_bucket_keeps_every_log_until_the_lifecycle_rule_ages_it_out():
    text = _tf("bootstrap/cloudtrail.tf")
    bucket = _flat(_blocks(text, "resource", "aws_s3_bucket")["cloudtrail"])
    assert not re.search(r"force_destroy\s*=", bucket)
    assert 'status = "Enabled"' in _flat(_blocks(text, "resource", "aws_s3_bucket_versioning")["cloudtrail"])
    sse = _flat(_blocks(text, "resource", "aws_s3_bucket_server_side_encryption_configuration")["cloudtrail"])
    assert 'sse_algorithm = "aws:kms"' in sse and "kms_master_key_id = aws_kms_key.cloudtrail[0].arn" in sse
    life = _flat(_blocks(text, "resource", "aws_s3_bucket_lifecycle_configuration")["cloudtrail"])
    assert "days = var.cloudtrail_transition_days" in life and "days = var.cloudtrail_retention_days" in life
    assert re.search(r'variable "cloudtrail_transition_days"\s*\{[^}]*default\s*=\s*90', text)
    assert re.search(r'variable "cloudtrail_retention_days"\s*\{.*?default\s*=\s*365', text, re.S)
    assert "var.cloudtrail_retention_days > var.cloudtrail_transition_days" in text
    doc = _blocks(text, "data", "aws_iam_policy_document")["cloudtrail_bucket"]
    # Nobody, administrators included, deletes a log file or a version of one.
    deny = _statement(doc, "DenyLogDeletion")
    assert 'effect = "Deny"' in deny and '"s3:DeleteObject"' in deny and '"s3:DeleteObjectVersion"' in deny
    assert 'principals { type = "*" identifiers = ["*"] }' in deny and "condition" not in deny
    # The deploy role changes nothing about the bucket, the key or the trail.
    dep = _statement(doc, "DeployRoleLeavesTheBucketAlone")
    assert 'effect = "Deny"' in dep and "aws_iam_role.deployer.arn" in dep
    for action in ("s3:PutBucketPolicy", "s3:DeleteBucketPolicy", "s3:PutLifecycleConfiguration",
                   "s3:PutBucketVersioning", "s3:DeleteBucket"):
        assert f'"{action}"' in dep, action
    key_deny = _statement(_blocks(text, "data", "aws_iam_policy_document")["cloudtrail_key"], "DeployRoleLeavesTheKeyAlone")
    assert '"kms:ScheduleKeyDeletion"' in key_deny and '"kms:DisableKey"' in key_deny
    role = _statement(_blocks(_tf("bootstrap/main.tf"), "data", "aws_iam_policy_document")["deployer"],
                      "LeaveTheAuditTrailAlone")
    assert 'effect = "Deny"' in role
    for action in ("cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "cloudtrail:UpdateTrail", "cloudtrail:PutEventSelectors"):
        assert f'"{action}"' in role, action
    # CloudTrail writes only its own account's prefix, for this trail only.
    write = _statement(doc, "CloudTrailWrite")
    assert '"cloudtrail.amazonaws.com"' in write and "/AWSLogs/${local.account}/*" in write
    assert 'variable = "aws:SourceArn" values = [local.trail_arn]' in write
    assert 'variable = "aws:SourceArn" values = [local.trail_arn]' in _statement(doc, "CloudTrailAclCheck")


def test_bh3_infra_3_vpc_flow_logs_go_to_an_s3_bucket_in_each_region():
    main = _tf("modules/region/main.tf")
    vpc = _flat(re.search(r'^module "vpc" \{(.*?)\n\}', main, re.S | re.M).group(1))
    for setting in ("enable_flow_log = true", 'flow_log_destination_type = "s3"',
                    "flow_log_destination_arn = local.flow_logs_destination_arn", 'flow_log_traffic_type = "ALL"',
                    'flow_log_file_format = "parquet"', "flow_log_hive_compatible_partitions = true"):
        assert setting in vpc, setting
    assert "create_flow_log_cloudwatch" not in vpc  # an S3 flow log needs no log group or role
    assert 'version = "~> 5.21"' in vpc  # the module's version is not changed (Renovate PRs are on hold)
    text = _tf("modules/region/flow_logs.tf")
    # The destination is built from the bucket policy, so the flow log waits for it.
    assert "${aws_s3_bucket_policy.flow_logs.bucket}" in text
    assert 'status = "Enabled"' in _flat(_blocks(text, "resource", "aws_s3_bucket_versioning")["flow_logs"])
    life = _flat(_blocks(text, "resource", "aws_s3_bucket_lifecycle_configuration")["flow_logs"])
    assert "expiration { days = var.flow_log_retention_days }" in life
    sse = _flat(_blocks(text, "resource", "aws_s3_bucket_server_side_encryption_configuration")["flow_logs"])
    assert "kms_master_key_id = aws_kms_key.logs.arn" in sse
    assert "enable_key_rotation = true" in _flat(_blocks(text, "resource", "aws_kms_key")["logs"])
    doc = _blocks(text, "data", "aws_iam_policy_document")
    write = _statement(doc["flow_logs_bucket"], "AWSLogDeliveryWrite")
    assert '"delivery.logs.amazonaws.com"' in write and 'variable = "aws:SourceAccount"' in write
    assert 'variable = "aws:SourceAccount"' in _statement(doc["logs_key"], "FlowLogDelivery")
    for path in ("modules/region/variables.tf", "staging/variables.tf"):
        assert re.search(r'variable "flow_log_retention_days"\s*\{.*?default\s*=\s*90\n', _tf(path), re.S), path
    assert _tf("staging/main.tf").count("flow_log_retention_days = var.flow_log_retention_days") == 2


def test_bh3_infra_3_guardduty_is_coded_for_both_regions_and_off_by_default():
    staging_vars = _tf("staging/variables.tf")
    assert re.search(r'variable "enable_guardduty"\s*\{.*?default\s*=\s*false\n', staging_vars, re.S)
    assert re.search(r'variable "enable_guardduty"\s*\{.*?default\s*=\s*false\n', _tf("modules/region/variables.tf"), re.S)
    main = _tf("staging/main.tf")
    assert main.count("enable_guardduty        = var.enable_guardduty") == 2  # the primary and the recovery region
    assert main.count("guardduty_alert_email   = var.alert_email") == 2  # the uptime alarm's address
    text = _tf("modules/region/guardduty.tf")
    assert "guardduty_on     = var.enable_guardduty" in text
    assert 'guardduty_alerts = var.enable_guardduty && var.guardduty_alert_email != ""' in text
    # Every GuardDuty resource is counted on the switch: off, the plan creates none.
    resources = re.findall(r'^resource "(aws_[a-z0-9_]+)" "([a-z0-9_]+)"', text, re.M)
    assert len(resources) >= 10, resources
    for kind, name in resources:
        body = _blocks(text, "resource", kind)[name]
        assert re.search(r"count\s*=\s*local\.guardduty_(on|alerts) \? 1 : 0", body), (kind, name)
    for name, body in _blocks(text, "data", "aws_iam_policy_document").items():
        assert re.search(r"count\s*=\s*local\.guardduty_alerts \? 1 : 0", body), name
    # ... and nothing GuardDuty-related lives elsewhere, ungated.
    for f in TF_ROOT.rglob("*.tf"):
        if f.name != "guardduty.tf":
            assert not re.search(r'resource "aws_guardduty_', f.read_text()), f
    keyed = _blocks(_tf("modules/region/flow_logs.tf"), "data", "aws_iam_policy_document")["logs_key"]
    assert "for_each = local.guardduty_alerts ? [1] : []" in keyed
    # The current way: one aws_guardduty_detector_feature per protection, no deprecated datasources.
    assert "datasources" not in _blocks(text, "resource", "aws_guardduty_detector")["this"]
    features = {re.search(r'name\s*=\s*"([A-Z0-9_]+)"', b).group(1): _flat(b)
                for b in _blocks(text, "resource", "aws_guardduty_detector_feature").values()}
    assert set(features) == {"EKS_AUDIT_LOGS", "RUNTIME_MONITORING", "S3_DATA_EVENTS", "RDS_LOGIN_EVENTS"}
    assert all('status = "ENABLED"' in b for b in features.values())
    assert 'additional_configuration { name = "EKS_ADDON_MANAGEMENT" status = "ENABLED" }' in features["RUNTIME_MONITORING"]
    # Findings by email, as the uptime alarm: SNS, encrypted, published only by this rule.
    topic = _flat(_blocks(text, "resource", "aws_sns_topic")["guardduty"])
    assert "kms_master_key_id = aws_kms_key.logs.arn" in topic
    assert 'protocol = "email"' in _flat(_blocks(text, "resource", "aws_sns_topic_subscription")["guardduty_email"])
    rule = _flat(_blocks(text, "resource", "aws_cloudwatch_event_rule")["guardduty"])
    assert 'source = ["aws.guardduty"]' in rule and '"GuardDuty Finding"' in rule
    pub = _flat(_blocks(text, "data", "aws_iam_policy_document")["guardduty_topic"])
    assert '"events.amazonaws.com"' in pub and "aws_cloudwatch_event_rule.guardduty[0].arn" in pub


def test_bh3_infra_3_is_decided_in_the_threat_model():
    doc = (Path(__file__).resolve().parents[1] / "docs/threat-model.md").read_text()
    rows = re.findall(r"^\| BH3-INFRA-3 \|.*$", doc, re.M)
    assert len(rows) == 1, rows
    assert "test_bh3_infra_3_" in rows[0]
    open_part = doc.split("### Open, needs decision", 1)[1].split("\n## ", 1)[0]
    assert "BH3-INFRA-3" not in open_part and "recovery_window_in_days = 0" not in open_part


# ---- The credentials secret can be restored for 7 days after a delete ---------------------------------

def test_the_credentials_secret_has_a_7_day_recovery_window_and_the_docs_say_how_to_recreate():
    """`recovery_window_in_days = 0` let a destroy, or anyone with secretsmanager:DeleteSecret,
    remove every generated credential (the master key among them) at once, for good."""
    secrets_ = {}
    for f in (TF_ROOT / "staging").glob("*.tf"):
        secrets_.update(_blocks(f.read_text(), "resource", "aws_secretsmanager_secret"))
    assert "control_plane" in secrets_
    for name, body in secrets_.items():
        assert re.search(r"recovery_window_in_days\s*=\s*7\b", body), name
    readme = (Path(__file__).resolve().parents[1] / "deploy/aws/README.md").read_text()
    teardown = readme.split("### Tear down", 1)[1]
    assert "restore-secret" in teardown and "--force-delete-without-recovery" in teardown
    shutdown = (Path(__file__).resolve().parents[1] / "deploy/aws/shutdown.sh").read_text()
    destroy = shutdown.split("\ndestroy() {", 1)[1]
    assert "restore-secret" in destroy and "--force-delete-without-recovery" in destroy


# ---- BH3-INFRA-5: the AWS-integration role never assumes roles in Strata's own account ----------------

def _inner(body: str, name: str) -> list[str]:
    """Bodies of the nested `name { ... }` blocks of a block body (braces matched)."""
    out = []
    for m in re.finditer(rf"^\s*{name}\s*\{{", body, re.M):
        depth, i = 1, m.end()
        while depth and i < len(body):
            depth += {"{": 1, "}": -1}.get(body[i], 0)
            i += 1
        out.append(body[m.end():i - 1])
    return out


def test_bh3_infra_5_the_api_role_can_not_assume_roles_in_the_platform_account():
    doc = _blocks(_tf("staging/aws_integration.tf"), "data", "aws_iam_policy_document")["api_aws"]
    denies = [s for s in _inner(doc, "statement") if re.search(r'effect\s*=\s*"Deny"', s)]
    assert denies, "no Deny statement in api_aws"
    d = denies[0]
    assert '"sts:AssumeRole"' in d and '"sts:TagSession"' in d
    assert re.search(r'resources\s*=\s*\["\*"\]', d)
    cond = _inner(d, "condition")
    assert cond and 'variable = "aws:ResourceAccount"' in re.sub(r"\s+", " ", cond[0])
    assert re.search(r'test\s*=\s*"StringEquals"', cond[0])
    assert "data.aws_caller_identity.current.account_id" in cond[0]
    # The allow still names only StrataAccess-* roles.
    allows = [s for s in _inner(doc, "statement") if s not in denies]
    assert len(allows) == 1 and "role/StrataAccess-*" in allows[0]


# ---- BH3-INFRA-6: the store logs connections and exports its log --------------------------------------

def test_bh3_infra_6_connections_are_logged_and_the_postgres_log_is_exported():
    main = _tf("modules/region/main.tf")
    pg = _blocks(main, "resource", "aws_db_parameter_group")["this"]
    params = {}
    for p in _inner(pg, "parameter"):
        name = re.search(r'name\s*=\s*"([^"]+)"', p).group(1)
        params[name] = re.search(r'value\s*=\s*"([^"]+)"', p).group(1)
    assert params.get("log_connections") == "1" and params.get("log_disconnections") == "1", params
    assert params.get("rds.force_ssl") == "1"
    store = _blocks(main, "resource", "aws_db_instance")["store"]
    assert re.search(r'enabled_cloudwatch_logs_exports\s*=\s*\["postgresql"\]', store)
    assert re.search(r"depends_on\s*=\s*\[aws_cloudwatch_log_group\.db\]", store)
    group = _blocks(main, "resource", "aws_cloudwatch_log_group")["db"]
    assert '"/aws/rds/instance/${var.name}-store/postgresql"' in group  # the name RDS writes to
    assert re.search(r"retention_in_days\s*=\s*var\.db_log_retention_days", group)
    variables = _tf("modules/region/variables.tf")
    assert re.search(r'variable "db_log_retention_days"\s*\{[^}]*default\s*=\s*\d+', variables)


# ---- BH3-INFRA-7: scrypt at OWASP's cost, older hashes upgraded on sign-in -----------------------------

def _old_hash(password: str, n: int = 2 ** 14) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=n, r=8, p=1, dklen=32)
    return f"scrypt${n}$8$1${salt.hex()}${digest.hex()}"


@pytest.mark.production_password_cost
def test_bh3_infra_7_new_password_hashes_use_at_least_owasp_scrypt_cost():
    from control_plane.strata import tokens

    stored = tokens.hash_password("correct horse battery staple")
    _, n, r, p, _salt, _digest = stored.split("$")
    assert int(n) >= 2 ** 17 and int(r) >= 8 and int(p) >= 1, (n, r, p)
    assert tokens.check_password("correct horse battery staple", stored)  # maxmem fits 128 MiB
    assert not tokens.check_password("wrong", stored)
    assert not tokens.needs_rehash(stored)


@pytest.mark.production_password_cost
def test_bh3_infra_7_old_hashes_still_verify_and_are_recognized_for_upgrade():
    from control_plane.strata import tokens

    old = _old_hash("pw-long-enough")
    assert tokens.check_password("pw-long-enough", old) and not tokens.check_password("nope", old)
    assert tokens.needs_rehash(old)
    # Accounts without a password (social or phone sign-in) are never "upgraded" to one.
    for marker in ("google$", "github$", "oauth$", "phone$", "", None):
        assert not tokens.needs_rehash(marker) and not tokens.check_password("x", marker)


@pytest.mark.production_password_cost
def test_bh3_infra_7_a_stored_hash_cannot_make_the_process_allocate_gigabytes():
    """An end user's hash sits in the project's own database, which its owner can write."""
    from control_plane.strata import tokens

    huge = f"scrypt${2 ** 24}$8$1${'00' * 16}${'00' * 32}"
    assert tokens.check_password("x", huge) is False


@pytest.mark.production_password_cost
def test_bh3_infra_7_hashes_run_one_at_a_time_and_waiters_get_429(monkeypatch):
    """At 128 MiB a hash, an API process's 40 threadpool threads must not all hash at once."""
    from control_plane import errors
    from control_plane.strata import tokens

    assert tokens.HASH_CONCURRENCY == 1
    monkeypatch.setattr(tokens, "HASH_WAIT_S", 0.05)
    assert tokens._slots.acquire(timeout=1)
    try:
        with pytest.raises(errors.Throttled):
            tokens.hash_password("pw")
    finally:
        tokens._slots.release()
    peak, running, lock = [0], [0], threading.Lock()
    real = hashlib.scrypt

    def counting(*a, **kw):
        with lock:
            running[0] += 1
            peak[0] = max(peak[0], running[0])
        try:
            return real(*a, **kw)
        finally:
            with lock:
                running[0] -= 1

    monkeypatch.setattr(tokens, "HASH_WAIT_S", 30.0)
    monkeypatch.setattr(tokens.hashlib, "scrypt", counting)
    threads = [threading.Thread(target=tokens.hash_password, args=("pw",)) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert peak[0] == 1


@pytest.mark.production_password_cost
def test_bh3_infra_7_console_sign_in_upgrades_an_old_hash(sc, sapp):
    from control_plane.models import StrataAccount
    from control_plane.strata import tokens

    account(sc, "old@example.com", "pw-long-enough")
    with sapp.state.platform.sessions() as db:
        acc = db.scalars(select(StrataAccount).where(StrataAccount.email == "old@example.com")).one()
        acc.password_hash = _old_hash("pw-long-enough")
        db.commit()
    assert sc.post("/strata/v1/signin", json={"email": "old@example.com", "password": "wrong-one"}).status_code == 401
    with sapp.state.platform.sessions() as db:
        stored = db.scalars(select(StrataAccount.password_hash).where(StrataAccount.email == "old@example.com")).one()
    assert stored.split("$")[1] == str(2 ** 14)  # a wrong password changes nothing
    r = sc.post("/strata/v1/signin", json={"email": "old@example.com", "password": "pw-long-enough"})
    assert r.status_code == 200, r.text
    with sapp.state.platform.sessions() as db:
        stored = db.scalars(select(StrataAccount.password_hash).where(StrataAccount.email == "old@example.com")).one()
    assert stored.split("$")[1] == str(2 ** 17) and not tokens.needs_rehash(stored)
    assert sc.post("/strata/v1/signin", json={"email": "old@example.com", "password": "pw-long-enough"}
                   ).status_code == 200


@needs_pg
@pytest.mark.production_password_cost
def test_bh3_infra_7_end_user_sign_in_upgrades_an_old_hash(sc, project):
    from control_plane.strata import tokens

    base, anon, service = project["base"], project["anon"], project["service"]
    assert sc.post(f"{base}/auth/v1/signup", json={"email": "eu@example.com", "password": "secret123"},
                   headers=anon).status_code == 200
    old = _old_hash("secret123")

    def query(q):
        r = sc.post(f"{base}/pg/v1/query", json={"query": q}, headers=service)
        assert r.status_code == 200, r.text
        return r.json()

    query(f"update auth.users set encrypted_password = '{old}' where email = 'eu@example.com'")
    r = sc.post(f"{base}/auth/v1/token?grant_type=password", json={"email": "eu@example.com", "password": "secret123"},
                headers=anon)
    assert r.status_code == 200, r.text
    rows = query("select encrypted_password from auth.users where email = 'eu@example.com'")["rows"]
    stored = rows[0]["encrypted_password"] if isinstance(rows[0], dict) else rows[0][0]
    assert stored.split("$")[1] == str(2 ** 17) and not tokens.needs_rehash(stored)
    assert sc.post(f"{base}/auth/v1/token?grant_type=password", json={"email": "eu@example.com",
                                                                      "password": "secret123"},
                   headers=anon).status_code == 200


# ---- BH3-INFRA-8: Settings' repr shows no secret ------------------------------------------------------

SECRET_VALUES = {
    "admin_token": "ADMIN-SENTINEL-1",
    "master_key": "MASTER-SENTINEL-2",
    "database_url": "postgresql://cp:DBPW-SENTINEL-3@db:5432/cp",
    "mercury_admin_url": "postgresql://postgres:ENGINEPW-SENTINEL-4@engine:5432/postgres",
    "replica_url": "postgresql://cp:REPLICAPW-SENTINEL-5@db2:5432/cp",
    "directory_url": "postgresql://cp:DIRPW-SENTINEL-6@db2:5432/dir",
    "metrics_token": "METRICS-SENTINEL-7",
    "dataplane_token": "DATAPLANE-SENTINEL-8",
    "origin_secret": "ORIGIN-SENTINEL-9",
    "anthropic_api_key": "AI-SENTINEL-10",
    "github_client_secret": "GH-SENTINEL-11",
    "github_app_private_key": "GHKEY-SENTINEL-12",
    "github_webhook_secret": "GHHOOK-SENTINEL-13",
    "google_client_secret": "GOOGLE-SENTINEL-14",
    "vercel_client_secret": "VERCEL-SENTINEL-15",
    "strata_cache_url": "rediss://default:CACHEPW-SENTINEL-16@cache:6379",
    "strata_cache_password": "CACHE-SENTINEL-17",
    "valkey_url": "rediss://default:VALKEYPW-SENTINEL-18@valkey:6379",
    "valkey_token": "VALKEY-SENTINEL-19",
}


def test_bh3_infra_8_settings_repr_shows_no_secret():
    s = Settings(**SECRET_VALUES)
    text = repr(s) + str(s)
    leaked = sorted(k for k, v in SECRET_VALUES.items() if v in text)
    assert leaked == [], f"repr(Settings) prints: {leaked}"
    assert s.admin_token == "ADMIN-SENTINEL-1"  # still there to use


def test_bh3_infra_8_every_credential_or_url_field_is_hidden():
    """A new field named like a secret, or a URL that can carry a password, must be repr=False too.
    Public URLs and file paths are named here as the exceptions they are."""
    public = {"public_url", "github_oauth_url", "github_api_url", "mercury_public_address", "tls_cert_file",
              "tls_key_file", "strata_cache_ca", "aws_trust_principal_arn"}
    shown = [f.name for f in dataclasses.fields(Settings) if f.repr]
    risky = [n for n in shown if n not in public and not n.endswith("_s")  # durations (token_ttl_s)
             and re.search(r"(token|secret|password|private_key|master_key|api_key|_url$|_dsn$)", n)]
    assert risky == [], risky
