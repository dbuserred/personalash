"""The public edge on AWS staging (deploy/aws/edge.py, and deploy.sh's url and cloudfront commands
against fake aws and kubectl): the load balancer's annotations with and without CloudFront, with
and without certificates and a hostname; the public address deploy.sh gives CP_PUBLIC_URL; and
CloudFront's origin, pointed at the writer's load balancer with the secret header, idempotently.
"""
import copy
import importlib.util
import json
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("edge", ROOT / "deploy/aws/edge.py")
edge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(edge)

A = "alb.ingress.kubernetes.io/"
SECRET = "abcDEF0123456789abcDEF0123456789abcDEF0123456789"
LB = "k8s-cp-cpcontro-0123456789-1234567890.us-east-1.elb.amazonaws.com"
CERT1 = "arn:aws:acm:us-east-1:111122223333:certificate/one"
CERT2 = "arn:aws:acm:us-east-2:111122223333:certificate/two"


def config(cloudfront=True, lockdown=True, hostname="", aliases=(), certs=None, legacy_cert=None):
    c = {"environment": "staging",
         "ingress": {"cidrs": ["203.0.113.0/24"], "certificate_arn": legacy_cert or "",
                     "public_hostname": hostname},
         "regions": {"primary": {"region": "us-east-1", "cluster": "cp-staging-use1", "vpc_cidr": "10.10.0.0/16"},
                     "recovery": {"region": "us-east-2", "cluster": "cp-staging-use2", "vpc_cidr": "10.20.0.0/16"}},
         "cloudfront": {"enabled": False, "distribution_id": None, "domain_name": None, "aliases": [],
                        "lockdown": lockdown, "prefix_lists": {"primary": None, "recovery": None}}}
    if certs is not None:
        c["ingress"]["certificate_arns"] = certs
    if cloudfront:
        c["cloudfront"].update({"enabled": True, "distribution_id": "E2EXAMPLE", "domain_name": "d111.cloudfront.net",
                                "aliases": list(aliases), "origin_read_timeout": 60,
                                "prefix_lists": {"primary": "pl-3b927c52", "recovery": "pl-b6a144df"}})
    return c


def ann(c, slot="primary", secret=SECRET):
    v = edge.ingress_values(c, slot, secret)
    return v["ingress"]["annotations"], v


# ---- the load balancer's annotations --------------------------------------------------------------

def test_without_cloudfront_and_certificate_it_is_plain_http_from_the_allowed_cidrs():
    a, v = ann(config(cloudfront=False))
    assert a[A + "listen-ports"] == '[{"HTTP": 80}]'
    assert a[A + "inbound-cidrs"] == "203.0.113.0/24"
    assert not any(k.startswith(A + "conditions.") or k.startswith(A + "actions.") for k in a)
    assert "defaultAction" not in v["ingress"]
    assert v["config"]["CP_TRUSTED_PROXY_CIDRS"] == "10.10.0.0/16"


def test_without_cloudfront_a_certificate_gives_https_and_a_redirect():
    a, _ = ann(config(cloudfront=False, certs={"primary": CERT1, "recovery": CERT2}))
    assert a[A + "listen-ports"] == '[{"HTTP": 80}, {"HTTPS": 443}]'
    assert a[A + "certificate-arn"] == CERT1 and a[A + "ssl-redirect"] == "443"
    assert a[A + "ssl-policy"] == "ELBSecurityPolicy-TLS13-1-2-2021-06"
    # Certificates are regional: the recovery region's load balancer gets its own.
    a2, v2 = ann(config(cloudfront=False, certs={"primary": CERT1, "recovery": CERT2}), "recovery")
    assert a2[A + "certificate-arn"] == CERT2 and v2["config"]["CP_TRUSTED_PROXY_CIDRS"] == "10.20.0.0/16"
    # A deploy config from before per-region certificates still works.
    a3, _ = ann(config(cloudfront=False, legacy_cert=CERT1))
    assert a3[A + "certificate-arn"] == CERT1


def test_behind_cloudfront_only_cloudfront_with_the_secret_header_gets_through():
    a, v = ann(config())
    assert a[A + "listen-ports"] == '[{"HTTP": 80}]'  # one port: the prefix list is ~55 SG rules
    assert a[A + "security-group-prefix-lists"] == "pl-3b927c52"
    assert A + "inbound-cidrs" not in a  # else the controller would also open 0.0.0.0/0 or the cidrs
    assert A + "ssl-redirect" not in a and A + "certificate-arn" not in a
    cond = json.loads(a[A + "conditions.cp-control-plane"])
    assert cond == [{"field": "http-header",
                     "httpHeaderConfig": {"httpHeaderName": "X-Origin-Verify", "values": [SECRET]}}]
    deny = json.loads(a[A + "actions." + v["ingress"]["defaultAction"]])
    assert deny["type"] == "fixed-response" and deny["fixedResponseConfig"]["statusCode"] == "403"
    # Health checks reach the pods directly; no host rule that could fail them.
    assert a[A + "healthcheck-path"] == "/healthz" and "host" not in v["ingress"]
    assert ann(config(), "recovery")[0][A + "security-group-prefix-lists"] == "pl-b6a144df"


def test_behind_cloudfront_with_certificate_and_hostname_it_listens_on_https_only():
    c = config(hostname="strata.example.com", aliases=["strata.example.com"],
               certs={"primary": CERT1, "recovery": CERT2})
    a, _ = ann(c)
    assert a[A + "listen-ports"] == '[{"HTTPS": 443}]' and a[A + "certificate-arn"] == CERT1
    assert A + "ssl-redirect" not in a
    # A certificate without CloudFront serving the name: CloudFront can't check it, so HTTP.
    a, _ = ann(config(hostname="strata.example.com", certs={"primary": CERT1, "recovery": ""}))
    assert a[A + "listen-ports"] == '[{"HTTP": 80}]'
    # The recovery region without its own certificate: HTTP there.
    a, _ = ann(c, "recovery")
    assert a[A + "listen-ports"] == '[{"HTTPS": 443}]'
    c["ingress"]["certificate_arns"]["recovery"] = ""
    assert ann(c, "recovery")[0][A + "listen-ports"] == '[{"HTTP": 80}]'


def test_lockdown_refuses_without_a_usable_secret_or_prefix_list():
    with pytest.raises(SystemExit, match="CP_ORIGIN_SECRET"):
        edge.ingress_values(config(), "primary", "")
    with pytest.raises(SystemExit, match="letters and digits"):
        edge.ingress_values(config(), "primary", "abc*def")
    c = config()
    c["cloudfront"]["prefix_lists"]["primary"] = None
    with pytest.raises(SystemExit, match="prefix list"):
        edge.ingress_values(c, "primary", SECRET)


def test_lockdown_off_is_the_escape_hatch_but_never_redirects_cloudfront_into_a_loop():
    a, v = ann(config(lockdown=False, certs={"primary": CERT1, "recovery": ""}), secret="")
    assert a[A + "inbound-cidrs"] == "203.0.113.0/24" and "defaultAction" not in v["ingress"]
    assert a[A + "listen-ports"] == '[{"HTTP": 80}, {"HTTPS": 443}]'
    assert A + "ssl-redirect" not in a  # CloudFront comes in over HTTP here
    a, _ = ann(config(lockdown=False, hostname="s.example.com", aliases=["s.example.com"],
                      certs={"primary": CERT1, "recovery": ""}), secret="")
    assert a[A + "ssl-redirect"] == "443"  # CloudFront comes in over HTTPS


# ---- the public address (CP_PUBLIC_URL) -----------------------------------------------------------

@pytest.mark.parametrize("kw,slot,lb,want", [
    ({"cloudfront": False}, "primary", "", ""),
    ({"cloudfront": False}, "primary", LB, f"http://{LB}"),
    ({"cloudfront": False, "certs": {"primary": CERT1, "recovery": ""}}, "primary", LB, f"https://{LB}"),
    # The bug this fixes: a certificate for your domain, and the address was the ALB's own name.
    ({"cloudfront": False, "hostname": "strata.example.com", "certs": {"primary": CERT1, "recovery": ""}},
     "primary", LB, "https://strata.example.com"),
    # A hostname without any certificate isn't served: the load balancer's own address.
    ({"cloudfront": False, "hostname": "strata.example.com"}, "primary", LB, f"http://{LB}"),
    # CloudFront: its address, before the load balancer even exists.
    ({}, "primary", "", "https://d111.cloudfront.net"),
    ({}, "recovery", LB, "https://d111.cloudfront.net"),
    ({"hostname": "Strata.Example.com."}, "primary", LB, "https://d111.cloudfront.net"),
    ({"hostname": "strata.example.com", "aliases": ["strata.example.com"]}, "recovery", "",
     "https://strata.example.com"),
    # Lockdown: a CNAME straight to the load balancer can't work, whatever its certificate.
    ({"hostname": "strata.example.com", "certs": {"primary": CERT1, "recovery": ""}}, "primary", LB,
     "https://d111.cloudfront.net"),
    ({"lockdown": False, "hostname": "strata.example.com", "certs": {"primary": CERT1, "recovery": ""}},
     "primary", LB, "https://strata.example.com"),
])
def test_public_url(kw, slot, lb, want):
    assert edge.public_url(config(**kw), slot, lb) == want


# ---- CloudFront's origin --------------------------------------------------------------------------

DIST = {"ETag": "E1", "DistributionConfig": {
    "CallerReference": "terraform-1", "Comment": "cp-staging", "Enabled": True,
    "Origins": {"Quantity": 1, "Items": [{
        "Id": "alb", "DomainName": "origin-pending.example.com", "OriginPath": "",
        "CustomHeaders": {"Quantity": 0},
        "CustomOriginConfig": {"HTTPPort": 80, "HTTPSPort": 443, "OriginProtocolPolicy": "http-only",
                               "OriginSslProtocols": {"Quantity": 1, "Items": ["TLSv1.2"]},
                               "OriginReadTimeout": 60, "OriginKeepaliveTimeout": 60}}]},
    "DefaultCacheBehavior": {"TargetOriginId": "alb"}}}


def test_the_origin_is_pointed_at_the_load_balancer_with_the_secret_and_only_once():
    new, changed = edge.origin_update(DIST, config(), "primary", LB, SECRET)
    assert changed
    o = new["Origins"]["Items"][0]
    assert o["DomainName"] == LB and o["CustomOriginConfig"]["OriginProtocolPolicy"] == "http-only"
    assert o["CustomHeaders"] == {"Quantity": 1, "Items": [{"HeaderName": "X-Origin-Verify", "HeaderValue": SECRET}]}
    assert new["DefaultCacheBehavior"] == DIST["DistributionConfig"]["DefaultCacheBehavior"]  # nothing else
    assert "ETag" not in new
    again, changed = edge.origin_update({"ETag": "E2", "DistributionConfig": new}, config(), "primary", LB, SECRET)
    assert not changed and again == new


def test_the_origin_follows_the_writer_and_its_protocol():
    c = config(hostname="strata.example.com", aliases=["strata.example.com"], certs={"primary": CERT1, "recovery": ""})
    first, _ = edge.origin_update(DIST, c, "primary", LB, SECRET)
    assert first["Origins"]["Items"][0]["CustomOriginConfig"]["OriginProtocolPolicy"] == "https-only"
    other = LB.replace("us-east-1", "us-east-2")
    moved, changed = edge.origin_update({"DistributionConfig": first}, c, "recovery", other, SECRET)
    assert changed and moved["Origins"]["Items"][0]["DomainName"] == other
    assert moved["Origins"]["Items"][0]["CustomOriginConfig"]["OriginProtocolPolicy"] == "http-only"
    # A rotated secret replaces the old header rather than adding a second.
    rotated, changed = edge.origin_update({"DistributionConfig": moved}, c, "recovery", other, "new" + SECRET[3:])
    hs = rotated["Origins"]["Items"][0]["CustomHeaders"]
    assert changed and hs["Quantity"] == 1 and hs["Items"][0]["HeaderValue"].startswith("new")


def test_a_distribution_without_our_origin_is_refused():
    d = copy.deepcopy(DIST)
    d["DistributionConfig"]["Origins"]["Items"][0]["Id"] = "other"
    with pytest.raises(SystemExit, match="no origin"):
        edge.origin_update(d, config(), "primary", LB, SECRET)


def test_the_chart_can_give_the_ingress_a_default_action():
    t = (ROOT / "deploy/helm/control-plane/templates/ingress.yaml").read_text()
    assert "with .Values.ingress.defaultAction" in t and "defaultBackend:" in t and "use-annotation" in t


# ---- deploy.sh url and cloudfront, against fake aws and kubectl -----------------------------------

FAKE = r'''#!/usr/bin/env python3
import base64, json, os, sys
tool = os.path.basename(sys.argv[0])
a = sys.argv[1:]
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write(json.dumps([tool] + a) + "\n")
if tool == "aws":
    if a[:2] == ["ssm", "get-parameter"]:
        print(os.environ["FAKE_CONFIG"])
    elif a[:2] == ["cloudfront", "get-distribution-config"]:
        print(open(os.environ["FAKE_DIST"]).read())
    elif a[:2] == ["cloudfront", "update-distribution"]:
        path = a[a.index("--distribution-config") + 1][len("file://"):]
        sent = json.load(open(path))
        json.dump({"ETag": "E2", "DistributionConfig": sent}, open(os.environ["FAKE_DIST"], "w"))
elif tool == "kubectl":
    j = " ".join(a)
    if "get ingress" in j:
        print(os.environ.get("FAKE_LB", ""), end="")
    elif "get secret" in j and "CP_ORIGIN_SECRET" in j:
        print(base64.b64encode(os.environ["FAKE_SECRET"].encode()).decode(), end="")
'''


@pytest.fixture
def sh(tmp_path):
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    for tool in ("aws", "kubectl", "helm"):
        p = bin_ / tool
        p.write_text(FAKE)
        p.chmod(0o755)
    dist = tmp_path / "dist.json"
    dist.write_text(json.dumps(DIST))
    env = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}", "FAKE_LOG": str(tmp_path / "log"),
           "FAKE_DIST": str(dist), "FAKE_SECRET": SECRET, "FAKE_LB": LB,
           "FAKE_CONFIG": json.dumps(config())}
    env.pop("GITHUB_ACTIONS", None)

    def run(*args, **extra):
        r = subprocess.run(["bash", str(ROOT / "deploy/aws/deploy.sh"), *args], env={**env, **extra},
                           capture_output=True, text=True)
        log = [json.loads(x) for x in Path(env["FAKE_LOG"]).read_text().splitlines()] \
            if Path(env["FAKE_LOG"]).exists() else []
        return r, log
    run.dist = dist
    return run


def test_url_prints_the_https_address(sh):
    r, _ = sh("url")
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == "https://d111.cloudfront.net"
    r, _ = sh("url", FAKE_CONFIG=json.dumps(config(cloudfront=False)))
    assert r.stdout.strip() == f"http://{LB}"
    r, _ = sh("url", FAKE_CONFIG=json.dumps(config(cloudfront=False, hostname="strata.example.com",
                                                      certs={"primary": CERT1, "recovery": CERT2})))
    assert r.stdout.strip() == "https://strata.example.com"


def test_cloudfront_command_points_the_origin_once_and_keeps_the_secret_off_command_lines(sh):
    r, log = sh("cloudfront")
    assert r.returncode == 0, r.stderr
    updates = [c for c in log if c[:3] == ["aws", "cloudfront", "update-distribution"]]
    assert len(updates) == 1 and "--if-match" in updates[0] and updates[0][updates[0].index("--if-match") + 1] == "E1"
    assert not any(SECRET in " ".join(c) for c in log)
    origin = json.loads(sh.dist.read_text())["DistributionConfig"]["Origins"]["Items"][0]
    assert origin["DomainName"] == LB and origin["CustomHeaders"]["Items"][0]["HeaderValue"] == SECRET
    r, log = sh("cloudfront")
    assert r.returncode == 0 and "already sends traffic" in r.stdout
    assert len([c for c in log if c[:3] == ["aws", "cloudfront", "update-distribution"]]) == 1


def test_cloudfront_command_waits_for_a_load_balancer(sh):
    r, log = sh("cloudfront", FAKE_LB="")
    assert r.returncode == 0 and "no address yet" in r.stdout
    assert not any(c[:2] == ["aws", "cloudfront"] for c in log)


def test_ingress_values_from_deploy_sh_read_the_secret_from_the_cluster(tmp_path):
    """deploy.sh passes the secret in the environment, never as an argument."""
    src = (ROOT / "deploy/aws/deploy.sh").read_text()
    assert 'CP_ORIGIN_SECRET="$(origin_secret)" python3 "$HERE/edge.py" ingress-values' in src
    cfg = tmp_path / "c.json"
    cfg.write_text(json.dumps(config()))
    out = tmp_path / "v.json"
    subprocess.run(["python3", str(ROOT / "deploy/aws/edge.py"), "ingress-values", str(cfg), "primary", str(out)],
                   env={**os.environ, "CP_ORIGIN_SECRET": SECRET}, check=True)
    v = json.loads(out.read_text())
    assert SECRET in v["ingress"]["annotations"][A + "conditions.cp-control-plane"]
