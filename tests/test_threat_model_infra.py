"""Threat model: infrastructure, deployment and CI (TM-INFRA-*, docs/threat-model.md).

Offline checks of the Terraform, the Helm chart, the workflows and the outbound guard that the
deployment relies on. Terraform and the workflows are read as text (no terraform or hcl2 needed);
the chart is rendered with `helm template` when helm is installed, and read as text otherwise.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TF = ROOT / "deploy/aws/terraform"
CHART = ROOT / "deploy/helm/control-plane"
WORKFLOWS = ROOT / ".github/workflows"


def _blocks(text: str, kind: str, type_: str) -> dict[str, str]:
    """{name: body} of every `<kind> "<type_>" "<name>" { ... }` (braces matched, strings skipped)."""
    out = {}
    for m in re.finditer(rf'^{kind}\s+"{re.escape(type_)}"\s+"([^"]+)"\s*\{{', text, re.M):
        depth, i, in_str = 1, m.end(), False
        while depth and i < len(text):
            ch = text[i]
            if in_str:
                if ch == "\\":
                    i += 1
                elif ch == '"':
                    in_str = False
            elif ch == '"':
                in_str = True
            elif ch == "#":
                i = text.find("\n", i)
                if i < 0:
                    break
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            i += 1
        out[m.group(1)] = text[m.end():i - 1]
    return out


def _tf(path: str) -> str:
    return (TF / path).read_text()


# ---- TM-INFRA-1: WAF logs hold no credentials ---------------------------------------------------

def test_tm_infra_1_waf_logs_redact_credentials_and_query_strings():
    """WAF's full logs (enable_waf_logging) record every request header and the query string:
    bearer tokens, `apikey`, session cookies and emailed confirmation links (`?token=`) would sit in
    CloudWatch Logs for 14 days, readable by anyone with logs:GetLogEvents in the account."""
    body = _blocks(_tf("staging/cloudfront.tf"), "resource", "aws_wafv2_web_acl_logging_configuration")["public"]
    redacted = re.findall(r"redacted_fields\s*\{(.*?)\n  \}", body, re.S)
    headers = {h.lower() for r in redacted for h in re.findall(r'single_header\s*\{\s*name\s*=\s*"([^"]+)"', r)}
    assert {"authorization", "cookie", "apikey"} <= headers, headers
    assert any(re.search(r"query_string\s*\{\s*\}", r) for r in redacted)


# ---- TM-INFRA-2: every bucket private, encrypted, TLS only, no ACLs -------------------------------

@pytest.mark.parametrize("path", ["bootstrap/main.tf", "bootstrap/cloudtrail.tf", "modules/region/main.tf",
                                  "modules/region/flow_logs.tf", "staging/datasets.tf"])
def test_tm_infra_2_every_bucket_is_private_encrypted_tls_only_and_owner_enforced(path):
    """The Terraform state (every credential Terraform generated, in plain text) and the engine's
    WAL archive and base backups (every tenant's data) had no bucket policy refusing plain HTTP, and
    the backups bucket still honoured ACLs. The log buckets (CloudTrail, flow logs) follow the same
    rules; a bucket made with `count` is referred to as `[0]`."""
    text = _tf(path)
    buckets = _blocks(text, "resource", "aws_s3_bucket")
    assert buckets, path
    docs = _blocks(text, "data", "aws_iam_policy_document")
    for name in buckets:
        ix = "[0]" if f"aws_s3_bucket.{name}[0]." in text else ""
        ref = f"aws_s3_bucket.{name}{ix}.id"
        for kind in ("aws_s3_bucket_public_access_block", "aws_s3_bucket_server_side_encryption_configuration",
                     "aws_s3_bucket_ownership_controls", "aws_s3_bucket_policy"):
            assert any(ref in b for b in _blocks(text, "resource", kind).values()), (path, name, kind)
        pab = next(b for b in _blocks(text, "resource", "aws_s3_bucket_public_access_block").values() if ref in b)
        for flag in ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"):
            assert re.search(rf"{flag}\s*=\s*true", pab), (path, name, flag)
        own = next(b for b in _blocks(text, "resource", "aws_s3_bucket_ownership_controls").values() if ref in b)
        assert '"BucketOwnerEnforced"' in own
        pol = next(b for b in _blocks(text, "resource", "aws_s3_bucket_policy").values() if ref in b)
        doc = docs[re.search(r"data\.aws_iam_policy_document\.([A-Za-z0-9_]+)(?:\[0\])?\.json", pol).group(1)]
        assert re.search(r'effect\s*=\s*"Deny"', doc) and "aws:SecureTransport" in doc and '"false"' in doc
        assert f"aws_s3_bucket.{name}{ix}.arn" in doc and f"${{aws_s3_bucket.{name}{ix}.arn}}/*" in doc


# ---- TM-INFRA-3: workflows run only pinned code, and no event text in scripts ---------------------

def _uses():
    for wf in sorted(WORKFLOWS.glob("*.yml")):
        for n, line in enumerate(wf.read_text().splitlines(), 1):
            m = re.match(r"\s*(?:-\s*)?uses:\s*(\S+)", line)
            if m:
                yield wf.name, n, m.group(1)


def test_tm_infra_3_third_party_actions_are_pinned_by_commit():
    """Actions were referenced by moving tags (`@v4`): whoever controls a tag of
    aws-actions/configure-aws-credentials, azure/setup-helm or actions/checkout runs code in the
    staging jobs, which hold the deploy role (cluster admin on both EKS clusters, the credentials
    secret). A commit SHA can't be moved."""
    seen = list(_uses())
    assert seen
    for wf, n, ref in seen:
        if ref.startswith("./"):
            continue
        assert re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}", ref), f"{wf}:{n} {ref}"


def test_workflows_take_no_untrusted_event_text_into_scripts():
    """Guard: no pull_request_target, and no `${{ github.event.* }}` (titles, branch names, bodies)
    expanded into a shell script, except the base commit's SHA (hex)."""
    allowed = {"github.event.pull_request.base.sha"}
    for wf in sorted(WORKFLOWS.glob("*.yml")):
        text = wf.read_text()
        assert "pull_request_target" not in text and "workflow_run" not in text, wf.name
        for expr in re.findall(r"\$\{\{\s*([^}]*?)\s*\}\}", text):
            if "github.event." in expr or "github.head_ref" in expr:
                assert expr in allowed, (wf.name, expr)


def test_the_deploy_role_trusts_only_the_protected_environment():
    """Guard: GitHub's OIDC subject must be the staging environment of this repository exactly
    (no wildcard, so no pull request, fork or other branch gets AWS credentials)."""
    trust = _blocks(_tf("bootstrap/main.tf"), "data", "aws_iam_policy_document")["trust"]
    assert re.search(r'test\s*=\s*"StringEquals"\s*\n\s*variable\s*=\s*"token\.actions\.githubusercontent\.com:sub"', trust)
    assert "StringLike" not in trust and "*" not in trust
    subjects = re.search(r"github_subjects = concat\((.*?)\n  \)", _tf("bootstrap/main.tf"), re.S).group(1)
    assert subjects.count(":environment:${var.github_environment}") == 2 and "*" not in subjects


# ---- TM-INFRA-4: tenant-chosen URLs never reach the instance metadata service ---------------------

@pytest.mark.parametrize("url", [
    "http://169.254.169.254/latest/meta-data/", "http://169.254.170.23/v1/credentials",  # IMDS, EKS Pod Identity
    "http://[fd00:ec2::254]/latest/", "http://[fd00:ec2::23]/", "http://[::ffff:169.254.169.254]/",
    "http://169.254.0.1/", "http://[fe80::1]/", "http://100.100.100.200/latest/",
])
def test_tm_infra_4_private_mode_still_refuses_link_local_and_metadata(url):
    """AWS staging runs with CP_ALLOW_PRIVATE_WEBHOOKS=1 (its test Vault is in the cluster) while
    open to the internet: `outbound` then skipped every address check, so any signed-up tenant
    could aim an alert webhook, a telemetry collector (with headers of their choosing), an OIDC
    issuer or a key service at the node's instance metadata service or the EKS Pod Identity agent."""
    from control_plane.outbound import OutboundRefused, resolve

    with pytest.raises(OutboundRefused):
        resolve(url, allow_private=True)
    with pytest.raises(OutboundRefused):
        resolve(url.replace("http://", "https://"), allow_private=False)


@pytest.mark.parametrize("url", ["http://127.0.0.1:8200/", "http://10.0.0.5/hook", "http://[::1]/", "http://[fd12::1]/"])
def test_private_mode_still_allows_private_and_loopback(url):
    from control_plane.outbound import resolve

    resolve(url, allow_private=True)


# ---- TM-INFRA-6: on a public deployment, private addresses only for the hosts it names ------------

def test_tm_infra_6_private_mode_is_limited_to_the_named_hosts(monkeypatch):
    import socket

    from control_plane.outbound import OutboundRefused, resolve

    real = socket.getaddrinfo
    fake = {"vault.cp-testing.svc": "10.100.4.7", "prometheus.cp-monitoring.svc": "10.100.9.9"}

    def getaddrinfo(host, port, *a, **kw):
        if host.lower().rstrip(".") in fake:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (fake[host.lower().rstrip(".")], port))]
        return real(host, port, *a, **kw)

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    monkeypatch.setenv("CP_PRIVATE_HOSTS", "vault.cp-testing.svc")
    resolve("http://vault.cp-testing.svc:8200/v1/transit", allow_private=True)
    resolve("http://VAULT.cp-testing.svc.:8200/", allow_private=True)  # case and a trailing dot
    with pytest.raises(OutboundRefused):
        resolve("http://prometheus.cp-monitoring.svc:9090/api/v1/query", allow_private=True)
    with pytest.raises(OutboundRefused):
        resolve("http://127.0.0.1:8000/", allow_private=True)
    monkeypatch.delenv("CP_PRIVATE_HOSTS")
    resolve("http://prometheus.cp-monitoring.svc:9090/", allow_private=True)  # unset: local development


def test_tm_infra_6_staging_names_only_its_test_vault():
    text = (ROOT / "deploy/aws/values-staging.yaml").read_text()
    assert 'CP_ALLOW_PRIVATE_WEBHOOKS: "1"' in text
    assert "CP_PRIVATE_HOSTS: vault.cp-testing.svc\n" in text


# ---- TM-INFRA-5: the control plane's pods have no route to the metadata service -------------------

METADATA = {"169.254.169.254/32", "fd00:ec2::254/128"}


def _check_egress(policy: dict, cidrs=frozenset({"0.0.0.0/0"})) -> None:
    spec = policy["spec"]
    assert "Egress" in spec["policyTypes"], policy["metadata"]["name"]
    blocks = [p.get("ipBlock") for rule in spec.get("egress") or [] for p in rule.get("to") or []]
    assert blocks and all(b is None or b.get("cidr") in ("0.0.0.0/0", "::/0") for b in blocks)
    # Every rule that can reach outside the cluster excepts the metadata service; none is open-ended.
    assert all(rule.get("to") for rule in spec["egress"]), "an egress rule without `to` allows everything"
    for b in blocks:
        if b is not None:
            assert set(b.get("except") or []) & METADATA, b
    assert {b["cidr"] for b in blocks if b} == set(cidrs)


def test_tm_infra_5_chart_network_policies_deny_the_metadata_service_text():
    """The nodes allow IMDSv2 two hops away (the EKS module's default), so any process in an API
    or controller pod (a dbt run without namespaces, TM-DBT-1) could fetch the node role's
    credentials (ECR, the VPC CNI's ENI rights). The chart's NetworkPolicies were ingress only."""
    import yaml

    text = (CHART / "templates/networkpolicy.yaml").read_text()
    assert text.count("policyTypes: [Ingress, Egress]") == 2 and text.count('include "cp.egress"') == 2
    helpers = (CHART / "templates/_helpers.tpl").read_text()
    body = re.search(r'\{\{- define "cp.egress" -\}\}\n(.*?)\{\{- end -\}\}\n', helpers, re.S).group(1)
    # The IPv6 block is opt-in (networkPolicy.ipv6): render the template's two outcomes by hand.
    ipv6 = re.search(r'\{\{- if \.Values\.networkPolicy\.ipv6 \}\}\n(.*?)\{\{- end \}\}\n', body, re.S)
    assert ipv6, "the IPv6 ipBlock must be behind networkPolicy.ipv6"
    without = body.replace(ipv6.group(0), "")
    with_v6 = body.replace(ipv6.group(0), ipv6.group(1))
    for text_, cidrs in ((without, {"0.0.0.0/0"}), (with_v6, {"0.0.0.0/0", "::/0"})):
        _check_egress({"metadata": {"name": "egress"}, "spec": {"policyTypes": ["Egress"], "egress": yaml.safe_load(text_)}},
                      cidrs)


@pytest.mark.skipif(shutil.which("helm") is None, reason="helm is not installed")
@pytest.mark.parametrize("values,cidrs", [
    (["-f", "deploy/aws/values-staging.yaml"], {"0.0.0.0/0"}),
    (["-f", "deploy/helm/control-plane/values-kind.yaml"], {"0.0.0.0/0"}),
    (["-f", "deploy/aws/values-staging.yaml", "--set", "networkPolicy.ipv6=true"], {"0.0.0.0/0", "::/0"}),
])
def test_tm_infra_5_chart_network_policies_deny_the_metadata_service_rendered(values, cidrs):
    import yaml

    out = subprocess.run(["helm", "template", "cp", str(CHART), *values,
                          "--set-string", "secrets.values.CP_MASTER_KEY=x"],
                         cwd=ROOT, check=True, capture_output=True, text=True).stdout
    pols = {d["metadata"]["name"]: d for d in yaml.safe_load_all(out) if d and d["kind"] == "NetworkPolicy"}
    assert {"cp-control-plane-api", "cp-control-plane-controller"} <= set(pols)
    for name in ("cp-control-plane-api", "cp-control-plane-controller"):
        _check_egress(pols[name], cidrs)


def test_staging_network_policies_have_no_ipv6_block_on_an_ipv4_cluster():
    """Staging's EKS clusters are IPv4 only. An IPv6 ipBlock there made the VPC CNI's network policy
    agent fail every map update ("egress map write: unable to update map: invalid argument"), so no
    new API or controller pod could start (FailedCreatePodSandbox) after the first deploy."""
    assert "ipv6: false" in (CHART / "values.yaml").read_text()
    staging = (ROOT / "deploy/aws/values-staging.yaml").read_text()
    assert "ipv6: true" not in staging
    tf = "\n".join(p.read_text() for p in (ROOT / "deploy/aws/terraform").rglob("*.tf"))
    assert "ip_family" not in tf or 'ip_family = "ipv4"' in tf


def test_every_tm_infra_row_names_tests_that_exist():
    """Each TM-INFRA row of docs/threat-model.md names its regression tests, and they exist."""
    doc = (ROOT / "docs/threat-model.md").read_text()
    rows = re.findall(r"^\| (TM-INFRA-\d+) \|.*$", doc, re.M)
    assert len(rows) == 15, rows
    defined = set()
    for f in (ROOT / "tests").glob("test_*.py"):
        defined |= set(re.findall(r"^def (test_\w+)", f.read_text(), re.M))
    for line in re.findall(r"^\| TM-INFRA-\d+ \|.*$", doc, re.M):
        named = re.findall(r"`(test_\w+?)\*?`", line)
        assert named, line[:40]
        for t in named:
            assert t in defined or any(d.startswith(t) for d in defined), (line[:14], t)
