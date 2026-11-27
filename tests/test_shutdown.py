"""deploy/aws/shutdown.sh against fake aws, kubectl, helm and terraform that record every call.

It checks that nothing is changed without a typed confirmation, and the order that keeps AWS
from orphaning billable resources: what Kubernetes made (load balancers, disks) goes before the
clusters Terraform deletes.
"""
import json
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "deploy/aws/shutdown.sh"
CONFIG = {"regions": {slot: {"region": region, "cluster": f"cp-staging-{short}"}
                      for slot, region, short in (("primary", "us-east-1", "use1"), ("recovery", "us-east-2", "use2"))},
          "cloudfront": {"enabled": True, "distribution_id": "E2EXAMPLE", "domain_name": "d111.cloudfront.net",
                         "waf": True}}

RECORDER = r'''#!/usr/bin/env python3
import json, os, sys
tool = os.path.basename(sys.argv[0])
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write(json.dumps([tool] + sys.argv[1:]) + "\n")
a = sys.argv[1:]
if tool == "aws":
    if a[:2] == ["ssm", "get-parameter"]:
        print(os.environ["FAKE_CONFIG"])
    elif a[:2] == ["eks", "list-nodegroups"]:
        print("default-abc")
    elif a[:2] == ["rds", "describe-db-instances"]:
        print("cp-staging-use1-store" if "us-east-1" in a else "cp-staging-use2-store")
    elif a[:2] == ["elbv2", "describe-load-balancers"] or a[:2] == ["ec2", "describe-volumes"]:
        print("")
    elif a[:2] in (["ec2", "describe-nat-gateways"], ["ec2", "describe-addresses"]):
        print("")
    elif a[:2] == ["elasticache", "describe-replication-groups"]:
        print(os.environ.get("FAKE_VALKEY", "1"))
    elif a[:2] == ["cloudfront", "get-distribution"]:
        print("Deployed")
    elif a[:2] == ["cloudfront", "list-distributions"]:
        print(os.environ.get("FAKE_CF_LEFT", "None"))
elif tool == "terraform" and "state" in a and "list" in a:
    print("module.primary.aws_s3_bucket.engine_backups\nmodule.primary.aws_eks_cluster.this\n"
          "module.recovery.aws_s3_bucket_versioning.engine_backups")
'''


@pytest.fixture
def env(tmp_path):
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    for tool in ("aws", "kubectl", "helm", "terraform"):
        p = bin_ / tool
        p.write_text(RECORDER)
        p.chmod(0o755)
    tf = tmp_path / "tf"
    (tf / ".terraform").mkdir(parents=True)
    return {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}", "FAKE_LOG": str(tmp_path / "log"),
            "FAKE_CONFIG": json.dumps(CONFIG), "CP_TF_DIR": str(tf)}


def run(env, *args, stdin=""):
    r = subprocess.run(["bash", str(SCRIPT), *args], env=env, input=stdin, capture_output=True, text=True)
    log = [json.loads(line) for line in Path(env["FAKE_LOG"]).read_text().splitlines()] \
        if Path(env["FAKE_LOG"]).exists() else []
    return r, log


def changes(log):
    """Calls that change something (everything that isn't a read)."""
    reads = ("get-parameter", "list-nodegroups", "describe-", "update-kubeconfig", "config use-context", "state list",
             "cloudfront get-distribution", "cloudfront list-distributions")
    return [c for c in log if not any(x in " ".join(c) for x in reads)]


def test_nothing_changes_without_the_typed_confirmation(env):
    for cmd in ("pause", "destroy"):
        r, log = run(env, cmd, stdin="yes\n")
        assert r.returncode != 0 and "nothing was changed" in r.stderr, (cmd, r.stderr)
        assert not changes(log), (cmd, changes(log))


def test_pause_deletes_the_load_balancers_before_scaling_nodes_to_zero(env):
    r, log = run(env, "pause", stdin="pause staging\n")
    assert r.returncode == 0, r.stderr
    calls = [" ".join(c) for c in changes(log)]
    ingress = [i for i, c in enumerate(calls) if c.startswith("kubectl delete ingress")]
    scale = [i for i, c in enumerate(calls) if "update-nodegroup-config" in c]
    assert len(ingress) == 2 and len(scale) == 2 and max(ingress[:1]) < min(scale)
    assert all("desiredSize=0" in calls[i] for i in scale)
    assert sum("rds stop-db-instance" in c for c in calls) == 2
    assert not any("terraform" in c for c in calls)


def test_destroy_removes_kubernetes_made_resources_then_terraform_keeping_backups(env):
    r, log = run(env, "destroy", "--keep-backups", stdin="destroy staging\n")
    assert r.returncode == 0, r.stderr
    calls = [" ".join(c) for c in changes(log)]

    def first(prefix):
        return next(i for i, c in enumerate(calls) if c.startswith(prefix))

    assert first("kubectl delete ingress") < first("helm uninstall cp") < first("kubectl delete pvc") \
        < first("terraform -chdir")
    tf = [c for c in calls if c.startswith("terraform")]
    kept = [c for c in tf if " state rm " in c]
    assert [c.split()[-1] for c in kept] == ["module.primary.aws_s3_bucket.engine_backups",
                                             "module.recovery.aws_s3_bucket_versioning.engine_backups"]
    destroy = [c for c in tf if " destroy " in c or c.endswith(" destroy -input=false")]
    assert len(destroy) == 1 and "-auto-approve" not in destroy[0]  # terraform asks too, without --yes
    assert max(calls.index(c) for c in kept) < calls.index(destroy[0])
    assert "nothing left behind" in r.stdout


def test_destroy_without_keep_backups_leaves_the_buckets_to_terraform(env):
    r, log = run(env, "destroy", "--yes")
    assert r.returncode == 0, r.stderr
    tf = [" ".join(c) for c in changes(log) if c[0] == "terraform"]
    assert not any(" state rm " in c for c in tf)
    assert any("-auto-approve" in c for c in tf)


def test_status_reads_only(env):
    r, log = run(env, "status")
    assert r.returncode == 0, r.stderr
    assert not changes(log) and "month" in r.stdout


def test_status_shows_cloudfront_and_counts_waf(env):
    r, _ = run(env, "status")
    assert "CloudFront E2EXAMPLE" in r.stdout and "Deployed" in r.stdout and "free tier" in r.stdout
    with_waf = float(r.stdout.rsplit("roughly $", 1)[1].split("/month")[0])
    env["FAKE_CONFIG"] = json.dumps({**CONFIG, "cloudfront": {**CONFIG["cloudfront"], "waf": False}})
    Path(env["FAKE_LOG"]).unlink()
    r, _ = run(env, "status")
    without = float(r.stdout.rsplit("roughly $", 1)[1].split("/month")[0])
    assert round(with_waf - without, 2) == 10  # $5 web ACL + $1 x 5 rules


def test_status_counts_the_valkey_caches(env):
    r, _ = run(env, "status")
    assert "Valkey caches (ElastiCache)" in r.stdout
    with_cache = float(r.stdout.rsplit("roughly $", 1)[1].split("/month")[0])
    env["FAKE_VALKEY"] = "0"
    Path(env["FAKE_LOG"]).unlink()
    r, _ = run(env, "status")
    without = float(r.stdout.rsplit("roughly $", 1)[1].split("/month")[0])
    assert round(with_cache - without, 2) == 18.6  # one cache.t4g.micro in each region


def test_pause_leaves_cloudfront_and_says_so(env):
    r, log = run(env, "pause", stdin="pause staging\n")
    assert r.returncode == 0, r.stderr
    assert not any(c[:2] == ["aws", "cloudfront"] for c in changes(log))
    assert "CloudFront stays" in r.stdout


def test_destroy_leaves_cloudfront_to_terraform_and_reports_one_left_behind(env):
    env["FAKE_CF_LEFT"] = "E2EXAMPLE"
    r, log = run(env, "destroy", "--yes")
    assert r.returncode == 0, r.stderr
    assert not any(c[:2] == ["aws", "cloudfront"] for c in changes(log))  # terraform destroy deletes it
    assert "15 minutes" in r.stdout
    assert "CloudFront distribution E2EXAMPLE is still there" in r.stderr


def test_pause_stops_the_mail_relay_and_destroy_removes_it_with_its_secrets(env):
    r, log = run(env, "pause", stdin="pause staging\n")
    assert r.returncode == 0, r.stderr
    calls = [" ".join(c) for c in changes(log)]
    scale = [c for c in calls if c.startswith("kubectl scale deployment")]
    assert len(scale) == 2 and all("app.kubernetes.io/part-of=cp-mail" in c and "--replicas=0" in c for c in scale)
    Path(env["FAKE_LOG"]).unlink()
    r, log = run(env, "destroy", "--yes")
    assert r.returncode == 0, r.stderr
    calls = [" ".join(c) for c in changes(log)]
    gone = [i for i, c in enumerate(calls) if c.startswith("kubectl delete deployment,service,networkpolicy,configmap")
            and "part-of=cp-mail" in c]
    secrets = [i for i, c in enumerate(calls) if c.startswith("kubectl delete secret -n cp cp-mail-relay cp-mail-dkim")]
    tf = next(i for i, c in enumerate(calls) if c.startswith("terraform -chdir"))
    assert len(gone) == 2 and len(secrets) == 2 and max(gone + secrets) < tf  # the SES identity: terraform's
