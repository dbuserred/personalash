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
gone = os.path.exists(os.environ["FAKE_LOG"] + ".destroyed") or os.environ.get("FAKE_NO_CONFIG")
# What is still there after a destroy: {"<service> <operation> <region>": "<output>"}.
left = json.loads(os.environ.get("FAKE_LEFTOVERS", "{}"))
region = next((a[i + 1] for i, x in enumerate(a) if x == "--region"), "")
if tool == "aws" and gone and a[:1] != ["cloudfront"]:
    if a[:2] == ["ssm", "get-parameter"]:
        sys.exit(255)  # ParameterNotFound: terraform destroy deleted the deploy config
    out = left.get(f"{a[0]} {a[1]} {region}")
    if out is not None:
        print(out)
elif tool == "aws":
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
elif tool == "terraform" and "destroy" in a:
    open(os.environ["FAKE_LOG"] + ".destroyed", "w").close()
elif tool == "terraform" and "state" in a and "list" in a:
    print("module.primary.aws_s3_bucket.engine_backups\nmodule.primary.aws_eks_cluster.this\n"
          "module.primary.aws_iam_policy.engine_backups\n"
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
    # The buckets only: their IAM policy has a fixed name and would block the next apply if kept.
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


def test_destroy_says_how_to_reuse_the_secret_name_and_deletes_no_secret_for_good(env):
    """The credentials secret has a 7-day recovery window: an apply within it fails on the taken
    name. destroy prints both ways out, and takes neither itself."""
    r, log = run(env, "destroy", "--yes")
    assert r.returncode == 0, r.stderr
    assert "aws secretsmanager restore-secret --region us-east-1 --secret-id cp-staging/control-plane" in r.stderr
    assert "--force-delete-without-recovery" in r.stderr
    assert not any("secretsmanager" in " ".join(c) for c in log)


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
    assert r.returncode != 0, r.stderr  # something still bills: the destroy didn't finish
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


# ---- what a destroy leaves behind (found on staging: three Spot nodes still running) ------------------

def leftovers(primary=None, recovery=None):
    """FAKE_LEFTOVERS for the fake aws: what each region still has after terraform destroy."""
    out = {}
    for region, kinds in (("us-east-1", primary or {}), ("us-east-2", recovery or {})):
        for cmd, value in kinds.items():
            out[f"{cmd} {region}"] = value
    return json.dumps(out)


def test_destroy_fails_and_says_how_when_eks_nodes_are_still_running(env):
    """terraform destroy finished, its managed node group's Auto Scaling group was still there and
    three Spot nodes kept running, and destroy said "nothing left behind". It now looks for them by
    every tag they carry and the node security group's name, says how to remove each, and fails."""
    env["FAKE_LEFTOVERS"] = leftovers(primary={
        "ec2 describe-instances": "i-0aaa\ti-0bbb\ti-0ccc",
        "autoscaling describe-auto-scaling-groups": "eks-default-abc-1234",
        "eks list-nodegroups": "default-abc",
    })
    r, log = run(env, "destroy", "--yes")
    assert r.returncode != 0
    assert "nothing left behind" not in r.stdout
    for i in ("i-0aaa", "i-0bbb", "i-0ccc"):
        assert f"EC2 instance {i} is still there" in r.stderr
        assert f"aws ec2 terminate-instances --region us-east-1 --instance-ids {i}" in r.stderr
    assert "aws autoscaling delete-auto-scaling-group --region us-east-1 --auto-scaling-group-name eks-default-abc-1234 --force-delete" in r.stderr
    assert "aws eks delete-nodegroup --region us-east-1 --cluster-name cp-staging-use1 --nodegroup-name default-abc" in r.stderr
    # The node group and its Auto Scaling group come first: they would start the instances again.
    assert r.stderr.index("Auto Scaling group") < r.stderr.index("EC2 instance")
    calls = [" ".join(c) for c in log]
    found = [c for c in calls if c.startswith("aws ec2 describe-instances")]
    assert any("tag:eks:cluster-name,Values=cp-staging-use1" in c for c in found)
    assert any("tag-key,Values=kubernetes.io/cluster/cp-staging-use1" in c for c in found)
    assert any("instance.group-name,Values=cp-staging-*" in c for c in found)
    assert all("running" in c for c in found)
    asg = next(c for c in calls if c.startswith("aws autoscaling describe-auto-scaling-groups") and "us-east-1" in c)
    assert "eks:cluster-name,Values=cp-staging-use1" in asg and "starts_with(AutoScalingGroupName, 'eks-')" in asg
    assert not any(c.startswith(("aws ec2 terminate", "aws autoscaling delete", "aws eks delete")) for c in calls)


def test_destroy_lists_every_kind_of_leftover_with_its_command(env):
    env["FAKE_LEFTOVERS"] = leftovers(recovery={
        "eks describe-cluster": "DELETING",
        "ec2 describe-nat-gateways": "nat-0123",
        "elbv2 describe-load-balancers": "arn:aws:elasticloadbalancing:us-east-2:1:loadbalancer/app/k8s-cp-x/1",
        "ec2 describe-volumes": "vol-0123",
        "ec2 describe-addresses": "eipalloc-0123",
        "rds describe-db-instances": "cp-staging-use2-store-drill",
    })
    r, _ = run(env, "destroy", "--yes")
    assert r.returncode != 0
    for want in ("EKS cluster cp-staging-use2 (DELETING)", "aws eks delete-cluster --region us-east-2 --name cp-staging-use2",
                 "aws ec2 delete-nat-gateway --region us-east-2 --nat-gateway-id nat-0123",
                 "aws elbv2 delete-load-balancer --region us-east-2 --load-balancer-arn arn:aws:elasticloadbalancing",
                 "aws ec2 delete-volume --region us-east-2 --volume-id vol-0123",
                 "aws ec2 release-address --region us-east-2 --allocation-id eipalloc-0123",
                 "aws rds delete-db-instance --region us-east-2 --db-instance-identifier cp-staging-use2-store-drill"):
        assert want in r.stderr, want


def test_destroy_checks_nat_gateways_in_every_state_but_deleted_and_only_unattached_cluster_disks(env):
    r, log = run(env, "destroy", "--yes")
    assert r.returncode == 0, r.stderr
    calls = [" ".join(c) for c in log]
    nat = [c for c in calls if c.startswith("aws ec2 describe-nat-gateways")]
    assert len(nat) == 2 and all("Values=pending,available,deleting,failed" in c and "deleted" not in c.split("Values=")[1].split()[0].split(",") for c in nat)
    vols = [c for c in calls if c.startswith("aws ec2 describe-volumes")]
    assert vols and all("Name=status,Values=available" in c for c in vols)


def test_status_after_destroy_says_not_deployed_and_succeeds(env):
    env["FAKE_NO_CONFIG"] = "1"
    r, _ = run(env, "status")
    assert r.returncode == 0, r.stderr
    assert "staging is not deployed (destroyed or never applied)" in r.stdout
    assert "error:" not in r.stderr and "nothing left behind" in r.stdout


def test_status_after_destroy_still_lists_leftovers_in_the_default_regions(env):
    env["FAKE_NO_CONFIG"] = "1"
    env["FAKE_LEFTOVERS"] = leftovers(primary={"ec2 describe-instances": "i-0spot"})
    r, log = run(env, "status")
    assert r.returncode == 0, r.stderr
    assert "staging is not deployed" in r.stdout
    assert "primary (us-east-1): EC2 instance i-0spot is still there" in r.stderr
    assert any("tag:eks:cluster-name,Values=cp-staging-use1" in " ".join(c) for c in log)  # Terraform's default name
    assert any("--region us-east-2" in " ".join(c) for c in log)
